// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::config::{load_config_figment, Config, MutualConfig};
use crate::kv::{GlobalWgKeyProofConfig, PortFlags};
use crate::models::HealthState;
use crate::proxy::port_policy::is_port_allowed;
use crate::time::encode_ts;
use base64::Engine as _;
use std::sync::atomic::Ordering;
use tempfile::TempDir;

pub(crate) struct TestState {
    proxy: Proxy,
    _temp_dir: TempDir,
}

impl std::ops::Deref for TestState {
    type Target = Proxy;
    fn deref(&self) -> &Self::Target {
        &self.proxy
    }
}

async fn create_test_state() -> TestState {
    create_test_state_with(|_| {}).await
}

pub(crate) async fn create_test_state_with(tweak: impl FnOnce(&mut Config)) -> TestState {
    let figment = load_config_figment(None);
    let mut config = figment.focus("core").extract::<Config>().unwrap();
    let temp_dir = TempDir::new().expect("failed to create temp dir");
    config.sync.data_dir = temp_dir.path().to_string_lossy().to_string();
    // the default points at /etc/wireguard/wg0.conf, so anything that calls
    // `reconfigure_wg` would write to the host's real WireGuard config.
    config.wg.config_path = temp_dir
        .path()
        .join("wg.conf")
        .to_string_lossy()
        .into_owned();
    // and the default interface is wg0, so `wg syncconf` would reprogram the
    // host's real tunnel wherever the tests run with enough privileges.
    config.wg.interface = "wg-test-absent".to_string();
    tweak(&mut config);
    let options = ProxyOptions {
        config,
        my_app_id: b"test-app-id".to_vec(),
        tls_config: TlsConfig {
            certs: "".to_string(),
            key: "".to_string(),
            mutual: MutualConfig {
                ca_certs: "".to_string(),
            },
        },
    };
    let proxy = Proxy::new(options)
        .await
        .expect("failed to create app state");
    TestState {
        proxy,
        _temp_dir: temp_dir,
    }
}

#[tokio::test]
async fn test_empty_config() {
    let state = create_test_state().await;
    let wg_config = state.lock().generate_wg_config().unwrap();
    insta::assert_snapshot!(wg_config);
}

/// The rendered config contains the interface's WireGuard private key, so the
/// file must not be readable by anyone else. It used to be written with the
/// default mode, landing at `0o666 & !umask`.
#[cfg(unix)]
#[tokio::test]
async fn wg_config_is_written_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let state = create_test_state().await;
    let path = state.lock().config.wg.config_path.clone();

    // The file write succeeds even when syncconf fails without an interface.
    let _ = state.reconfigure_wg();

    let rendered = std::fs::read_to_string(&path).expect("wg config was not written");
    assert!(
        rendered.contains("PrivateKey"),
        "test would be vacuous: the config carries no key"
    );

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "wg config holds a private key, got mode {mode:o}"
    );
}

/// Deterministic stand-in for a real WireGuard public key.
///
/// Registration and the wg-config renderer both reject keys `wg` itself would
/// refuse, so test fixtures have to be 32 base64-encoded bytes like the real
/// thing.
fn test_pubkey(label: &str) -> String {
    let mut key = [0u8; 32];
    for (slot, byte) in key.iter_mut().zip(label.bytes().cycle()) {
        *slot = byte;
    }
    base64::engine::general_purpose::STANDARD.encode(key)
}

fn policy(restrict: bool, ports: &[u16]) -> PortPolicy {
    PortPolicy {
        ports: ports
            .iter()
            .map(|p| (*p, PortFlags { pp: false }))
            .collect(),
        restrict_mode: restrict,
    }
}

#[test]
fn test_validate_wireguard_public_key() {
    assert!(crate::kv::import::validate_wg_public_key(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    .is_ok());
    assert!(crate::kv::import::validate_wg_public_key("not-a-wireguard-key").is_err());
    assert!(crate::kv::import::validate_wg_public_key("AQID").is_err());
}

#[tokio::test]
async fn test_invalid_wireguard_public_key_does_not_register() {
    let state = create_test_state().await;
    let result = state.do_register_cvm("app", "instance", "invalid", "compose", Default::default());

    assert!(result.is_err());
    assert!(!state.lock().state.instances.contains_key("instance"));
}

#[tokio::test]
async fn test_wireguard_public_key_cannot_be_reused_by_another_instance() {
    const PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "instance-1",
            "app",
            PUBLIC_KEY,
            "compose",
            Default::default(),
        )
        .unwrap();

    let result = state.do_register_cvm(
        "app",
        "instance-2",
        PUBLIC_KEY,
        "compose",
        Default::default(),
    );

    assert!(result.is_err());
    assert!(!state.lock().state.instances.contains_key("instance-2"));
}

/// Every node refuses a record carrying a gateway node's key on import, so the
/// node taking the registration must refuse it too, or it alone routes it.
#[tokio::test]
async fn a_gateway_nodes_public_key_does_not_register() {
    let state = create_test_state_with(|config| {
        config.wg.public_key = test_pubkey("own-gateway");
    })
    .await;
    let peer_gateway = test_pubkey("peer-gateway");
    state
        .kv_store
        .sync_node(
            7,
            &crate::kv::NodeData {
                uuid: b"gw7-uuid".to_vec(),
                url: "https://gw7.example.com:9202".to_string(),
                wg_public_key: peer_gateway.clone(),
                wg_endpoint: String::new(),
                wg_ip: String::new(),
            },
        )
        .unwrap();
    let own = state.config.wg.public_key.clone();

    for (id, key) in [("steals-peer-key", &peer_gateway), ("steals-own-key", &own)] {
        let result = state.do_register_cvm("app", id, key, "compose", Default::default());
        assert!(result.is_err(), "{id} registered");
        assert!(!state.lock().state.instances.contains_key(id));
    }
}

#[tokio::test]
async fn test_port_policy_restrict_mode_allows_listed_only() {
    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "inst-allow",
            "app-allow",
            &test_pubkey("pubkey-allow"),
            "hash-allow",
            Some(policy(true, &[8080, 9090])).into(),
        )
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-allow", 8080).is_ok());
    assert!(is_port_allowed(&state.proxy, "inst-allow", 9090).is_ok());
    assert!(is_port_allowed(&state.proxy, "inst-allow", 7070).is_err());
}

/// A sync merge holding the KV store must not stall routing via the periodic
/// connection-count sync.
#[tokio::test]
async fn syncing_connections_leaves_the_routing_lock_free_while_it_writes_to_the_kv_store() {
    use std::sync::atomic::AtomicBool;

    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "inst-conn",
            "app-conn",
            &test_pubkey("pubkey-conn"),
            "hash-conn",
            Default::default(),
        )
        .unwrap();

    // Stand in for a sync merge holding the store.
    let _store_held = state.kv_store().ephemeral().write();

    let finished = std::sync::Arc::new(AtomicBool::new(false));
    let proxy = state.proxy.clone();
    let done = finished.clone();
    std::thread::spawn(move || {
        proxy.sync_connections();
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(200));

    assert!(
        !finished.load(Ordering::SeqCst),
        "test is vacuous: the sync never reached a KV write"
    );
    assert!(
        state.proxy.state.try_lock().is_ok(),
        "the routing lock is held while the sync waits on the KV store"
    );
}

#[tokio::test]
async fn test_port_policy_disabled_allows_all() {
    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "inst-open",
            "app-open",
            &test_pubkey("pubkey-open"),
            "hash-open",
            // restrict_mode = false, but with `ports` listed: still open.
            Some(policy(false, &[8080])).into(),
        )
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-open", 8080).is_ok());
    assert!(is_port_allowed(&state.proxy, "inst-open", 9999).is_ok());
}

#[tokio::test]
async fn test_port_policy_unknown_fails_closed() {
    let state = create_test_state().await;
    // Register without a policy (legacy CVM): policy is None.
    state
        .lock()
        .new_client_by_id(
            "inst-legacy",
            "app-legacy",
            &test_pubkey("pubkey-legacy"),
            "hash-legacy",
            Default::default(),
        )
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-legacy", 8080).is_err());
}

#[tokio::test]
async fn test_port_policy_unknown_instance_bypasses_check() {
    let state = create_test_state().await;
    // No registration for "localhost" (or any other id) → not a CVM, allow.
    assert!(is_port_allowed(&state.proxy, "localhost", 8080).is_ok());
    assert!(is_port_allowed(&state.proxy, "never-registered", 80).is_ok());
}

#[tokio::test]
async fn test_admin_override_takes_precedence() {
    let state = create_test_state().await;
    // Instance reports a permissive policy (port 8080 allowed).
    state
        .lock()
        .new_client_by_id(
            "inst-ovr",
            "app-ovr",
            &test_pubkey("pubkey-ovr"),
            "hash-ovr",
            Some(policy(true, &[8080])).into(),
        )
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-ovr", 8080).is_ok());
    // Admin overrides with a stricter policy (only port 9090 allowed).
    state
        .lock()
        .set_admin_port_policy("inst-ovr", policy(true, &[9090]))
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-ovr", 8080).is_err());
    assert!(is_port_allowed(&state.proxy, "inst-ovr", 9090).is_ok());
}

#[tokio::test]
async fn test_admin_override_can_open_what_instance_restricts() {
    let state = create_test_state().await;
    // Instance restricts to nothing (effectively a lockdown).
    state
        .lock()
        .new_client_by_id(
            "inst-lock",
            "app-lock",
            &test_pubkey("pubkey-lock"),
            "hash-lock",
            Some(policy(true, &[])).into(),
        )
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-lock", 8080).is_err());
    // Admin opens it back up (restrict_mode=false → allow all).
    state
        .lock()
        .set_admin_port_policy("inst-lock", policy(false, &[]))
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-lock", 8080).is_ok());
}

#[tokio::test]
async fn test_clear_admin_override_reverts_to_instance_policy() {
    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "inst-revert",
            "app-revert",
            &test_pubkey("pubkey-revert"),
            "hash-revert",
            Some(policy(true, &[8080])).into(),
        )
        .unwrap();
    state
        .lock()
        .set_admin_port_policy("inst-revert", policy(true, &[9090]))
        .unwrap();
    assert!(is_port_allowed(&state.proxy, "inst-revert", 9090).is_ok());
    state.lock().clear_admin_port_policy("inst-revert").unwrap();
    // Back to instance policy: 8080 yes, 9090 no.
    assert!(is_port_allowed(&state.proxy, "inst-revert", 8080).is_ok());
    assert!(is_port_allowed(&state.proxy, "inst-revert", 9090).is_err());
}

#[tokio::test]
async fn test_admin_override_unknown_instance_errors() {
    let state = create_test_state().await;
    let err = state
        .lock()
        .set_admin_port_policy("never-registered", policy(true, &[8080]))
        .unwrap_err();
    assert!(format!("{err:#}").contains("not found"));
    let err = state
        .lock()
        .clear_admin_port_policy("never-registered")
        .unwrap_err();
    assert!(format!("{err:#}").contains("not found"));
}

#[tokio::test]
async fn test_admin_override_survives_compose_hash_change() {
    let state = create_test_state().await;
    // Initial registration with one compose_hash.
    state
        .lock()
        .new_client_by_id(
            "inst-upgrade",
            "app-upgrade",
            &test_pubkey("pubkey-upgrade"),
            "hash-v1",
            Some(policy(true, &[8080])).into(),
        )
        .unwrap();
    state
        .lock()
        .set_admin_port_policy("inst-upgrade", policy(true, &[9090]))
        .unwrap();
    // Re-register with a different compose_hash (simulating an app upgrade).
    // Instance reports a new permissive policy.
    state
        .lock()
        .new_client_by_id(
            "inst-upgrade",
            "app-upgrade",
            &test_pubkey("pubkey-upgrade"),
            "hash-v2",
            Some(policy(true, &[7070, 8080])).into(),
        )
        .unwrap();
    // Admin override must still be in effect.
    assert!(is_port_allowed(&state.proxy, "inst-upgrade", 9090).is_ok());
    assert!(is_port_allowed(&state.proxy, "inst-upgrade", 7070).is_err());
    assert!(is_port_allowed(&state.proxy, "inst-upgrade", 8080).is_err());
}

#[tokio::test]
async fn test_config() {
    let state = create_test_state().await;
    let mut info = state
        .lock()
        .new_client_by_id(
            "test-id-0",
            "app-id-0",
            &test_pubkey("test-pubkey-0"),
            "",
            Default::default(),
        )
        .unwrap();

    info.reg_time = SystemTime::UNIX_EPOCH;
    insta::assert_debug_snapshot!(info);
    let mut info1 = state
        .lock()
        .new_client_by_id(
            "test-id-1",
            "app-id-1",
            &test_pubkey("test-pubkey-1"),
            "",
            Default::default(),
        )
        .unwrap();
    info1.reg_time = SystemTime::UNIX_EPOCH;
    insta::assert_debug_snapshot!(info1);
    let wg_config = state.lock().generate_wg_config().unwrap();
    insta::assert_snapshot!(wg_config);
}

#[tokio::test]
async fn gateway_top_n_batch_007_cache_health_and_invalidation() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        for index in 0..4 {
            proxy
                .new_client_by_id(
                    &format!("top-instance-{index}"),
                    "top-app",
                    &test_pubkey(&format!("top-key-{index}")),
                    "",
                    Some(policy(false, &[])).into(),
                )
                .unwrap();
        }
        proxy.handshake_cache.set_for_test(BTreeMap::from([
            (test_pubkey("top-key-0"), now),
            (test_pubkey("top-key-1"), now - 1),
            (test_pubkey("top-key-2"), now - 2),
            (test_pubkey("top-key-3"), now - 3600),
        ]));
        let selected = proxy.select_top_n_hosts("top-app").unwrap();
        let selected_ids = selected
            .iter()
            .map(|row| row.instance_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            selected_ids,
            vec!["top-instance-0", "top-instance-1", "top-instance-2"]
        );
        assert_eq!(proxy.state.top_n.len(), 1);

        proxy.handshake_cache.set_for_test(BTreeMap::from([
            (test_pubkey("top-key-0"), now - 3600),
            (test_pubkey("top-key-1"), now - 3600),
            (test_pubkey("top-key-2"), now - 3600),
            (test_pubkey("top-key-3"), now),
        ]));
        let cached = proxy.select_top_n_hosts("top-app").unwrap();
        assert_eq!(
            cached
                .iter()
                .map(|row| row.instance_id.as_str())
                .collect::<Vec<_>>(),
            selected_ids
        );

        proxy
            .new_client_by_id(
                "top-instance-4",
                "top-app",
                &test_pubkey("top-key-4"),
                "",
                Some(policy(false, &[])).into(),
            )
            .unwrap();
        assert!(proxy.state.top_n.is_empty());
        proxy.handshake_cache.set_for_test(BTreeMap::from([
            (test_pubkey("top-key-0"), now - 3600),
            (test_pubkey("top-key-1"), now - 3600),
            (test_pubkey("top-key-2"), now - 3600),
            (test_pubkey("top-key-3"), now),
            (test_pubkey("top-key-4"), now - 1),
        ]));
        let refreshed = proxy.select_top_n_hosts("top-app").unwrap();
        assert_eq!(refreshed.len(), 2);
        assert!(refreshed
            .iter()
            .any(|row| row.instance_id == "top-instance-4"));

        proxy.remove_instance("top-instance-4").unwrap();
        assert!(proxy.state.top_n.is_empty());
        let direct = proxy.select_top_n_hosts("top-instance-3").unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].instance_id, "top-instance-3");
        assert!(proxy.select_top_n_hosts("other-app").is_err());
    }
}

/// Register `count` instances of `app` and mark every handshake fresh, so the
/// only thing that can keep an instance out of a selection is the gate.
fn register_ready_instances(proxy: &mut ProxyState, app: &str, count: usize) {
    register_instances(proxy, app, count, false);
}

/// Register `count` instances of `app` and mark every handshake fresh.
///
/// `health_check` mirrors what the CVM declares at registration: false is a
/// legacy image the gateway never polls, true is one that starts out `Unknown`
/// and has to be polled before it can serve.
fn register_instances(proxy: &mut ProxyState, app: &str, count: usize, health_check: bool) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut handshakes = BTreeMap::new();
    for index in 0..count {
        let id = format!("{app}-{index}");
        let key = test_pubkey(&format!("{app}-key-{index}"));
        proxy
            .new_client_by_id(
                &id,
                app,
                &key,
                "",
                ReportedCapabilities {
                    port_policy: Some(policy(false, &[])),
                    health_check: Some(health_check),
                    agent_token: None,
                    wg_preshared_key: None,
                },
            )
            .unwrap();
        handshakes.insert(key, now);
    }
    proxy.handshake_cache.set_for_test(handshakes);
}

/// Feed the poller's verdict in directly, standing in for a round of RPCs.
///
/// Builds the target from the instance's current record, i.e. the case where
/// nothing changed under the poller. `observe_from` covers the case where
/// something did.
fn observe(proxy: &mut ProxyState, instance_id: &str, state: HealthState) {
    let info = proxy.state.instances[instance_id].clone();
    observe_from(
        proxy,
        &crate::proxy::health_check::Target {
            id: info.id,
            ip: info.ip,
            public_key: info.public_key,
            agent_token: info.agent_token,
        },
        state,
    );
}

/// Feed a verdict in against a specific target, so a stale one can be tested.
fn observe_from(
    proxy: &mut ProxyState,
    target: &crate::proxy::health_check::Target,
    state: HealthState,
) {
    proxy.record_instance_health(
        target,
        crate::proxy::health_check::Observation {
            state,
            reason: String::new(),
        },
    );
}

fn selected_ids(group: &AddressGroup) -> Vec<String> {
    group
        .iter()
        .map(|row| row.instance_id.clone())
        .collect::<Vec<_>>()
}

/// The gate exists so an operator can pull a misbehaving instance out of the
/// rotation *and still reach it*. Dropping it from app-id selection while
/// leaving instance-id routing untouched is the whole feature.
#[tokio::test]
async fn gating_an_instance_removes_it_from_rotation_but_keeps_it_directly_reachable() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "gated-app", 3);

    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("gated-app").unwrap()).len(),
        3
    );

    proxy.set_ready("gated-app-1", false).unwrap();

    let after = selected_ids(&proxy.select_top_n_hosts("gated-app").unwrap());
    assert_eq!(after, vec!["gated-app-0", "gated-app-2"]);

    // ... but addressing it directly still resolves, which is what makes
    // debugging a quarantined instance possible.
    let direct = proxy.select_top_n_hosts("gated-app-1").unwrap();
    assert_eq!(selected_ids(&direct), vec!["gated-app-1"]);
}

/// The selection cache holds a pre-gate snapshot for up to `cache_top_n`.
/// An emergency cut-off that takes 30s to apply is not an emergency cut-off.
#[tokio::test]
async fn gating_an_instance_invalidates_the_selection_cache() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "cache-app", 2);

    proxy.select_top_n_hosts("cache-app").unwrap();
    assert_eq!(proxy.state.top_n.len(), 1, "selection should be cached");

    proxy.set_ready("cache-app-0", false).unwrap();
    assert!(
        proxy.state.top_n.is_empty(),
        "closing the gate must drop the cached selection"
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("cache-app").unwrap()),
        vec!["cache-app-1"]
    );
}

/// Mark `instance_id`'s tunnel as long dead while leaving the others alone.
fn expire_handshake(proxy: &mut ProxyState, instance_id: &str) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = proxy.state.instances[instance_id].public_key.clone();
    let mut handshakes = proxy
        .latest_handshakes(None)
        .unwrap()
        .into_iter()
        .map(|(pk, (ts, _))| (pk, ts))
        .collect::<BTreeMap<_, _>>();
    handshakes.insert(key, now.saturating_sub(3600));
    proxy.handshake_cache.set_for_test(handshakes);
}

/// The warning exists to tell an operator they just took the app offline. An
/// instance nobody gated but whose tunnel is dead is not cover: selection will
/// not route to it either. Counting it as cover silences the warning in the one
/// case it is for.
#[tokio::test]
async fn draining_the_last_live_instance_warns_even_with_ungated_dead_ones() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "half-dead", 2);
    expire_handshake(&mut proxy, "half-dead-1");

    // Nobody gated -1, so a gate-only count sees cover in it.
    assert!(proxy.state.instances["half-dead-1"].is_ready());
    assert_eq!(proxy.count_eligible_instances("half-dead").unwrap(), 1);

    proxy.set_ready("half-dead-0", false).unwrap();
    let warning = proxy
        .drain_warning("half-dead-0", "half-dead", true, false)
        .unwrap();
    assert!(
        warning.is_some_and(|message| message.contains("no instance eligible")),
        "draining onto a dead instance must still warn"
    );
}

/// The message on a failed gate write asks the operator to retry. Warning on
/// the resulting count alone makes that retry claim the instance was the last
/// ready one -- a second time, about an instance that was already gated.
#[tokio::test]
async fn re_gating_an_already_gated_instance_does_not_warn_again() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "twice", 1);

    proxy.set_ready("twice-0", false).unwrap();
    assert!(
        proxy
            .drain_warning("twice-0", "twice", true, false)
            .unwrap()
            .is_some(),
        "closing the last gate is worth saying once"
    );

    assert!(
        proxy
            .drain_warning("twice-0", "twice", false, false)
            .unwrap()
            .is_none(),
        "an instance that was already gated was not the last ready one"
    );
}

/// Health checks are inference and may be wrong, so they fail open. The
/// operator gate is an instruction, so it does not: gating every instance
/// means the app refuses new connections rather than quietly serving them.
#[tokio::test]
async fn gating_every_instance_refuses_traffic_instead_of_failing_open() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "drained-app", 2);

    proxy.set_ready("drained-app-0", false).unwrap();
    proxy.set_ready("drained-app-1", false).unwrap();

    assert!(
        proxy.select_top_n_hosts("drained-app").unwrap().is_empty(),
        "an operator draining every instance must be obeyed, not overridden"
    );

    proxy.set_ready("drained-app-1", true).unwrap();
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("drained-app").unwrap()),
        vec!["drained-app-1"]
    );
}

/// Instance ids are derived from attestation and survive reboots, so a
/// re-registration is usually the same box coming back. It must not rejoin the
/// rotation on its own.
#[tokio::test]
async fn the_gate_survives_re_registration() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "reboot-app", 2);
    proxy.set_ready("reboot-app-0", false).unwrap();

    // Same instance id, same key: a reboot re-running registration.
    proxy
        .new_client_by_id(
            "reboot-app-0",
            "reboot-app",
            &test_pubkey("reboot-app-key-0"),
            "",
            Some(policy(false, &[])).into(),
        )
        .unwrap();

    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("reboot-app").unwrap()),
        vec!["reboot-app-1"],
        "a rebooted instance must stay out of rotation until an operator says otherwise"
    );
}

/// The re-registration above is local, so the node applying it already holds
/// the gate. The case that used to lose it is a peer: the gate rode in the
/// instance record, every node rewrites that record in full from its own
/// memory on every registration, and `gateway_checker` re-registers every 180s
/// -- so a node the gate had not reached yet published a record without it and
/// won on last-write. The record it publishes now cannot carry the gate at all.
#[tokio::test]
async fn a_re_registration_by_a_node_that_never_saw_the_gate_cannot_drop_it() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "race-app", 2);
        proxy.set_ready("race-app-0", false).unwrap();
    }

    // What that peer would publish: the whole instance record, rebuilt from a
    // memory copy holding no gate, with a newer reg_time so it wins.
    {
        let mut proxy = state.lock();
        let unaware = InstanceInfo {
            ready: None,
            admin_port_policy: None,
            reg_time: SystemTime::now(),
            ..proxy.state.instances["race-app-0"].clone()
        };
        state
            .kv_store
            .sync_instance("race-app-0", &InstanceRecord::from(&unaware))
            .unwrap();
        // ... and this node forgets it too, so only the store can answer.
        proxy.state.instances.get_mut("race-app-0").unwrap().ready = None;
    }
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let mut proxy = state.lock();
    assert_eq!(
        proxy.state.instances["race-app-0"].ready,
        Some(false),
        "the gate has its own key; a re-registration must not be able to reach it"
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("race-app").unwrap()),
        vec!["race-app-1"]
    );
}

/// The two per-instance facts that must travel by different routes, asserted
/// against one record so neither can be moved onto the other's route quietly.
///
/// What the CVM declared is the CVM's own, so it rides in the `inst/` record
/// that any node rewrites on any registration -- lose it there and a reload
/// stops polling an app that asked to be polled, which reads as "always
/// healthy". What the operator decided is not, so it must be absent from that
/// same record -- put it back and a re-registration reopens a gate an operator
/// closed, which is what giving it a key of its own was for. `InstanceRecord`
/// no longer has a field for the gate at all, so the check is that the bytes a
/// registration publishes carry none: `LegacyOverrides` is the reader that
/// would find one.
#[tokio::test]
async fn a_published_record_carries_the_declaration_and_not_the_gate() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "split-app", 1, true);
        proxy.set_ready("split-app-0", false).unwrap();
        // A re-registration is what rewrites the whole record from memory,
        // i.e. the write that had both chances to get this wrong.
        proxy
            .new_client_by_id(
                "split-app-0",
                "split-app",
                &test_pubkey("split-app-key-0"),
                "",
                ReportedCapabilities {
                    port_policy: Some(policy(false, &[])),
                    health_check: Some(true),
                    agent_token: None,
                    wg_preshared_key: None,
                },
            )
            .unwrap();
    }

    let loaded = state.kv_store.load_all_instances();
    let record = loaded
        .decoded
        .get("split-app-0")
        .expect("the registration should have published a record");
    assert_eq!(
        record.health_check,
        Some(true),
        "the record must carry what the CVM declared, or a restart stops polling the app \
         and reads its silence as healthy"
    );
    assert!(
        !state
            .kv_store
            .legacy_instance_overrides()
            .contains_key("split-app-0"),
        "the operator's gate must not appear in a record a re-registration rewrites"
    );

    // And the gate is still in force, from the key it does live under.
    let mut proxy = state.lock();
    assert_eq!(proxy.state.instances["split-app-0"].ready, Some(false));
    assert!(proxy.select_top_n_hosts("split-app").unwrap().is_empty());
}

/// The data plane, not just the store: an override an older build left inside
/// the instance record has to be in force from the first load, before anything
/// has had a chance to move it.
#[tokio::test]
async fn an_override_left_in_the_instance_record_still_reaches_the_data_plane() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "legacy-app", 2);
    }
    // Rewrite the record the way the previous build wrote it: the operator
    // fields inside, and no `admin/` record anywhere.
    {
        let proxy = state.lock();
        let existing = proxy.state.instances["legacy-app-0"].clone();
        let legacy = LegacyRecord {
            app_id: existing.app_id,
            ip: existing.ip,
            public_key: existing.public_key,
            reg_time: encode_ts(existing.reg_time),
            port_policy: existing.port_policy,
            port_policy_hash: existing.port_policy_hash,
            admin_port_policy: Some(policy(true, &[8443])),
            ready: Some(false),
        };
        state
            .kv_store
            .persistent()
            .write()
            .put(
                crate::kv::keys::inst("legacy-app-0"),
                crate::kv::encode(&legacy).unwrap(),
            )
            .unwrap();
    }

    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    let migrated = &proxy.state.instances["legacy-app-0"];
    assert_eq!(migrated.ready, Some(false));
    assert_eq!(migrated.admin_port_policy, Some(policy(true, &[8443])));
    assert_eq!(
        state.kv_store.instance_gate("legacy-app-0").unwrap(),
        Some(false),
        "and the reload should have moved them to their own keys"
    );
}

/// The service-level counterpart of the KV test: an operator setting the gate
/// here must not discard a port-policy override a peer set and this node has
/// not applied yet. Two overrides in one record made that a whole-value
/// conflict; two keys make them independent.
#[tokio::test]
async fn setting_the_gate_does_not_discard_a_peers_port_policy_override() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "split-app", 2);
    }
    // A peer's override, in the store but not yet in this node's memory.
    state
        .kv_store
        .set_instance_port_policy_override("split-app-0", Some(policy(true, &[8443])))
        .unwrap();
    state.lock().set_ready("split-app-0", false).unwrap();

    assert_eq!(
        state.kv_store.instance_gate("split-app-0").unwrap(),
        Some(false)
    );
    assert_eq!(
        state
            .kv_store
            .instance_port_policy_override("split-app-0")
            .unwrap(),
        Some(crate::kv::PortPolicyOverride::Set(policy(true, &[8443]))),
        "the gate write must not have taken the port-policy override with it"
    );
}

/// The two overrides have a key each, so one of them existing says nothing
/// about the other. Falling back to the instance record per instance rather
/// than per key means an operator who gates an instance mid-upgrade drops the
/// port-policy override that has not been moved across yet -- silently
/// widening the ports the app serves, which is the failure the split exists to
/// remove.
///
/// The reload path hides this: it migrates before it reads, so the key it would
/// have fallen back for already exists by then. Startup does not -- nothing may
/// be written before the WaveKV bootstrap -- so the merge itself has to be
/// right, which is what this asserts.
#[tokio::test]
async fn one_override_key_existing_does_not_answer_for_the_other() {
    let state = create_test_state().await;
    // A peer gated the instance through the new key. Only that key exists.
    state
        .kv_store
        .set_instance_gate("half-moved", false)
        .unwrap();
    // The port-policy override is still where the previous build left it.
    let legacy = LegacyOverrides {
        ready: Some(true),
        admin_port_policy: Some(policy(true, &[8443])),
    };

    let (port_policy, ready) =
        read_overrides(&state.kv_store, "half-moved", Some(&legacy)).unwrap();
    assert_eq!(
        ready,
        Some(false),
        "the gate key exists, so it answers -- not the stale copy"
    );
    assert_eq!(
        port_policy,
        Some(policy(true, &[8443])),
        "the port-policy key does not exist, so the instance record still answers"
    );
}

/// The other half of the same rule: a key that exists and says "cleared" is an
/// answer. Reading the stale copy there would undo the clear.
#[tokio::test]
async fn a_cleared_override_is_an_answer_not_an_absence() {
    let state = create_test_state().await;
    state
        .kv_store
        .set_instance_port_policy_override("cleared", None)
        .unwrap();
    let legacy = LegacyOverrides {
        ready: None,
        admin_port_policy: Some(policy(true, &[8443])),
    };

    let (port_policy, _) = read_overrides(&state.kv_store, "cleared", Some(&legacy)).unwrap();
    assert_eq!(
        port_policy, None,
        "the operator cleared it; the instance record must not put it back"
    );
}

/// The instance record as the build before the override key wrote it.
#[derive(serde::Serialize)]
struct LegacyRecord {
    app_id: String,
    ip: std::net::Ipv4Addr,
    public_key: String,
    reg_time: u64,
    port_policy: Option<crate::kv::PortPolicy>,
    port_policy_hash: String,
    admin_port_policy: Option<crate::kv::PortPolicy>,
    ready: Option<bool>,
}

/// The test above takes the early-return branch of `new_client_by_id`, where
/// the in-memory record is reused untouched -- so it says nothing about the
/// rebuild branch, which reconstructs the record. Dropping the operator
/// overrides there left the whole suite green, which is why this test exists.
///
/// That branch runs when the recorded IP is no longer inside
/// `wg.client_ip_range` -- an operator renumbering the range, or a record
/// restored from a differently-configured gateway. The instance is rebuilt from
/// the previous one, and anything held only in the record has to survive that.
#[tokio::test]
async fn both_operator_overrides_survive_the_ip_rebuild_path() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "rebuild-app", 2);
    proxy.set_ready("rebuild-app-0", false).unwrap();
    proxy
        .set_admin_port_policy("rebuild-app-0", policy(true, &[8443]))
        .unwrap();

    // Put the recorded IP outside the configured range, so re-registering takes
    // the rebuild branch instead of the early return.
    let stale_ip: Ipv4Addr = "192.0.2.7".parse().unwrap();
    assert!(
        !proxy.valid_ip(stale_ip),
        "the test IP must be out of range"
    );
    let old_ip = proxy.state.instances["rebuild-app-0"].ip;
    proxy.state.instances.get_mut("rebuild-app-0").unwrap().ip = stale_ip;
    proxy.state.allocated_addresses.remove(&old_ip);
    proxy.state.allocated_addresses.insert(stale_ip);

    proxy
        .new_client_by_id(
            "rebuild-app-0",
            "rebuild-app",
            &test_pubkey("rebuild-app-key-0"),
            "",
            ReportedCapabilities {
                port_policy: Some(policy(false, &[])),
                health_check: Some(false),
                agent_token: None,
                wg_preshared_key: None,
            },
        )
        .unwrap();

    let rebuilt = proxy.state.instances["rebuild-app-0"].clone();
    assert!(
        proxy.valid_ip(rebuilt.ip),
        "the rebuild path should have reallocated an in-range IP"
    );
    assert_eq!(
        rebuilt.ready,
        Some(false),
        "the operator's traffic gate was dropped by the rebuild"
    );
    assert_eq!(
        rebuilt.admin_port_policy,
        Some(policy(true, &[8443])),
        "the operator's port-policy override was dropped by the rebuild"
    );
}

/// `persist_instance_overrides` returns a `Result` for exactly one caller:
/// `set_ready`, whose API tells an operator the gate is in force. Swallowing
/// that error left the whole suite green, so nothing pinned the one behaviour
/// the signature exists for.
#[tokio::test]
async fn a_gate_that_could_not_be_stored_is_reported_as_such() {
    let state = create_test_state().await;
    state
        .kv_store
        .fail_writes_for_test(&[crate::kv::InstanceKey::Gate]);
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "durable-app", 1);

    let err = proxy
        .set_ready("durable-app-0", false)
        .expect_err("a failed store write must not be reported as success");
    let message = format!("{err:#}");
    assert!(
        message.contains("not durable"),
        "the operator has to be told the setting did not stick: {message}"
    );

    // Still in force locally, deliberately: the operator's intent applies to
    // the next connection even though it is not durable.
    assert_eq!(proxy.state.instances["durable-app-0"].ready, Some(false));
}

/// `connect_top_n = 0` takes the random-selection path, which carries its own
/// copy of the filter.
#[tokio::test]
async fn the_random_selection_path_honours_the_gate() {
    let state = create_test_state_with(|config| config.proxy.connect_top_n = 0).await;
    let mut proxy = state.lock();
    register_ready_instances(&mut proxy, "random-app", 2);
    proxy.set_ready("random-app-0", false).unwrap();

    for _ in 0..16 {
        assert_eq!(
            selected_ids(&proxy.select_top_n_hosts("random-app").unwrap()),
            vec!["random-app-1"]
        );
    }
}

/// The gate reaches other gateways through WaveKV, not through the RPC. A node
/// that learns about it on a reload has to drop the selection it cached before
/// the change, or it keeps feeding the gated instance for up to `cache_top_n`.
#[tokio::test]
async fn a_gate_arriving_through_kv_invalidates_the_cached_selection() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "peer-app", 2);
        proxy.select_top_n_hosts("peer-app").unwrap();
        assert_eq!(proxy.state.top_n.len(), 1, "selection should be cached");
    }

    // A peer gated peer-app-0 and the override record reached us through sync.
    state
        .kv_store
        .set_instance_gate("peer-app-0", false)
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let mut proxy = state.lock();
    assert!(
        proxy.state.top_n.is_empty(),
        "a gate arriving through KV must drop the cached selection"
    );
    proxy.handshake_cache.set_for_test(BTreeMap::from([
        (test_pubkey("peer-app-key-0"), now),
        (test_pubkey("peer-app-key-1"), now),
    ]));
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("peer-app").unwrap()),
        vec!["peer-app-1"]
    );
}

/// The reload resets health when the declared capability changes, which flips
/// eligibility. That has to drop the cached selection for the same reason a
/// gate arriving through KV does, or the stale `top_n` keeps routing to an
/// instance the reload just took out of the running.
#[tokio::test]
async fn a_capability_change_arriving_through_kv_invalidates_the_cached_selection() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        // Neither opted in, so both read as `Ungated`: both are eligible and
        // the selection caches them.
        register_instances(&mut proxy, "swap-app", 2, false);
        proxy.select_top_n_hosts("swap-app").unwrap();
        assert_eq!(proxy.state.top_n.len(), 1, "selection should be cached");
    }

    // The instance came back on an image whose app does ask to be gated, and
    // the record reached us through sync. It starts `Unknown` until a poll
    // answers, so it is no longer eligible.
    let upgraded = {
        let proxy = state.lock();
        let existing = proxy.state.instances["swap-app-0"].clone();
        InstanceRecord {
            app_id: existing.app_id.clone(),
            ip: existing.ip,
            public_key: existing.public_key.clone(),
            reg_time: now,
            port_policy: existing.port_policy.clone(),
            port_policy_hash: existing.port_policy_hash.clone(),
            health_check: Some(true),
            agent_token: None,
            wg_preshared_key: None,
        }
    };
    state
        .kv_store
        .sync_instance("swap-app-0", &upgraded)
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let mut proxy = state.lock();
    assert_eq!(
        proxy.state.instances["swap-app-0"].health(),
        HealthState::Unknown
    );
    assert!(
        proxy.state.top_n.is_empty(),
        "a capability change arriving through KV must drop the cached selection"
    );
    proxy.handshake_cache.set_for_test(BTreeMap::from([
        (test_pubkey("swap-app-key-0"), now),
        (test_pubkey("swap-app-key-1"), now),
    ]));
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("swap-app").unwrap()),
        vec!["swap-app-1"]
    );
}

/// Every live key in either store whose name contains `instance_id`.
///
/// Scanned rather than listed, so a per-instance key added later without a
/// matching delete shows up here instead of leaking quietly.
fn live_keys_naming(state: &TestState, instance_id: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (key, entry) in state
        .kv_store
        .persistent()
        .read()
        .iter_all_including_tombstones()
    {
        if key.contains(instance_id) && !entry.is_deleted() {
            found.push(key.clone());
        }
    }
    for (key, entry) in state
        .kv_store
        .ephemeral()
        .read()
        .iter_all_including_tombstones()
    {
        if key.contains(instance_id) && !entry.is_deleted() {
            found.push(key.clone());
        }
    }
    found.sort();
    found
}

/// Nothing that names a CVM may outlive it. The gate especially: instance ids
/// are recycled, so one left behind would quarantine whatever registers under
/// the id next.
///
/// The deletes are issued unconditionally so a failure in one cannot strand the
/// others, which is only worth anything if they are all actually issued.
#[tokio::test]
async fn removing_an_instance_leaves_nothing_behind_that_names_it() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "gone-app", 2);
        proxy.set_ready("gone-app-0", false).unwrap();
        proxy
            .set_admin_port_policy("gone-app-0", policy(true, &[8443]))
            .unwrap();
        // Seed the two ephemeral records as well, or the assertion below passes
        // whether or not the deletes are issued.
        state.kv_store.sync_connections("gone-app-0", 3).unwrap();
        state
            .kv_store
            .sync_instance_handshake("gone-app-0", 1)
            .unwrap();
    }

    let node = state.kv_store.my_node_id();
    let before = live_keys_naming(&state, "gone-app-0");
    assert_eq!(
        before,
        vec![
            "admin/gone-app-0/port_policy".to_string(),
            "admin/gone-app-0/ready".to_string(),
            format!("conn/gone-app-0/{node}"),
            format!("handshake/gone-app-0/{node}"),
            "inst/gone-app-0".to_string(),
        ],
        "the fixture must seed every per-instance key, or the assertion below \
         is vacuous"
    );

    state.lock().remove_instance("gone-app-0").unwrap();

    assert!(
        live_keys_naming(&state, "gone-app-0").is_empty(),
        "left behind: {:?}",
        live_keys_naming(&state, "gone-app-0")
    );
    // The sibling is untouched: a delete is per instance, not per app.
    assert!(!live_keys_naming(&state, "gone-app-1").is_empty());
}

/// Selection handing over an empty group means every instance was ruled out
/// before the port policy ever looked -- an operator drained the app, or none
/// passed the handshake filter. Blaming the port policy sends whoever reads the
/// log at the wrong subsystem, and the port it names was never examined.
#[tokio::test]
async fn an_empty_candidate_group_names_the_reason_selection_had() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_ready_instances(&mut proxy, "drain-all", 2);
        proxy.set_ready("drain-all-0", false).unwrap();
        expire_handshake(&mut proxy, "drain-all-1");
    }
    let mut proxy = state.lock();
    let empty = proxy.select_top_n_hosts("drain-all").unwrap();
    assert!(empty.is_empty());
    drop(proxy);

    let err =
        crate::proxy::port_policy::filter_allowed_addresses(&state.proxy, empty, "drain-all", 443)
            .unwrap_err()
            .to_string();
    assert!(!err.contains("port"), "the port was never checked: {err}");
    assert!(
        err.contains("1 gated out by an operator"),
        "the gated instance should be accounted for: {err}"
    );
    assert!(
        err.contains("1 with no recent WireGuard handshake"),
        "the dead instance should be accounted for: {err}"
    );
}

#[tokio::test]
async fn gating_an_unregistered_instance_is_an_error() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    assert!(proxy.set_ready("never-registered", false).is_err());
}

/// The bug this whole mechanism exists for: an instance registers during boot,
/// before its containers are up, and is immediately eligible for traffic.
#[tokio::test]
async fn a_newly_registered_instance_waits_for_its_first_health_poll() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "boot-app", 2, true);
    observe(&mut proxy, "boot-app-0", HealthState::Healthy);

    // boot-app-1 has registered but not yet answered a poll, so it is not
    // serving traffic on the strength of having finished a WireGuard handshake.
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("boot-app").unwrap()),
        vec!["boot-app-0"]
    );

    observe(&mut proxy, "boot-app-1", HealthState::Healthy);
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("boot-app").unwrap()).len(),
        2
    );
}

/// An image with no `Worker.Health` is never polled and must keep serving, or
/// upgrading a fleet one instance at a time would drain the un-upgraded half.
#[tokio::test]
async fn an_agent_that_cannot_report_health_stays_eligible() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "legacy-app", 2, false);

    for index in 0..2 {
        let id = format!("legacy-app-{index}");
        assert_eq!(
            proxy.state.instances[&id].health(),
            HealthState::Ungated,
            "an agent that never declared the capability must not sit in Unknown"
        );
    }
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("legacy-app").unwrap()).len(),
        2
    );
}

#[tokio::test]
async fn an_unhealthy_instance_drops_out_of_rotation() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "sick-app", 3, true);
    for index in 0..3 {
        observe(
            &mut proxy,
            &format!("sick-app-{index}"),
            HealthState::Healthy,
        );
    }
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("sick-app").unwrap()).len(),
        3
    );

    observe(&mut proxy, "sick-app-1", HealthState::Unhealthy);
    let after = selected_ids(&proxy.select_top_n_hosts("sick-app").unwrap());
    assert_eq!(after, vec!["sick-app-0", "sick-app-2"]);
}

/// Health is a guess. A probe misconfigured across a whole app, or an agent
/// bug that lands everywhere at once, must not take the app offline.
#[tokio::test]
async fn an_app_with_no_healthy_instance_fails_open() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "open-app", 2, true);
    observe(&mut proxy, "open-app-0", HealthState::Unhealthy);
    observe(&mut proxy, "open-app-1", HealthState::Unhealthy);

    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("open-app").unwrap()).len(),
        2,
        "every instance unhealthy should route to all of them, not to none"
    );
}

/// The rate limiter behind the fail-open warning is keyed by app id, and an app
/// id is chosen by the tenant. Keyed on "apps this process has ever seen"
/// rather than "apps that exist", the map only ever grew: deploy, fail every
/// health check once, undeploy, repeat -- an unbounded map in a long-lived
/// process, filled by whoever can register a CVM.
#[tokio::test]
async fn the_all_unhealthy_warning_is_forgotten_with_the_app_it_is_keyed_on() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "churn-app", 2, true);
    observe(&mut proxy, "churn-app-0", HealthState::Unhealthy);
    observe(&mut proxy, "churn-app-1", HealthState::Unhealthy);

    // Nothing healthy left, so selecting fails open and records the warning.
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("churn-app").unwrap()).len(),
        2
    );
    assert!(
        proxy.state.all_unhealthy_warned.contains_key("churn-app"),
        "the fixture must have recorded a warning, or this test proves nothing"
    );

    for index in 0..2 {
        proxy
            .remove_instance(&format!("churn-app-{index}"))
            .unwrap();
    }

    assert!(
        !proxy.state.apps.contains_key("churn-app"),
        "the app should be gone once its last instance is"
    );
    assert!(
        !proxy.state.all_unhealthy_warned.contains_key("churn-app"),
        "the warning entry outlived the app it is keyed on"
    );
}

/// Fail-open applies to health only. The operator gate is an instruction and
/// still wins, even when the surviving instance is perfectly healthy.
#[tokio::test]
async fn failing_open_on_health_does_not_reopen_the_operator_gate() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "mixed-app", 2, true);
    observe(&mut proxy, "mixed-app-0", HealthState::Unhealthy);
    observe(&mut proxy, "mixed-app-1", HealthState::Unhealthy);
    proxy.set_ready("mixed-app-0", false).unwrap();

    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("mixed-app").unwrap()),
        vec!["mixed-app-1"],
        "the gated instance must stay out even when health fails open"
    );
}

/// A health change has to beat the `cache_top_n` window, same as the gate.
#[tokio::test]
async fn a_health_change_invalidates_the_selection_cache() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "cached-app", 2, true);
    observe(&mut proxy, "cached-app-0", HealthState::Healthy);
    observe(&mut proxy, "cached-app-1", HealthState::Healthy);

    proxy.select_top_n_hosts("cached-app").unwrap();
    assert_eq!(proxy.state.top_n.len(), 1);

    observe(&mut proxy, "cached-app-0", HealthState::Unhealthy);
    assert!(proxy.state.top_n.is_empty());
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("cached-app").unwrap()),
        vec!["cached-app-1"]
    );
}

/// Same rule as the operator gate: an unhealthy instance is exactly the one an
/// operator needs to open a connection to.
#[tokio::test]
async fn an_unhealthy_instance_is_still_reachable_by_instance_id() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "direct-app", 2, true);
    observe(&mut proxy, "direct-app-0", HealthState::Healthy);
    observe(&mut proxy, "direct-app-1", HealthState::Unhealthy);

    let direct = proxy.select_top_n_hosts("direct-app-1").unwrap();
    assert_eq!(selected_ids(&direct), vec!["direct-app-1"]);
}

/// Re-register one instance the way a CVM does, with the key it presents.
fn re_register(
    proxy: &mut ProxyState,
    instance_id: &str,
    app: &str,
    public_key: &str,
    health_check: bool,
) {
    proxy
        .new_client_by_id(
            instance_id,
            app,
            public_key,
            "",
            ReportedCapabilities {
                port_policy: Some(policy(false, &[])),
                health_check: Some(health_check),
                agent_token: None,
                wg_preshared_key: None,
            },
        )
        .unwrap();
}

/// A boot regenerates the CVM's WireGuard key -- its key store is cached in
/// `/run`, which is tmpfs -- so a changed key is how a restart is told apart
/// from a refresh. The old verdict describes a process that no longer exists.
#[tokio::test]
async fn a_reboot_resets_health_to_unknown() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "restart-app", 2, true);
    observe(&mut proxy, "restart-app-0", HealthState::Healthy);
    observe(&mut proxy, "restart-app-1", HealthState::Healthy);

    let rebooted_key = test_pubkey("restart-app-key-0-second-boot");
    re_register(
        &mut proxy,
        "restart-app-0",
        "restart-app",
        &rebooted_key,
        true,
    );
    // The tunnel is rebuilt under the new key, so keep both handshakes fresh:
    // this test is about health, not about handshake staleness.
    proxy.handshake_cache.set_for_test(BTreeMap::from([
        (rebooted_key, now_secs()),
        (test_pubkey("restart-app-key-1"), now_secs()),
    ]));

    assert_eq!(
        proxy.state.instances["restart-app-0"].health(),
        HealthState::Unknown
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("restart-app").unwrap()),
        vec!["restart-app-1"]
    );
}

/// The reboot reset has to reach the *cached* selection too, not just the
/// record.
///
/// Every other writer to `instances` dropped the app's `top_n` and this one did
/// not, so the node that took the re-registration went on serving a selection
/// computed before the reboot for up to `cache_top_n` -- routing to a CVM whose
/// containers were not up, on the node most likely to be selected, while every
/// other node in the cluster invalidated correctly through the sync path. That
/// window is exactly what health gating exists to close, so the bug hid inside
/// the feature meant to prevent it.
#[tokio::test]
async fn a_reboot_invalidates_the_selection_cached_on_the_node_that_took_it() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "reboot-cache-app", 2, true);
    observe(&mut proxy, "reboot-cache-app-0", HealthState::Healthy);
    observe(&mut proxy, "reboot-cache-app-1", HealthState::Healthy);

    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("reboot-cache-app").unwrap()).len(),
        2
    );
    assert_eq!(proxy.state.top_n.len(), 1, "selection should be cached");

    // A fresh WireGuard key is how a reboot is told apart from the periodic
    // re-registration: the guest caches its key store in `/run`, which is
    // tmpfs.
    let rebooted_key = test_pubkey("reboot-cache-app-key-0-second-boot");
    re_register(
        &mut proxy,
        "reboot-cache-app-0",
        "reboot-cache-app",
        &rebooted_key,
        true,
    );
    proxy.handshake_cache.set_for_test(BTreeMap::from([
        (rebooted_key, now_secs()),
        (test_pubkey("reboot-cache-app-key-1"), now_secs()),
    ]));

    assert_eq!(
        proxy.state.instances["reboot-cache-app-0"].health(),
        HealthState::Unknown
    );
    assert!(
        proxy.state.top_n.is_empty(),
        "a reboot must drop the selection computed before it"
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("reboot-cache-app").unwrap()),
        vec!["reboot-cache-app-1"],
        "the rebooted instance was still being served from cache"
    );
}

/// Registration is not boot-only: the gateway-checker re-registers every 180s
/// and whenever the handshake goes stale, reusing the key cached in `/run`.
/// Resetting on those would take a healthy instance out of the rotation every
/// three minutes for no reason.
#[tokio::test]
async fn a_periodic_re_registration_keeps_the_last_health_verdict() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "refresh-app", 2, true);
    observe(&mut proxy, "refresh-app-0", HealthState::Healthy);
    observe(&mut proxy, "refresh-app-1", HealthState::Healthy);

    re_register(
        &mut proxy,
        "refresh-app-0",
        "refresh-app",
        &test_pubkey("refresh-app-key-0"),
        true,
    );

    assert_eq!(
        proxy.state.instances["refresh-app-0"].health(),
        HealthState::Healthy
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("refresh-app").unwrap()),
        vec!["refresh-app-0", "refresh-app-1"]
    );
}

/// The property that makes it safe not to persist health across a restart.
///
/// A restarted process rebuilds every instance at `Unknown`, which is not
/// healthy. If the fail-open in `retain_healthy` ever stopped covering "no
/// candidate is healthy *yet*", a gateway restart would blackhole every gated
/// app in the fleet until its first round of polls answered -- and the poll
/// interval is the whole outage. Nothing else stands between the restart and
/// that, so it is pinned here rather than left to the general fail-open test,
/// which reaches the same branch from verdicts that were actually observed.
#[tokio::test]
async fn a_fleet_that_has_not_been_polled_yet_is_still_routed_to() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "restarted-app", 3, true);

    for index in 0..3 {
        assert_eq!(
            proxy.state.instances[&format!("restarted-app-{index}")].health(),
            HealthState::Unknown,
            "the fixture must be un-polled, or this test proves nothing"
        );
    }
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("restarted-app").unwrap()).len(),
        3,
        "a fleet that has not been polled yet must be routed to, not held out"
    );
}

/// The reboot reset is applied by whichever node took the re-registration.
/// Every other node learns about the new boot through sync, and must not carry
/// its own pre-reboot verdict across -- otherwise the guard in
/// `record_instance_health` closes a two-second window while this leaves a
/// whole-poll-interval one open on every peer.
#[tokio::test]
async fn a_reboot_arriving_through_kv_resets_health_on_this_node_too() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "peer-reboot-app", 1, true);
        observe(&mut proxy, "peer-reboot-app-0", HealthState::Healthy);
    }

    // The CVM rebooted and re-registered somewhere else, so it comes back with
    // a fresh WireGuard key. Everything else about the record is unchanged.
    let rebooted = {
        let proxy = state.lock();
        let existing = proxy.state.instances["peer-reboot-app-0"].clone();
        InstanceRecord {
            app_id: existing.app_id.clone(),
            ip: existing.ip,
            public_key: test_pubkey("peer-reboot-app-key-0-second-boot"),
            reg_time: now,
            port_policy: existing.port_policy.clone(),
            port_policy_hash: existing.port_policy_hash.clone(),
            health_check: Some(true),
            agent_token: None,
            wg_preshared_key: None,
        }
    };
    state
        .kv_store
        .sync_instance("peer-reboot-app-0", &rebooted)
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert_eq!(
        proxy.state.instances["peer-reboot-app-0"].health(),
        HealthState::Unknown,
        "the pre-reboot verdict was carried onto the new boot"
    );
}

/// A build predating the capability field reads the record fine and rewrites it
/// without the field -- which needs no cluster, a single node rolled back and
/// forward again is enough. That record says nothing about the app's intent, so
/// reading it as "opted out" would reset health and drop the app's cached
/// selection on a record that never said so.
#[tokio::test]
async fn a_record_written_without_the_capability_field_does_not_clear_it() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "mixed-app", 1, true);
        observe(&mut proxy, "mixed-app-0", HealthState::Healthy);
    }

    let rewritten = {
        let proxy = state.lock();
        let existing = proxy.state.instances["mixed-app-0"].clone();
        InstanceRecord {
            app_id: existing.app_id.clone(),
            ip: existing.ip,
            public_key: existing.public_key.clone(),
            reg_time: now,
            port_policy: existing.port_policy.clone(),
            port_policy_hash: existing.port_policy_hash.clone(),
            // The older build does not know the field exists.
            health_check: None,
            agent_token: None,
            wg_preshared_key: None,
        }
    };
    state
        .kv_store
        .sync_instance("mixed-app-0", &rewritten)
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert!(
        proxy.state.instances["mixed-app-0"].health_check(),
        "an absent field must not read as an opt-out"
    );
    assert_eq!(
        proxy.state.instances["mixed-app-0"].health(),
        HealthState::Healthy,
        "and must not reset the verdict this node observed"
    );
}

/// A CVM that is powered off sits in `state.instances` for up to
/// `recycle.timeout` -- ten hours by default -- while already being excluded
/// from routing by handshake age. Polling it every round would spend a full
/// timeout slot on a machine that is gone, and enough of them stretch the round
/// past the interval and slow detection down for every live instance.
#[tokio::test]
async fn an_instance_whose_handshake_went_stale_is_not_polled() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "stale-app", 2, true);
        let stale = now_secs() - proxy.config.proxy.timeouts.handshake_stale.as_secs() - 60;
        proxy.handshake_cache.set_for_test(BTreeMap::from([
            (test_pubkey("stale-app-key-0"), now_secs()),
            (test_pubkey("stale-app-key-1"), stale),
        ]));
    }

    let targets = crate::proxy::health_check::select_targets(&state.proxy);
    let ids = targets.iter().map(|t| t.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids, vec!["stale-app-0"]);
}

/// A CVM that just registered has not completed a handshake yet. Absent is not
/// the same as stale, and reading it that way would mean an instance is never
/// polled until it has already carried traffic.
#[tokio::test]
async fn an_instance_with_no_handshake_yet_is_still_polled() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "fresh-app", 1, true);
        proxy.handshake_cache.set_for_test(BTreeMap::new());
    }

    let targets = crate::proxy::health_check::select_targets(&state.proxy);
    assert_eq!(
        targets.len(),
        1,
        "a CVM with no handshake yet must be polled"
    );
}

/// An app that never opted in cannot be gated on the answer, so asking would
/// only produce failures to misread.
#[tokio::test]
async fn an_app_that_did_not_opt_in_is_not_polled() {
    let state = create_test_state().await;
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "opt-out-app", 2, false);
    }

    assert!(crate::proxy::health_check::select_targets(&state.proxy).is_empty());
}

/// A round takes as long as its slowest instance, and a CVM can reboot inside
/// that window. The verdict polled from the previous boot must not land on the
/// new one -- it would let an instance whose containers are not up serve
/// immediately, which is the whole thing `Unknown` exists to prevent.
#[tokio::test]
async fn a_verdict_polled_before_a_reboot_is_not_applied_after_it() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "race-app", 1, true);

    // What the poller snapshotted at the start of the round.
    let polled = crate::proxy::health_check::Target {
        id: "race-app-0".to_string(),
        ip: proxy.state.instances["race-app-0"].ip,
        public_key: proxy.state.instances["race-app-0"].public_key.clone(),
        agent_token: None,
    };

    // The CVM reboots and re-registers mid-round.
    let rebooted_key = test_pubkey("race-app-key-0-second-boot");
    re_register(&mut proxy, "race-app-0", "race-app", &rebooted_key, true);
    assert_eq!(
        proxy.state.instances["race-app-0"].health(),
        HealthState::Unknown
    );

    // The in-flight poll finally lands.
    observe_from(&mut proxy, &polled, HealthState::Healthy);

    assert_eq!(
        proxy.state.instances["race-app-0"].health(),
        HealthState::Unknown,
        "the previous boot's verdict was applied to the new one"
    );
}

/// The IP can be reallocated to a different instance entirely, so it is checked
/// for the same reason the key is.
#[tokio::test]
async fn a_verdict_polled_from_a_stale_address_is_not_applied() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "addr-app", 1, true);

    let polled = crate::proxy::health_check::Target {
        id: "addr-app-0".to_string(),
        ip: "10.99.99.99".parse().unwrap(),
        public_key: proxy.state.instances["addr-app-0"].public_key.clone(),
        agent_token: None,
    };

    observe_from(&mut proxy, &polled, HealthState::Healthy);
    assert_eq!(
        proxy.state.instances["addr-app-0"].health(),
        HealthState::Unknown,
        "a verdict polled from an address this instance no longer has was applied"
    );
}

/// The debug registration path has no CVM to ask, so it reports nothing about
/// the capability. It must not be able to take a real instance out of polling
/// for good by re-registering its id.
#[tokio::test]
async fn a_registration_that_reports_no_capability_leaves_it_alone() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "debug-app", 1, true);
    observe(&mut proxy, "debug-app-0", HealthState::Healthy);

    proxy
        .new_client_by_id(
            "debug-app-0",
            "debug-app",
            &test_pubkey("debug-app-key-0"),
            "",
            ReportedCapabilities {
                port_policy: Some(policy(false, &[])),
                health_check: None,
                agent_token: None,
                wg_preshared_key: None,
            },
        )
        .unwrap();

    assert!(
        proxy.state.instances["debug-app-0"].health_check(),
        "a caller with nothing to say must not clear the declaration"
    );
    assert_eq!(
        proxy.state.instances["debug-app-0"].health(),
        HealthState::Healthy,
        "and must not reset the verdict either"
    );
}

/// A different capability means a different image, so the verdict belongs to
/// something that is no longer running even if the key survived.
#[tokio::test]
async fn a_changed_health_capability_resets_health() {
    let state = create_test_state().await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "swap-app", 1, true);
    observe(&mut proxy, "swap-app-0", HealthState::Healthy);

    re_register(
        &mut proxy,
        "swap-app-0",
        "swap-app",
        &test_pubkey("swap-app-key-0"),
        false,
    );

    assert_eq!(
        proxy.state.instances["swap-app-0"].health(),
        HealthState::Ungated
    );
}

/// Turning polling off must restore the old behaviour exactly. Nothing ever
/// leaves `Unknown` once the poller is not running, and in a fleet that also
/// has apps which never opted in -- `Ungated`, which counts as healthy -- the
/// filter would otherwise drop every opted-in instance, forever.
#[tokio::test]
async fn disabling_polling_keeps_both_old_and_new_instances_eligible() {
    let state = create_test_state_with(|config| config.proxy.health_check.enabled = false).await;
    let mut proxy = state.lock();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // One legacy instance and one that declares the endpoint but, with the
    // poller off, will never answer.
    let mut handshakes = BTreeMap::new();
    for (index, has_endpoint) in [false, true].into_iter().enumerate() {
        let id = format!("off-app-{index}");
        let key = test_pubkey(&format!("off-app-key-{index}"));
        proxy
            .new_client_by_id(
                &id,
                "off-app",
                &key,
                "",
                ReportedCapabilities {
                    port_policy: Some(policy(false, &[])),
                    health_check: Some(has_endpoint),
                    agent_token: None,
                    wg_preshared_key: None,
                },
            )
            .unwrap();
        handshakes.insert(key, now);
    }
    proxy.handshake_cache.set_for_test(handshakes);

    assert_eq!(
        proxy.state.instances["off-app-1"].health(),
        HealthState::Unknown,
        "the state is still tracked; it just must not be allowed to gate"
    );
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("off-app").unwrap()).len(),
        2,
        "with polling disabled every instance stays eligible"
    );
}

/// Health is this node's own observation and WaveKV does not carry it. A sync
/// round must not reset it, or the whole fleet drops to `Unknown` every time a
/// peer writes anything.
#[tokio::test]
async fn a_kv_reload_does_not_reset_this_node_s_health_observations() {
    let state = create_test_state().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut proxy = state.lock();
        register_instances(&mut proxy, "sync-app", 2, true);
        observe(&mut proxy, "sync-app-0", HealthState::Healthy);
        observe(&mut proxy, "sync-app-1", HealthState::Unhealthy);
    }

    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let mut proxy = state.lock();
    assert_eq!(
        proxy.state.instances["sync-app-0"].health(),
        HealthState::Healthy
    );
    assert_eq!(
        proxy.state.instances["sync-app-1"].health(),
        HealthState::Unhealthy
    );
    proxy.handshake_cache.set_for_test(BTreeMap::from([
        (test_pubkey("sync-app-key-0"), now),
        (test_pubkey("sync-app-key-1"), now),
    ]));
    assert_eq!(
        selected_ids(&proxy.select_top_n_hosts("sync-app").unwrap()),
        vec!["sync-app-0"]
    );
}

/// The two selection paths share `retain_healthy` but each decides for itself
/// whether health is allowed to gate, so a refactor could easily fix one and
/// miss the other. This pins the combination the other disabled-polling test
/// does not reach.
///
/// The fleet is deliberately mixed. With two `Unknown` instances the fail-open
/// branch keeps both regardless, so the switch is never reached and the test
/// passes whether or not the code under test still exists -- which is exactly
/// what it did before, verified by deleting the check and watching every test
/// still pass. One healthy peer makes the retain find something to keep and
/// forces the filter to actually run.
#[tokio::test]
async fn disabling_polling_also_keeps_the_random_path_open() {
    let state = create_test_state_with(|config| {
        config.proxy.health_check.enabled = false;
        config.proxy.connect_top_n = 0;
    })
    .await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "off-rand-app", 2, true);
    observe(&mut proxy, "off-rand-app-0", HealthState::Healthy);

    // One is healthy and one is `Unknown`, so with polling on the `Unknown` one
    // would be filtered out rather than saved by fail-open. With polling off
    // both must stay selectable.
    assert_eq!(
        proxy.state.instances["off-rand-app-0"].health(),
        HealthState::Healthy
    );
    assert_eq!(
        proxy.state.instances["off-rand-app-1"].health(),
        HealthState::Unknown
    );

    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let picked = selected_ids(&proxy.select_top_n_hosts("off-rand-app").unwrap());
        assert_eq!(picked.len(), 1, "the random path returns a single host");
        seen.insert(picked[0].clone());
    }
    assert_eq!(
        seen.len(),
        2,
        "both instances must remain reachable, got {seen:?}"
    );
}

/// `connect_top_n = 0` takes the random path, which filters separately.
#[tokio::test]
async fn the_random_selection_path_honours_health_and_fails_open() {
    let state = create_test_state_with(|config| config.proxy.connect_top_n = 0).await;
    let mut proxy = state.lock();
    register_instances(&mut proxy, "rand-app", 2, true);
    observe(&mut proxy, "rand-app-0", HealthState::Unhealthy);
    observe(&mut proxy, "rand-app-1", HealthState::Healthy);

    for _ in 0..16 {
        assert_eq!(
            selected_ids(&proxy.select_top_n_hosts("rand-app").unwrap()),
            vec!["rand-app-1"]
        );
    }

    // With nothing healthy left, the random path must fail open too.
    observe(&mut proxy, "rand-app-1", HealthState::Unhealthy);
    for _ in 0..16 {
        assert_eq!(
            proxy.select_top_n_hosts("rand-app").unwrap().len(),
            1,
            "fail-open should still yield a host on the random path"
        );
    }
}

/// Write a record straight into the KV store, bypassing registration, the way
/// a peer's sync round would.
fn sync_from_peer(state: &TestState, instance_id: &str, ip: &str, public_key: &str) {
    sync_from_peer_at(state, instance_id, ip, public_key, 1);
}

fn sync_from_peer_at(
    state: &TestState,
    instance_id: &str,
    ip: &str,
    public_key: &str,
    reg_time: u64,
) {
    state
        .kv_store
        .sync_instance(
            instance_id,
            &InstanceRecord {
                app_id: "peer-app".to_string(),
                ip: ip.parse().unwrap(),
                public_key: public_key.to_string(),
                reg_time,
                port_policy: None,
                port_policy_hash: String::new(),
                health_check: Some(false),
                agent_token: None,
                wg_preshared_key: None,
            },
        )
        .unwrap();
}

/// A local registration that loses an IP conflict to an older peer record is
/// kept through its grace period, so two live instances share the address for
/// a while. Dropping the loser must not free the address the winner still uses.
#[tokio::test]
async fn forgetting_a_conflict_loser_keeps_the_winners_ip_allocated() {
    let state = create_test_state().await;
    let ip = state
        .lock()
        .new_client_by_id(
            "local",
            "local-app",
            &test_pubkey("local-key"),
            "",
            Default::default(),
        )
        .unwrap()
        .ip;
    sync_from_peer_at(&state, "peer", &ip.to_string(), &test_pubkey("peer-key"), 1);
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    {
        let proxy = state.lock();
        assert_eq!(proxy.state.instances["peer"].ip, ip);
        assert_eq!(proxy.state.instances["local"].ip, ip);
    }
    state.proxy.remove_cvm("local").unwrap();

    let next = state
        .lock()
        .new_client_by_id(
            "next",
            "next-app",
            &test_pubkey("next-key"),
            "",
            Default::default(),
        )
        .unwrap();
    assert_ne!(next.ip, ip, "handed out an IP a live instance still holds");
}

#[tokio::test]
async fn a_poisoned_peer_record_costs_only_its_own_instance() {
    let state = create_test_state().await;
    sync_from_peer(&state, "good", "10.0.0.41", &test_pubkey("good-key"));
    // A key `wg` refuses makes `wg syncconf` reject the entire config file, so
    // this record must never reach ProxyState or the rendered peer list.
    sync_from_peer(
        &state,
        "poisoned",
        "10.0.0.42",
        "not-a-key\nEndpoint = 1.2.3.4:1",
    );
    // The gateway's own wg address, claimed by an instance.
    sync_from_peer(
        &state,
        "steals-gateway-ip",
        "10.0.0.1",
        &test_pubkey("other"),
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert!(proxy.state.instances.contains_key("good"));
    assert!(!proxy.state.instances.contains_key("poisoned"));
    assert!(!proxy.state.instances.contains_key("steals-gateway-ip"));

    let rendered = proxy.generate_wg_config().unwrap();
    assert!(rendered.contains(&test_pubkey("good-key")));
    assert!(!rendered.contains("Endpoint = 1.2.3.4:1"));
}

#[tokio::test]
async fn a_cvm_registered_on_another_node_becomes_a_wg_peer_here() {
    let state = create_test_state().await;
    // What a peer node allocated out of its own slice. The `test-run` suites
    // give each node a /24 of its own, so a peer's address
    // is outside this node's pool *and* outside its interface network — yet
    // every CVM is handed every gateway as a WireGuard server, so this node
    // still has to carry it.
    let peer_ip = "10.0.42.5";
    assert!(!state.config.wg.is_valid_client_ip(peer_ip.parse().unwrap()));
    sync_from_peer(&state, "peer-node-cvm", peer_ip, &test_pubkey("far"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert!(
        proxy.state.instances.contains_key("peer-node-cvm"),
        "refusing a peer node's instance leaves each gateway serving only its own CVMs"
    );
    let rendered = proxy.generate_wg_config().unwrap();
    assert!(rendered.contains(peer_ip), "peer missing from wg.conf");
}

#[tokio::test]
async fn an_instance_deleted_on_another_node_stops_being_routable_here() {
    let state = create_test_state().await;
    sync_from_peer(
        &state,
        "peer-instance",
        "10.0.0.40",
        &test_pubkey("peer-key"),
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.lock().state.instances.contains_key("peer-instance"));

    // The remote node recycled the CVM; until the deletion is applied locally
    // the deregistered instance keeps receiving proxied traffic.
    state
        .kv_store
        .sync_delete_instance("peer-instance")
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert!(!proxy.state.instances.contains_key("peer-instance"));
    assert!(!proxy.state.apps.contains_key("peer-app"));
    assert!(!proxy
        .state
        .allocated_addresses
        .contains(&"10.0.0.40".parse().unwrap()));
}

/// Whether this node's ephemeral observations of `instance_id` are live.
fn observations_are_live(state: &TestState, instance_id: &str) -> (bool, bool) {
    let node = state.kv_store.my_node_id();
    let store = state.kv_store.ephemeral().read();
    let live = |key: String| store.get(&key).is_some_and(|entry| !entry.is_deleted());
    (
        live(crate::kv::keys::conn(instance_id, node)),
        live(crate::kv::keys::handshake(instance_id, node)),
    )
}

/// A delete can only withdraw the deleting node's own `conn/` and `handshake/`
/// keys -- those are the only ones it owns. Every other node has to withdraw
/// its own when it learns of the deletion, or its observation of a CVM that no
/// longer exists is never collected: nothing else iterates those prefixes, and
/// the recycle loop cannot see an instance it has already dropped from memory.
#[tokio::test]
async fn learning_of_a_remote_deletion_withdraws_this_nodes_observations() {
    let state = create_test_state().await;
    sync_from_peer(
        &state,
        "peer-instance",
        "10.0.0.40",
        &test_pubkey("peer-key"),
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    // This node has been watching it, as every node in the cluster does.
    state.kv_store.sync_connections("peer-instance", 4).unwrap();
    state
        .kv_store
        .sync_instance_handshake("peer-instance", 1)
        .unwrap();
    assert_eq!(observations_are_live(&state, "peer-instance"), (true, true));

    // The tombstone arrives through sync: the peer withdrew its own keys, not
    // ours. Written directly rather than through `sync_delete_instance`, which
    // is what the *deleting* node calls.
    state
        .kv_store
        .persistent()
        .write()
        .delete(crate::kv::keys::inst("peer-instance"))
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    assert!(!state.lock().state.instances.contains_key("peer-instance"));
    assert_eq!(
        observations_are_live(&state, "peer-instance"),
        (false, false),
        "this node's observations must not outlive the instance they describe"
    );
}

/// A sync merge holding the KV store must not stall routing while the reload
/// withdraws this node's observations of a remotely deleted instance.
#[tokio::test]
async fn a_remote_deletion_withdraws_observations_off_the_routing_lock() {
    let state = create_test_state().await;
    sync_from_peer(
        &state,
        "peer-instance",
        "10.0.0.40",
        &test_pubkey("peer-key"),
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    state
        .kv_store
        .persistent()
        .write()
        .delete(crate::kv::keys::inst("peer-instance"))
        .unwrap();

    // Stand in for a sync merge holding the store.
    let store_held = state.kv_store().ephemeral().write();
    let proxy = state.proxy.clone();
    let reload = std::thread::spawn(move || {
        reload_instances_from_kv_store(&proxy, &proxy.kv_store.clone()).unwrap()
    });
    std::thread::sleep(std::time::Duration::from_millis(200));

    let routing = state
        .proxy
        .state
        .try_lock()
        .expect("the routing lock is held while the reload waits on the KV store");
    assert!(
        !routing.state.instances.contains_key("peer-instance"),
        "test is vacuous: the reload never got past the routing table"
    );
    drop(routing);
    drop(store_held);
    reload.join().unwrap();
}

/// A sync merge holding the KV store must not stall routing while the recycle
/// reads each instance's global last-seen.
#[tokio::test]
async fn recycling_reads_last_seen_off_the_routing_lock() {
    let state = create_test_state_with(|config| config.recycle.timeout = Duration::ZERO).await;
    state
        .lock()
        .new_client_by_id(
            "inst-stale",
            "app-stale",
            &test_pubkey("pubkey-stale"),
            "hash-stale",
            Default::default(),
        )
        .unwrap();

    // Stand in for a sync merge holding the store.
    let store_held = state.kv_store().ephemeral().write();
    let proxy = state.proxy.clone();
    let recycle = std::thread::spawn(move || proxy.recycle());
    std::thread::sleep(std::time::Duration::from_millis(200));

    assert!(
        !recycle.is_finished(),
        "test is vacuous: the recycle never reached a KV read"
    );
    assert!(
        state.proxy.state.try_lock().is_ok(),
        "the routing lock is held while the recycle waits on the KV store"
    );
    drop(store_held);
    recycle.join().unwrap().unwrap();
    assert!(!state.lock().state.instances.contains_key("inst-stale"));
}

#[tokio::test]
async fn proxy_state_adopts_the_wavekv_winner_regardless_of_value_reg_time() {
    let state = create_test_state().await;
    sync_from_peer_at(
        &state,
        "contended",
        "10.0.0.40",
        &test_pubkey("old-key"),
        300,
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    state
        .lock()
        .state
        .instances
        .get("contended")
        .unwrap()
        .connections
        .store(7, Ordering::Relaxed);

    // This is the value WaveKV selected using its own entry metadata. Its
    // payload timestamp is older, so comparing reg_time again would leave the
    // data plane permanently materializing a losing value.
    sync_from_peer_at(
        &state,
        "contended",
        "10.0.0.41",
        &test_pubkey("winner-key"),
        100,
    );
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    let instance = &proxy.state.instances["contended"];
    assert_eq!(instance.ip, "10.0.0.41".parse::<Ipv4Addr>().unwrap());
    assert_eq!(instance.public_key, test_pubkey("winner-key"));
    assert_eq!(encode_ts(instance.reg_time), 100);
    assert_eq!(instance.num_connections(), 7);
    assert!(!proxy
        .state
        .allocated_addresses
        .contains(&"10.0.0.40".parse().unwrap()));
}

#[tokio::test]
async fn a_local_registration_survives_a_reload_that_cannot_see_it_yet() {
    let state = create_test_state().await;
    state
        .lock()
        .new_client_by_id(
            "fresh",
            "fresh-app",
            &test_pubkey("fresh-key"),
            "",
            Default::default(),
        )
        .unwrap();
    // Stand in for a KV write that failed: the instance exists locally only.
    // Evicting it would black-hole a live CVM until it re-registers.
    state
        .kv_store
        .persistent()
        .write()
        .delete(crate::kv::keys::inst("fresh"))
        .unwrap();

    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.lock().state.instances.contains_key("fresh"));
}

#[tokio::test]
async fn a_record_that_stops_validating_keeps_the_instance_it_describes() {
    let state = create_test_state().await;
    sync_from_peer(&state, "peer-instance", "10.0.0.40", &test_pubkey("good"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.lock().state.instances.contains_key("peer-instance"));

    // A peer overwrites the record with one this node refuses. "I cannot read
    // your current state" is not "you were deleted": the last known-good state
    // keeps the CVM reachable until a usable record or a real deletion arrives.
    sync_from_peer(&state, "peer-instance", "10.0.0.40", "not-a-key");
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    let instance = proxy
        .state
        .instances
        .get("peer-instance")
        .expect("a rejected record must not evict the instance");
    assert_eq!(instance.public_key, test_pubkey("good"));
    assert!(proxy.generate_wg_config().unwrap().contains("10.0.0.40"));
}

#[tokio::test]
async fn an_undecodable_record_keeps_the_instance_it_describes() {
    let state = create_test_state().await;
    sync_from_peer(&state, "peer-instance", "10.0.0.40", &test_pubkey("good"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    // A torn write, or a record written by a build whose schema this one cannot
    // read. Folding that into "absent" would let a rolling upgrade evict every
    // instance the newer nodes registered.
    state
        .kv_store
        .persistent()
        .write()
        .put(
            crate::kv::keys::inst("peer-instance"),
            b"not-messagepack".to_vec(),
        )
        .unwrap();
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    assert!(state.lock().state.instances.contains_key("peer-instance"));
}

#[tokio::test]
async fn an_operator_can_remove_a_cvm_whose_kv_record_is_unreadable() {
    let state = create_test_state().await;
    sync_from_peer(&state, "peer-instance", "10.0.0.40", &test_pubkey("good"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    state
        .kv_store
        .persistent()
        .write()
        .put(
            crate::kv::keys::inst("peer-instance"),
            b"not-messagepack".to_vec(),
        )
        .unwrap();

    let removal = state.proxy.remove_cvm("peer-instance").unwrap();
    assert!(removal.record_existed);
    assert!(removal.removed_locally);
    assert!(!state.lock().state.instances.contains_key("peer-instance"));
    let loaded = state.kv_store.load_all_instances();
    assert!(!loaded.decoded.contains_key("peer-instance"));
    assert!(!loaded.undecodable.contains_key("peer-instance"));

    // The recovery operation is safe to retry after a timeout or lost reply,
    // and the retry tells the operator there was nothing left to remove.
    let retry = state.proxy.remove_cvm("peer-instance").unwrap();
    assert!(!retry.record_existed);
    assert!(!retry.removed_locally);
}

/// A removal that raced a peer's, or one whose earlier attempt died between
/// the tombstone and the telemetry keys, leaves `conn/`/`handshake/` records
/// with no instance behind them. Nothing garbage-collects those, so re-issuing
/// the removal has to sweep them up rather than stop at "no record to delete".
#[tokio::test]
async fn removing_a_cvm_clears_its_telemetry_even_with_no_record_left() {
    let state = create_test_state().await;
    state.kv_store.sync_connections("orphan", 3).unwrap();
    state.kv_store.sync_instance_handshake("orphan", 1).unwrap();
    assert_eq!(
        observations_are_live(&state, "orphan"),
        (true, true),
        "seeded telemetry records should be live"
    );

    // No `inst/` record exists, so the removal reports nothing was there --
    // and still deletes both telemetry records.
    let removal = state.proxy.remove_cvm("orphan").unwrap();
    assert!(!removal.record_existed);
    assert!(!removal.removed_locally);
    let leaked = live_keys_naming(&state, "orphan");
    assert!(leaked.is_empty(), "left behind: {leaked:?}");
}

#[tokio::test]
async fn removing_an_unknown_cvm_reports_that_nothing_existed() {
    let state = create_test_state().await;

    // A mistyped instance_id must not be mistaken for a successful removal.
    let removal = state.proxy.remove_cvm("no-such-instance").unwrap();
    assert!(!removal.record_existed);
    assert!(!removal.removed_locally);
}

#[tokio::test]
async fn rejected_instance_records_are_visible_to_the_operator() {
    let state = create_test_state().await;
    sync_from_peer(&state, "peer-instance", "10.0.0.40", &test_pubkey("good"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.proxy.rejected_instances().is_empty());

    state
        .kv_store
        .persistent()
        .write()
        .put(
            crate::kv::keys::inst("peer-instance"),
            b"not-messagepack".to_vec(),
        )
        .unwrap();

    // The operator can see what is wrong — with the actual decode error, and
    // whether removal would also drop live routing — without grepping logs.
    let rejected = state.proxy.rejected_instances();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].rejected.instance_id, "peer-instance");
    assert!(format!("{:#}", rejected[0].rejected.reason).contains("corrupt record"));
    assert!(rejected[0].active_locally);

    // Once removed, the record no longer shows up as rejected.
    state.proxy.remove_cvm("peer-instance").unwrap();
    assert!(state.proxy.rejected_instances().is_empty());
}

#[tokio::test]
async fn an_operator_can_remove_a_decommissioned_node() {
    let state = create_test_state().await;
    let kv = &state.kv_store;
    kv.register_peer_url(7, "https://gw7.example.com:9202")
        .unwrap();
    kv.sync_node(
        7,
        &crate::kv::NodeData {
            uuid: b"gw7-uuid".to_vec(),
            url: "https://gw7.example.com:9202".to_string(),
            wg_public_key: String::new(),
            wg_endpoint: String::new(),
            wg_ip: String::new(),
        },
    )
    .unwrap();

    let removal = state.proxy.remove_node(7).unwrap();
    assert!(removal.record_existed);
    assert!(removal.removed_from_peer_set);
    assert!(kv.get_peer_url(7).is_none());
    assert!(
        kv.is_peer_removed(7),
        "removal leaves the durable marker the sync lockout reads"
    );
    assert!(!kv.load_all_nodes().contains_key(&7));
    let peers = kv.persistent().read().status().peers;
    assert!(!peers.iter().any(|peer| peer.id == 7));

    // The recovery operation is safe to retry after a timeout or lost reply,
    // and the retry tells the operator there was nothing left to remove.
    let retry = state.proxy.remove_node(7).unwrap();
    assert!(!retry.record_existed);
    assert!(!retry.removed_from_peer_set);

    // A node known only by its sync address (registered via SetNodeUrl but
    // never booted) still reports record_existed.
    kv.register_peer_url(8, "https://gw8.example.com:9202")
        .unwrap();
    let removal = state.proxy.remove_node(8).unwrap();
    assert!(removal.record_existed);
}

#[tokio::test]
async fn a_node_cannot_remove_itself() {
    let state = create_test_state().await;
    let my_id = state.proxy.config.sync.node_id;
    assert!(state.proxy.remove_node(my_id).is_err());
}

#[tokio::test]
async fn peers_prune_nodes_removed_on_another_gateway() {
    let state = create_test_state().await;
    let kv = &state.kv_store;

    // Simulate observing a removal performed elsewhere: the __peer_addr
    // tombstone arrives via replication, not through this node's admin API.
    kv.register_peer_url(9, "https://gw9.example.com:9202")
        .unwrap();
    kv.persistent()
        .write()
        .delete(crate::kv::keys::peer_addr(9))
        .unwrap();
    kv.prune_removed_peers();
    let peers = kv.persistent().read().status().peers;
    assert!(!peers.iter().any(|peer| peer.id == 9));

    // A peer whose address record was never written is not dropped:
    // bootstrap can add a peer before its address has synced in.
    kv.add_peer(11).unwrap();
    kv.prune_removed_peers();
    let peers = kv.persistent().read().status().peers;
    assert!(peers.iter().any(|peer| peer.id == 11));
}

/// Another node's status arrives with its own sync requests, before this node
/// has any peer. Discovery has to go on until it does, without hurrying a
/// bootnode that stays down.
#[tokio::test(start_paused = true)]
async fn bootnode_discovery_goes_on_until_there_is_a_peer() {
    let dir = tempfile::tempdir().unwrap();
    let kv = KvStore::new(1, vec![], dir.path(), None).unwrap();
    kv.set_node_status(2, NodeStatus::Up).unwrap();

    let start = tokio::time::Instant::now();
    let mut attempts = vec![];
    retry_until_peered(&kv, || {
        attempts.push(start.elapsed().as_secs());
        let result = match attempts.len() {
            7 => kv.register_peer_url(2, "https://gw2.example.com:9202"),
            _ => Err(anyhow::anyhow!("the bootnode is down")),
        };
        async { result }
    })
    .await;

    assert_eq!(attempts, [0, 10, 30, 70, 130, 190, 250]);
    assert!(kv.peer_ids().contains(&2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_node_reports_peer_membership_despite_a_racing_watcher() {
    let state = create_test_state().await;
    let kv = state.kv_store.clone();

    // The production watch tasks prune the peer set as soon as either signal
    // lands: the __peer_addr tombstone wakes the address watcher, and the
    // removal marker -- written first -- wakes the marker watcher.
    // remove_node must capture membership before writing anything, or the
    // answer it returns would depend on which of the racers gets there
    // first. Both watchers are driven here at full speed; the marker one is
    // the sharper race, because the marker is remove_node's very first
    // write.
    let mut addr_rx = kv.watch_peer_addrs();
    let kv_for_addrs = kv.clone();
    let addr_watcher = tokio::spawn(async move {
        while addr_rx.changed().await.is_ok() {
            kv_for_addrs.prune_removed_peers();
        }
    });
    let mut marker_rx = kv.watch_peer_removed();
    let kv_for_markers = kv.clone();
    let marker_watcher = tokio::spawn(async move {
        while marker_rx.changed().await.is_ok() {
            kv_for_markers.prune_removed_peers();
        }
    });

    for node_id in 100..120 {
        kv.register_peer_url(node_id, "https://gw.example.com:9202")
            .unwrap();
        let removal = state.proxy.remove_node(node_id).unwrap();
        assert!(removal.record_existed);
        assert!(
            removal.removed_from_peer_set,
            "node {node_id}: membership must be captured before the first write lands"
        );
        let peers = kv.persistent().read().status().peers;
        assert!(!peers.iter().any(|peer| peer.id == node_id));
    }

    addr_watcher.abort();
    marker_watcher.abort();
}

#[tokio::test]
async fn a_zt_domain_with_a_corrupt_config_can_still_be_deleted() {
    let state = create_test_state().await;
    let kv = &state.kv_store;

    kv.persistent()
        .write()
        .put(
            crate::kv::keys::zt_domain_config("bad.example.com"),
            b"not-messagepack".to_vec(),
        )
        .unwrap();

    // The corrupt record is invisible to reads, but must still be deletable —
    // otherwise it would be permanently stuck.
    assert!(kv.get_zt_domain_config("bad.example.com").is_none());
    assert!(kv.zt_domain_config_exists("bad.example.com"));

    kv.delete_zt_domain_config("bad.example.com").unwrap();
    assert!(!kv.zt_domain_config_exists("bad.example.com"));
}

#[tokio::test]
async fn an_instance_that_lost_an_ip_conflict_stops_being_routable() {
    let state = create_test_state().await;
    sync_from_peer_at(&state, "loser", "10.0.0.40", &test_pubkey("loser"), 300);
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.lock().state.instances.contains_key("loser"));

    // An older registration claims the same IP. Unlike an unreadable record,
    // this one is readable and says the address belongs to someone else, so
    // the loser has to go: two peers on one IP is a config `wg` will not load.
    sync_from_peer_at(&state, "winner", "10.0.0.40", &test_pubkey("winner"), 100);
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    let proxy = state.lock();
    assert!(!proxy.state.instances.contains_key("loser"));
    assert!(proxy.state.instances.contains_key("winner"));
}

#[tokio::test]
async fn a_future_dated_registration_cannot_park_itself_in_the_data_plane() {
    let state = create_test_state().await;
    // Both the removal pass and `recycle()` age instances with
    // `elapsed().unwrap_or_default()`, which reads a future `reg_time` as zero
    // age — an instance dated forward would survive deletion and recycling
    // alike until this process restarts.
    let far_future = now_secs() + 365 * 24 * 3600;
    sync_from_peer_at(&state, "zombie", "10.0.0.40", &test_pubkey("z"), far_future);
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();

    assert!(!state.lock().state.instances.contains_key("zombie"));
}

#[tokio::test]
async fn a_stuck_bad_record_is_reported_once_and_again_when_it_recovers() {
    let state = create_test_state().await;
    sync_from_peer(&state, "peer-instance", "10.0.0.40", "not-a-key");

    // A record is refused for what it contains, so it stays refused until
    // someone rewrites it. `reported_rejections` is what keeps the reload from
    // re-emitting the same `error!` on every round: a reason already in the map
    // is not logged again, so a second identical reload must leave it untouched.
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    let first = state.lock().reported_rejections.clone();
    assert_eq!(first.len(), 1);
    assert!(first["peer-instance"].contains("public key"));

    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert_eq!(state.lock().reported_rejections, first);

    // Recovery is a transition too, and clearing the entry is what lets a
    // later relapse be reported instead of silently swallowed.
    sync_from_peer(&state, "peer-instance", "10.0.0.40", &test_pubkey("good"));
    reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
    assert!(state.lock().reported_rejections.is_empty());
}

/// The GC trigger is a pure function of the replicated write count and the
/// shared pace, so every node in a cluster crosses each collection boundary
/// together without reading a clock. The digest covers tombstones, so a node
/// that has collected and one that has not look diverged to wavekv's detector,
/// which forces a full re-exchange; nodes collecting on their own phase would
/// pay that every cycle.
#[test]
fn tombstone_collection_triggers_on_write_count_boundaries_not_on_time() {
    let w = |persistent, ephemeral| ReplicatedWrites {
        persistent,
        ephemeral,
    };

    // Never collected: due regardless of the count — the backlog case, where a
    // store that never writes again would otherwise never shed the tombstones
    // it already holds.
    assert!(tombstone_collection_due(None, w(0, 0), 100));

    // Inside the boundary nothing is due, no matter how much time has passed.
    assert!(!tombstone_collection_due(Some(w(50, 0)), w(99, 0), 100));
    // Crossing it is what makes collection due, on either store.
    assert!(tombstone_collection_due(Some(w(50, 0)), w(100, 0), 100));
    assert!(tombstone_collection_due(Some(w(50, 0)), w(50, 100), 100));

    // Two nodes whose views of the same state are a beat apart agree on every
    // boundary: whichever sees the crossing later still sees it.
    let earlier = w(99, 0);
    let later = w(101, 0);
    assert!(!tombstone_collection_due(Some(w(50, 0)), earlier, 100));
    assert!(tombstone_collection_due(Some(w(50, 0)), later, 100));

    // Digest repair can lower an ack; a count that stepped back is not due
    // until it crosses the next boundary again.
    assert!(!tombstone_collection_due(Some(w(100, 0)), w(90, 0), 100));
}

/// A sync merge holding the KV store must not stall routing via `refresh_state`.
#[tokio::test]
async fn refreshing_state_leaves_the_routing_lock_free_while_it_writes_to_the_kv_store() {
    use std::sync::atomic::AtomicBool;

    let state = create_test_state().await;

    // Stand in for a sync merge holding the store.
    let _store_held = state.kv_store().ephemeral().write();

    let finished = std::sync::Arc::new(AtomicBool::new(false));
    let proxy = state.proxy.clone();
    let done = finished.clone();
    std::thread::spawn(move || {
        let _ = proxy.refresh_state();
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(200));

    assert!(
        !finished.load(Ordering::SeqCst),
        "test is vacuous: the refresh never reached a KV write"
    );
    assert!(
        state.proxy.state.try_lock().is_ok(),
        "the routing lock is held while the refresh waits on the KV store"
    );
}

#[tokio::test]
async fn a_peer_gateway_address_inside_this_nodes_pool_is_detected() {
    let state = create_test_state().await;
    let wg = &state.config.wg;
    let node = |wg_ip: &str| crate::kv::NodeData {
        uuid: Vec::new(),
        url: String::new(),
        wg_public_key: String::new(),
        wg_endpoint: String::new(),
        wg_ip: wg_ip.to_string(),
    };
    let in_pool = wg
        .client_ip_range
        .hosts()
        .find(|ip| wg.is_valid_client_ip(*ip))
        .unwrap();
    let my_id = state.config.sync.node_id;
    let nodes = BTreeMap::from([
        // This node's own address never counts.
        (my_id, node(&format!("{in_pool}/24"))),
        (my_id + 1, node(&format!("{in_pool}/24"))),
        // A bare address, as well as the `Ipv4Net` form this node writes.
        (my_id + 2, node(&in_pool.to_string())),
        (my_id + 3, node("192.0.2.1/24")),
        (my_id + 4, node("not an address")),
    ]);
    assert_eq!(
        peer_addresses_in_pool(wg, my_id, &nodes),
        BTreeSet::from([(my_id + 1, in_pool), (my_id + 2, in_pool)])
    );
}

mod wg_key_proof_policy {
    use super::*;

    const CLIENT_SK: &str = "WCwzH5ldiytV13648mAYDqvo3TJ7oVO0uk6a+PQRaFM=";
    const CLIENT_PK: &str = "un2Su94T3QglHE4DiL4ZrZ2iCIDhZlF2cS71h1pXUlo=";
    const GATEWAY_SK: &str = "aP33GjsVN0Pz8E4gsggEIjf7Z3f+g2Pn6/+5QMnG0GI=";
    const GATEWAY_PK: &str = "yZccXHB08kzYxfvKq/OXUiGSOwpSTrvZuQ05XmxA5wI=";

    fn app_info() -> AppInfo {
        AppInfo {
            app_id: vec![1; 20],
            compose_hash: vec![],
            instance_id: vec![2; 20],
            device_id: vec![],
            mr_system: [0; 32],
            mr_aggregated: [0; 32],
            os_image_hash: vec![],
            key_provider_info: vec![],
            init_script_hashes: None,
        }
    }

    fn request(proof: Option<dstack_gateway_rpc::WgKeyProof>) -> RegisterCvmRequest {
        RegisterCvmRequest {
            client_public_key: CLIENT_PK.to_string(),
            wg_key_proof: proof,
            ..Default::default()
        }
    }

    fn proof_for(app_info: &AppInfo) -> dstack_gateway_rpc::WgKeyProof {
        wg_key_proof::compute(
            CLIENT_SK,
            GATEWAY_PK,
            &app_info.app_id,
            &app_info.instance_id,
        )
        .unwrap()
    }

    fn check(require: bool, proof: Option<dstack_gateway_rpc::WgKeyProof>) -> Result<()> {
        ensure_wg_key_proof(require, GATEWAY_SK, &request(proof), &app_info(), "test")
    }

    #[test]
    fn accepts_valid_proof() {
        check(false, Some(proof_for(&app_info()))).unwrap();
        check(true, Some(proof_for(&app_info()))).unwrap();
    }

    #[test]
    fn accepts_missing_or_invalid_proof_when_not_required() {
        check(false, None).unwrap();
        let other_instance = AppInfo {
            instance_id: vec![3; 20],
            ..app_info()
        };
        check(false, Some(proof_for(&other_instance))).unwrap();
    }

    #[test]
    fn rejects_missing_proof_when_required() {
        let err = check(true, None).unwrap_err();
        assert!(format!("{err:#}").contains("sent none"), "{err:#}");
    }

    #[test]
    fn rejects_invalid_proof_when_required() {
        let other_instance = AppInfo {
            instance_id: vec![3; 20],
            ..app_info()
        };
        assert!(check(true, Some(proof_for(&other_instance))).is_err());

        let mut forged = proof_for(&app_info());
        forged.mac[0] ^= 1;
        assert!(check(true, Some(forged)).is_err());

        // A proof made for another gateway node is refused, not misverified.
        let mut elsewhere = proof_for(&app_info());
        elsewhere.gateway_public_key = CLIENT_PK.to_string();
        let err = check(true, Some(elsewhere)).unwrap_err();
        assert!(
            format!("{err:#}").contains("targets gateway key"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn the_stored_policy_decides_and_a_corrupt_one_requires_proofs() {
        let state = create_test_state().await;
        assert!(!state.require_wg_key_proof(), "absent means not required");
        for require_key_proof in [true, false] {
            state
                .kv_store
                .set_wg_key_proof_config(&GlobalWgKeyProofConfig { require_key_proof })
                .unwrap();
            assert_eq!(state.require_wg_key_proof(), require_key_proof);
        }
        state
            .kv_store
            .persistent()
            .write()
            .put(
                crate::kv::keys::GLOBAL_WG_KEY_PROOF_CONFIG.to_string(),
                b"not-messagepack".to_vec(),
            )
            .unwrap();
        assert!(state.require_wg_key_proof());
    }

    #[tokio::test]
    async fn admin_set_and_get_round_trip() {
        use crate::admin_service::AdminRpcHandler;
        use dstack_gateway_rpc::{admin_server::AdminRpc, WgKeyProofConfig};

        let state = create_test_state().await;
        let admin = || {
            AdminRpcHandler::construct(CallContext::builder().state(&state.proxy).build()).unwrap()
        };
        assert!(
            !admin()
                .get_wg_key_proof_config()
                .await
                .unwrap()
                .require_key_proof
        );
        admin()
            .set_wg_key_proof_config(WgKeyProofConfig {
                require_key_proof: true,
            })
            .await
            .unwrap();
        assert!(
            admin()
                .get_wg_key_proof_config()
                .await
                .unwrap()
                .require_key_proof
        );
        assert!(state.require_wg_key_proof());
    }

    #[tokio::test]
    async fn ca_issued_cert_with_bad_quote_reaches_non_attestation_gateway_rpc() {
        use ra_tls::{
            attestation::{Attestation, AttestationQuote, AttestationVerifier, TdxQuote},
            cert::CertRequest,
            rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256},
        };

        let state = create_test_state().await;
        let cert_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let bad_att = Attestation {
            quote: AttestationQuote::DstackTdx(TdxQuote {
                quote: vec![1, 2, 3],
                event_log: vec![],
            }),
            runtime_events: vec![],
            report_data: [0; 64],
            config: String::new(),
            report: (),
        }
        .into_versioned();
        let cert = CertRequest::builder()
            .subject("gateway-peer")
            .key(&cert_key)
            .attestation(&bad_att)
            .app_id(&state.proxy.my_app_id)
            .build()
            .self_signed()
            .unwrap();
        let verifier = std::sync::Arc::new(AttestationVerifier::new_prod(None).unwrap());
        let client_att = ra_rpc::ClientAttestation::new(
            cert.der().to_vec(),
            cert_key.public_key_der(),
            verifier,
        );
        let handler = RpcHandler::construct(
            CallContext::builder()
                .state(&state.proxy)
                .attestation(client_att)
                .client_cert(ra_rpc::ClientCert::new(cert.der().to_vec()))
                .build(),
        )
        .unwrap();
        handler.ensure_from_gateway().unwrap();
    }
}

mod client_cert_extensions {
    use super::*;
    use ra_tls::{
        oids::{PHALA_RATLS_APP_ID, PHALA_RATLS_APP_INFO},
        rcgen::{CertificateParams, CustomExtension, KeyPair},
    };

    fn handler(state: &TestState, extensions: Vec<CustomExtension>) -> RpcHandler {
        let mut params = CertificateParams::default();
        params.custom_extensions = extensions;
        let cert = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        RpcHandler::construct(
            CallContext::builder()
                .state(&state.proxy)
                .client_cert(ClientCert::new(cert.der().to_vec()))
                .build(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn malformed_app_info_does_not_fall_back_to_attestation() {
        let state = create_test_state().await;
        let malformed =
            CustomExtension::from_oid_content(PHALA_RATLS_APP_INFO, b"not der".to_vec());
        let err = handler(&state, vec![malformed])
            .register_cvm(RegisterCvmRequest::default())
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("Failed to get extension"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn duplicate_app_id_is_rejected() {
        let state = create_test_state().await;
        let octet_string = [&[4, state.my_app_id.len() as u8], &state.my_app_id[..]].concat();
        let app_id = CustomExtension::from_oid_content(PHALA_RATLS_APP_ID, octet_string);
        handler(&state, vec![app_id.clone()])
            .ensure_from_gateway()
            .unwrap();
        handler(&state, vec![app_id.clone(), app_id])
            .ensure_from_gateway()
            .unwrap_err();
    }
}

mod wg_preshared_key_policy {
    use super::*;
    use crate::kv::GlobalWgPresharedKeyConfig;

    fn psk(byte: u8) -> WgPresharedKey {
        WgPresharedKey::from_bytes(&[byte; 32]).unwrap()
    }

    fn with_psk(key: Option<WgPresharedKey>) -> ReportedCapabilities {
        ReportedCapabilities {
            wg_preshared_key: key,
            ..Default::default()
        }
    }

    #[test]
    fn the_key_is_stored_only_when_the_policy_is_on() {
        let sent = [9u8; 32];
        assert_eq!(wg_preshared_key_to_store(false, &sent).unwrap(), None);
        assert_eq!(
            wg_preshared_key_to_store(true, &sent).unwrap(),
            Some(psk(9))
        );
        // A CVM that predates the field.
        assert_eq!(wg_preshared_key_to_store(true, &[]).unwrap(), None);
    }

    #[test]
    fn a_malformed_key_is_refused_whatever_the_policy() {
        for enabled in [false, true] {
            assert!(wg_preshared_key_to_store(enabled, &[9; 16]).is_err());
            assert!(wg_preshared_key_to_store(enabled, &[0; 32]).is_err());
        }
    }

    #[tokio::test]
    async fn the_stored_policy_decides_and_a_corrupt_one_uses_keys() {
        let state = create_test_state().await;
        assert!(!state.use_wg_preshared_keys(), "absent means off");
        for use_preshared_keys in [true, false] {
            state
                .kv_store
                .set_wg_preshared_key_config(&GlobalWgPresharedKeyConfig { use_preshared_keys })
                .unwrap();
            assert_eq!(state.use_wg_preshared_keys(), use_preshared_keys);
        }
        state
            .kv_store
            .persistent()
            .write()
            .put(
                crate::kv::keys::GLOBAL_WG_PRESHARED_KEY_CONFIG.to_string(),
                b"not-messagepack".to_vec(),
            )
            .unwrap();
        assert!(state.use_wg_preshared_keys());
    }

    #[tokio::test]
    async fn admin_set_and_get_round_trip() {
        use crate::admin_service::AdminRpcHandler;
        use dstack_gateway_rpc::{admin_server::AdminRpc, WgPresharedKeyConfig};

        let state = create_test_state().await;
        let admin = || {
            AdminRpcHandler::construct(CallContext::builder().state(&state.proxy).build()).unwrap()
        };
        let get = || async { admin().get_wg_preshared_key_config().await.unwrap() };
        assert_eq!(get().await.use_preshared_keys, Some(false));
        admin()
            .set_wg_preshared_key_config(WgPresharedKeyConfig {
                use_preshared_keys: Some(true),
            })
            .await
            .unwrap();
        assert!(admin()
            .set_wg_preshared_key_config(serde_json::from_str("{}").unwrap())
            .await
            .is_err());
        assert_eq!(get().await.use_preshared_keys, Some(true));
        assert!(state.use_wg_preshared_keys());
    }

    /// Turning the policy on is refused while a node would not render the key,
    /// including one rolled back to a build that rewrites `node/info` but not
    /// `node/features`. Turning it off always works.
    #[tokio::test]
    async fn turning_on_is_refused_while_a_node_lacks_support() {
        use crate::admin_service::AdminRpcHandler;
        use crate::kv::{keys, NodeData, NodeFeatures};
        use dstack_gateway_rpc::{admin_server::AdminRpc, WgPresharedKeyConfig};

        let state = create_test_state().await;
        let admin = || {
            AdminRpcHandler::construct(CallContext::builder().state(&state.proxy).build()).unwrap()
        };
        let config = |on| WgPresharedKeyConfig {
            use_preshared_keys: Some(on),
        };
        let boot_old_build = || {
            state
                .kv_store
                .sync_node(
                    7,
                    &NodeData {
                        uuid: b"gw7-uuid".to_vec(),
                        url: "https://gw7.example.com:9202".into(),
                        wg_public_key: test_pubkey("gw7"),
                        wg_endpoint: String::new(),
                        wg_ip: String::new(),
                    },
                )
                .unwrap()
        };
        assert!(state.kv_store.nodes_without_wg_preshared_keys().is_empty());

        boot_old_build();
        assert_eq!(state.kv_store.nodes_without_wg_preshared_keys(), [7]);
        let err = admin()
            .set_wg_preshared_key_config(config(true))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("[7]"), "{err:#}");
        assert!(!state.use_wg_preshared_keys());

        state
            .kv_store
            .persistent()
            .write()
            .put(
                keys::node_features(7),
                crate::kv::encode(&NodeFeatures::CURRENT).unwrap(),
            )
            .unwrap();
        admin()
            .set_wg_preshared_key_config(config(true))
            .await
            .unwrap();
        assert!(state.use_wg_preshared_keys());

        boot_old_build();
        assert_eq!(state.kv_store.nodes_without_wg_preshared_keys(), [7]);
        admin()
            .set_wg_preshared_key_config(config(false))
            .await
            .unwrap();
        assert!(admin()
            .set_wg_preshared_key_config(config(true))
            .await
            .is_err());
    }

    /// The response tells the CVM to set exactly what the record holds, so a
    /// registration without a key -- policy turned off, or the debug path --
    /// has to clear one an earlier registration stored.
    #[tokio::test]
    async fn the_response_follows_what_each_registration_stored() {
        let state = create_test_state().await;
        let key = test_pubkey("psk-instance");
        let register = |caps| {
            state
                .do_register_cvm("app", "psk-instance", &key, "compose", caps)
                .unwrap()
                .wg
                .unwrap()
                .use_preshared_key
        };
        let stored = || {
            state.lock().state.instances["psk-instance"]
                .wg_preshared_key
                .clone()
        };

        assert!(register(with_psk(Some(psk(1)))));
        assert_eq!(stored(), Some(psk(1)));
        let record = state.kv_store.load_all_instances().decoded["psk-instance"].clone();
        assert_eq!(record.wg_preshared_key, Some(psk(1)));

        // A new key replaces the old one.
        assert!(register(with_psk(Some(psk(2)))));
        assert_eq!(stored(), Some(psk(2)));

        assert!(!register(Default::default()));
        assert_eq!(stored(), None);
        let record = state.kv_store.load_all_instances().decoded["psk-instance"].clone();
        assert_eq!(record.wg_preshared_key, None);
    }

    /// Every node renders the key from the replicated record.
    #[tokio::test]
    async fn a_key_arriving_through_kv_is_rendered() {
        let state = create_test_state().await;
        state
            .lock()
            .new_client_by_id(
                "synced",
                "app",
                &test_pubkey("synced"),
                "",
                Default::default(),
            )
            .unwrap();
        let no_key = format!("PresharedKey = {}=\n", "A".repeat(43));
        assert!(state.lock().generate_wg_config().unwrap().contains(&no_key));

        let mut record = state.kv_store.load_all_instances().decoded["synced"].clone();
        record.wg_preshared_key = Some(psk(3));
        state.kv_store.sync_instance("synced", &record).unwrap();
        reload_instances_from_kv_store(&state.proxy, &state.kv_store).unwrap();
        let rendered = state.lock().generate_wg_config().unwrap();
        assert!(
            rendered.contains(&format!("PresharedKey = {}\n", psk(3).to_base64())),
            "{rendered}"
        );
    }

    /// A node without support drops the key the CVM sent but carries the
    /// stored one forward, so a record it wrote last holds a key the CVM does
    /// not use.
    #[tokio::test]
    async fn a_key_left_by_a_node_without_support_is_ignored() {
        use crate::kv::{NodeData, NodeFeatures};

        let state = create_test_state().await;
        let kv = &state.kv_store;
        let boot = |features| {
            kv.sync_node(
                kv.my_node_id(),
                &NodeData {
                    uuid: b"gw-uuid".to_vec(),
                    url: "https://gw.example.com:9202".into(),
                    wg_public_key: test_pubkey("gw"),
                    wg_endpoint: String::new(),
                    wg_ip: String::new(),
                },
            )
            .unwrap();
            if features {
                kv.sync_node_features(&NodeFeatures::CURRENT).unwrap();
            }
        };
        let rendered = || {
            reload_instances_from_kv_store(&state.proxy, kv).unwrap();
            state
                .lock()
                .generate_wg_config()
                .unwrap()
                .contains(&psk(4).to_base64())
        };
        state
            .lock()
            .new_client_by_id(
                "carried",
                "app",
                &test_pubkey("carried"),
                "",
                Default::default(),
            )
            .unwrap();
        let mut record = kv.load_all_instances().decoded["carried"].clone();
        record.wg_preshared_key = Some(psk(4));

        boot(false);
        kv.sync_instance("carried", &record).unwrap();
        assert_eq!(
            kv.load_all_instances().decoded["carried"].wg_preshared_key,
            None
        );
        assert!(!rendered());

        boot(true);
        kv.sync_instance("carried", &record).unwrap();
        assert!(rendered());
    }

    /// A record without a key encodes as before, so older builds and the
    /// records they wrote see no difference.
    #[test]
    fn a_record_without_a_key_does_not_carry_the_field() {
        let record = InstanceRecord {
            app_id: "app".into(),
            ip: Ipv4Addr::new(10, 0, 0, 2),
            public_key: test_pubkey("record"),
            reg_time: 0,
            port_policy: None,
            port_policy_hash: String::new(),
            health_check: Some(false),
            agent_token: None,
            wg_preshared_key: None,
        };
        let encoded = crate::kv::encode(&record).unwrap();
        assert!(!encoded
            .windows(b"wg_preshared_key".len())
            .any(|w| w == b"wg_preshared_key"));
        let with_key = InstanceRecord {
            wg_preshared_key: Some(psk(4)),
            ..record
        };
        let decoded: InstanceRecord =
            crate::kv::decode(&crate::kv::encode(&with_key).unwrap()).unwrap();
        assert_eq!(decoded, with_key);
    }

    #[tokio::test]
    async fn test_config_with_preshared_key() {
        let state = create_test_state().await;
        for (index, key) in [Some(psk(5)), None].into_iter().enumerate() {
            let mut info = state
                .lock()
                .new_client_by_id(
                    &format!("psk-id-{index}"),
                    &format!("psk-app-{index}"),
                    &test_pubkey(&format!("psk-pubkey-{index}")),
                    "",
                    with_psk(key),
                )
                .unwrap();
            info.reg_time = SystemTime::UNIX_EPOCH;
            if index == 0 {
                // The key itself must not appear in debug output.
                insta::assert_debug_snapshot!(info);
            }
        }
        let wg_config = state.lock().generate_wg_config().unwrap();
        insta::assert_snapshot!(wg_config);
    }
}
