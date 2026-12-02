// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! render the config files `dstackup install` writes:
//!
//! * `kms.toml` — embedded into the KMS-in-CVM app-compose; this is the
//!   single-node config (webhook auth + `enforce_self_authorization =
//!   false` + a set `auto_bootstrap_domain`, the combination validated to make
//!   bootstrap hands-off).
//! * `auth-allowlist.json` — read by the host-side Rust auth webhook.
//! * `vmm.toml` — the host VMM config (gateway off; management-API auth token
//!   set by `dstackup install`).

use crate::host::Platform;
use anyhow::{Context, Result};
use serde_json::json;
use std::path::Path;

/// normalize a hex string for comparison: trim, drop a single `0x`/`0X`
/// prefix, lowercase. MUST stay in sync with `dstack-auth`'s `norm()` — the
/// webhook compares allowlist entries against KMS-supplied hashes with the same
/// rule, so a divergence here silently denies (or wrongly allows) apps.
pub fn norm_hex(s: &str) -> String {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    s.to_lowercase()
}

/// register an app (id + compose hash) in the auth webhook's allowlist file,
/// so the KMS will issue keys to it. Read-modify-write; idempotent.
///
/// Holds an exclusive lock for the whole read-modify-write (so two concurrent
/// `dstack run`s can't clobber each other) and writes atomically (so a crash or
/// partial write can't leave torn JSON — which the webhook would read as
/// deny-all). The stored hash is normalized so the on-disk file can't
/// accumulate visually-distinct-but-equal entries.
pub fn register_app_in_allowlist(path: &Path, app_id: &str, compose_hash: &str) -> Result<()> {
    let _lock = crate::fsutil::lock_exclusive(path)?;
    let body = match std::fs::read_to_string(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
            "allowlist {} does not exist — run `dstackup install` first, or check the --allowlist path",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(e).with_context(|| {
                format!(
                    "reading allowlist {} (it is usually root-owned — run with sudo)",
                    path.display()
                )
            })
        }
        Err(e) => return Err(e).with_context(|| format!("reading allowlist {}", path.display())),
    };
    let mut v: serde_json::Value = serde_json::from_str(&body).context("parsing allowlist json")?;
    let apps = v
        .get_mut("apps")
        .and_then(|a| a.as_object_mut())
        .context("allowlist has no `apps` object")?;
    let entry = apps
        .entry(norm_hex(app_id))
        .or_insert_with(|| json!({ "composeHashes": [], "devices": [], "allowAnyDevice": true }));
    let hashes = entry
        .get_mut("composeHashes")
        .and_then(|h| h.as_array_mut())
        .context("app entry missing `composeHashes`")?;
    let norm = norm_hex(compose_hash);
    let present = hashes
        .iter()
        .any(|h| h.as_str().map(|s| norm_hex(s) == norm).unwrap_or(false));
    if !present {
        hashes.push(serde_json::Value::String(norm));
    }
    crate::fsutil::write_atomic(path, &serde_json::to_string_pretty(&v)?)
        .with_context(|| format!("writing allowlist {}", path.display()))?;
    Ok(())
}

/// public OS-image download URL template used by the KMS image-hash verifier.
pub const DEFAULT_IMAGE_DOWNLOAD_URL: &str =
    "https://download.dstack.org/os-images/mr_{OS_IMAGE_HASH}.tar.gz";

/// inputs that parameterize the rendered configs.
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// URL the KMS-in-CVM uses to reach the host auth webhook
    /// (the host as seen from the CVM under user-mode networking, e.g.
    /// `http://10.0.2.2:8001`).
    pub auth_webhook_url: String,
    /// KMS bootstrap domain — the host address as seen from the CVM
    /// (e.g. `10.0.2.2`); the bootstrapped RPC cert is issued for this.
    pub kms_bootstrap_domain: String,
    /// OS image hash to allow apps to boot from (the measured guest image).
    pub os_image_hash: String,
    /// OS image download URL template (must contain `{OS_IMAGE_HASH}`).
    pub image_download_url: String,
    /// confidential-computing platform (selects SNP-specific KMS settings).
    pub platform: Platform,
    /// hex SHA-256 of the KMS admin token; the KMS refuses to start without
    /// an admin credential.
    pub kms_admin_token_hash: String,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            auth_webhook_url: "http://10.0.2.2:8001".to_string(),
            kms_bootstrap_domain: "10.0.2.2".to_string(),
            os_image_hash: String::new(),
            image_download_url: DEFAULT_IMAGE_DOWNLOAD_URL.to_string(),
            platform: Platform::Tdx,
            kms_admin_token_hash: String::new(),
        }
    }
}

/// render the single-node KMS config (lives at `/kms/kms.toml` inside the CVM).
pub fn kms_toml(cfg: &HostConfig) -> String {
    format!(
        r#"# generated by `dstackup install` — single-node KMS

[listeners.default.tls]
key = "/kms/certs/rpc.key"
certs = "/kms/certs/rpc.crt"

[listeners.guest]
address = "0.0.0.0"
port = 8000

# the key handover path a serving KMS requires; the token stays on the host.
[listeners.admin]
enabled = true
address = "127.0.0.1"
port = 8001
auth_token_hash = "{admin_token_hash}"

[listeners.onboard]
address = "0.0.0.0"
port = 8000

[core]
cert_dir = "/kms/certs"
# the root keys of every epoch; on the persistent kms-volume.
keyring_dir = "/kms/keyring"
# single-node: the KMS does not self-attest to its own auth API before
# bootstrap (it still attests the genesis keys via the guest agent, and app
# auth + per-app quote checks are unaffected).
enforce_self_authorization = false
{sev_snp}
[core.image]
cache_dir = "/kms/images"
download_url = "{download_url}"
download_timeout = "2m"

[core.metrics]
enabled = false

[core.auth_api]
type = "webhook"

[core.auth_api.webhook]
url = "{webhook_url}"

[core.onboard]
enabled = true
auto_bootstrap_domain = "{bootstrap_domain}"
"#,
        // AMD SEV-SNP gates EVERY key release (incl. the KMS's own bootstrap) on
        // `sev_snp_key_release`, which defaults to false — so it must be set on
        // SNP or the KMS refuses to release keys. Harmless/ignored on TDX.
        sev_snp = match cfg.platform {
            Platform::AmdSevSnp => "sev_snp_key_release = true\namd_kds_base_url = \"\"\n",
            Platform::Tdx => "",
        },
        download_url = cfg.image_download_url,
        webhook_url = cfg.auth_webhook_url,
        bootstrap_domain = cfg.kms_bootstrap_domain,
        admin_token_hash = cfg.kms_admin_token_hash,
    )
}

/// render the host-side auth webhook allowlist.
///
/// single-node (no gateway): the OS image is allowed, the KMS `mrAggregated`
/// allowlist is empty (no replication; self-bootstrap is hands-off), and per-app
/// compose hashes are added by `dstack run`.
pub fn auth_allowlist_json(cfg: &HostConfig) -> String {
    let allowlist = json!({
        "osImages": if cfg.os_image_hash.is_empty() {
            Vec::<String>::new()
        } else {
            vec![cfg.os_image_hash.clone()]
        },
        "kms": {
            "mrAggregated": [],
            "devices": [],
            "allowAnyDevice": true
        },
        "apps": {}
    });
    // infallible pretty-print via Value's Display; see compose::build_app_compose.
    format!("{allowlist:#}")
}

/// default reproducibly-built KMS image, digest-pinned since it is measured into the
/// compose hash. It has to read the `[listeners.*]` layout `kms_toml` renders.
pub const DEFAULT_KMS_IMAGE: &str = "ghcr.io/dstack-tee/dstack-kms:0.6.7@sha256:693b7c80bad6f759a17f3cc62503eb1ef768852527d448dcfbbb9edb3e8f99f3";

/// Build the KMS app-compose manifest with an embedded `kms.toml` init script.
/// Select SGX local provisioning on TDX and native SNP provisioning on AMD.
pub fn kms_app_compose(kms_toml: &str, kms_image: &str, platform: Platform) -> String {
    let docker_compose = format!(
        r#"services:
  kms:
    image: {kms_image}
    volumes:
      - kms-volume:/kms
      - /var/run/dstack.sock:/var/run/dstack.sock
      - /dstack/kms-config/kms.toml:/kms/kms.toml:ro
    ports:
      - "8000:8000"
    restart: unless-stopped
    command: sh -c 'mkdir -p /kms/certs /kms/images && exec dstack-kms -c /kms/kms.toml'
volumes:
  kms-volume:
"#
    );
    let init_script = format!(
        "mkdir -p /dstack/kms-config\ncat > /dstack/kms-config/kms.toml <<'KMSTOML'\n{kms_toml}\nKMSTOML\ntrue\n"
    );
    let mut manifest = json!({
        "manifest_version": 2,
        "name": "dstack-kms",
        "runner": "docker-compose",
        "docker_compose_file": docker_compose,
        "init_script": init_script,
        "kms_enabled": false,
        "gateway_enabled": false,
        "local_key_provider_enabled": platform == Platform::Tdx,
        "public_logs": true,
        "public_sysinfo": true,
        "public_tcbinfo": true,
        "no_instance_id": false,
        "secure_time": false,
        "allowed_envs": []
    });
    if platform == Platform::AmdSevSnp {
        manifest["key_provider"] = json!("sev-snp");
    }
    // infallible pretty-print via Value's Display; see compose::build_app_compose.
    format!("{manifest:#}")
}

/// inputs for rendering `vmm.toml`. Defaults target a localhost dashboard and
/// reuse of an existing local key provider; the isolation knobs (ports, cid
/// range, prefix) let a fresh instance coexist with an existing VMM.
#[derive(Debug, Clone)]
pub struct VmmRender {
    /// Rocket endpoint for the dashboard + management API
    /// (e.g. `tcp:127.0.0.1:9080`, or `unix:<path>`).
    pub dashboard_addr: String,
    /// guest image directory.
    pub image_path: String,
    /// qemu binary path.
    pub qemu_path: String,
    /// run directory for the supervisor socket/pid/log.
    pub run_dir: String,
    /// VM storage directory (isolated per install; default `~/.dstack-vmm/vm`).
    pub vm_path: String,
    /// supervisor binary path.
    pub supervisor_exe: String,
    /// CID pool start (raise to coexist with an existing VMM).
    pub cid_start: u32,
    /// CID pool size.
    pub cid_pool_size: u32,
    /// host-api vsock port (raise to coexist with an existing VMM on 10000).
    pub host_api_port: u32,
    /// local key-provider address (reuse the running one).
    pub key_provider_addr: String,
    /// local key-provider port.
    pub key_provider_port: u32,
    /// Host-reachable KMS URL used by the VMM itself (e.g. `https://127.0.0.1:<port>`).
    pub kms_url: String,
    /// KMS URLs injected into app CVMs (the guest-visible KMS address).
    pub kms_urls: Vec<String>,
    /// confidential-computing platform (selects qemu/share-mode for the CVMs).
    pub platform: Platform,
    /// gate the management API behind a bearer/Basic token (`[auth] enabled`).
    pub auth_enabled: bool,
    /// the token accepted by the management API when `auth_enabled` is set.
    /// Empty renders `tokens = []`.
    pub auth_token: String,
}

impl Default for VmmRender {
    fn default() -> Self {
        Self {
            dashboard_addr: "tcp:127.0.0.1:9080".to_string(),
            image_path: "/var/lib/dstack/images".to_string(),
            qemu_path: "/usr/bin/qemu-system-x86_64".to_string(),
            run_dir: "/var/lib/dstack/run".to_string(),
            vm_path: "/var/lib/dstack/vm".to_string(),
            supervisor_exe: "/usr/bin/dstack-supervisor".to_string(),
            cid_start: 1000,
            cid_pool_size: 1000,
            host_api_port: 10000,
            key_provider_addr: "127.0.0.1".to_string(),
            key_provider_port: 3443,
            kms_url: String::new(),
            kms_urls: Vec::new(),
            platform: Platform::Tdx,
            auth_enabled: false,
            auth_token: String::new(),
        }
    }
}

/// render the host `vmm.toml`. Gateway is off (single-node direct-port
/// access); management-API auth is gated by `r.auth_enabled`/`r.auth_token`
/// (`dstackup install` generates a token and enables it). CVMs use user-mode
/// networking with host port mapping.
pub fn vmm_toml(r: &VmmRender) -> String {
    format!(
        r#"# generated by `dstackup install`

workers = 8
max_blocking = 64
ident = "dstack VMM"
temp_dir = "/tmp"
keep_alive = 10
log_level = "info"
address = "{dashboard_addr}"
reuse = true
kms_url = "{kms_url}"
event_buffer_size = 20
node_name = ""
run_path = "{vm_path}"

[image]
path = "{image_path}"
registry = ""

[cvm]
platform = "{platform}"
qemu_path = "{qemu_path}"
kms_urls = [{kms_urls}]
gateway_urls = []
pccs_url = ""
docker_registry = ""
cid_start = {cid_start}
cid_pool_size = {cid_pool_size}
max_allocable_vcpu = 20
max_allocable_memory_in_mb = 100_000
qmp_socket = true
user = ""
use_mrconfigid = {use_mrconfigid}
qemu_pci_hole64_size = 0
qemu_hotplug_off = true
host_share_mode = "{host_share_mode}"
qgs_port = 4050

# What an unconfigured 8090 serves: the dashboard, and the identity, version
# and health it publishes. Containers, logs, metrics and app-key attestation
# need a token. See docs/guest-api-auth.md.
[cvm.guest_agent_api]
anonymous_scopes = ["guest:dashboard", "guest:version", "guest:health", "guest:info"]

[cvm.product]
sys_vendor = "dstack"
product_name = "dstack"

[cvm.networking]
mode = "user"
net = "10.0.2.0/24"
dhcp_start = "10.0.2.10"
restrict = false

[cvm.port_mapping]
enabled = true
address = "127.0.0.1"
range = [
    {{ protocol = "tcp", from = 1, to = 20000 }},
]

[cvm.auto_restart]
enabled = true
interval = 20

[cvm.gpu]
enabled = false
listing = []
exclude = []
include = []
allow_attach_all = false

[gateway]
base_domain = "localhost"
port = 8082
agent_port = 8090

# management API auth. `dstackup install` generates a token and enables this
# so the VMM control surface (create/stop VM, UI, pRPC) is not exposed
# unauthenticated. Clients send `Authorization: Bearer <token>`.
[auth]
enabled = {auth_enabled}
tokens = [{auth_tokens}]

[supervisor]
exe = "{supervisor_exe}"
sock = "{run_dir}/supervisor.sock"
pid_file = "{run_dir}/supervisor.pid"
log_file = "{run_dir}/supervisor.log"
detached = true
auto_start = true

[host_api]
ident = "dstack VMM"
address = "vsock:2"
port = {host_api_port}

[key_provider]
enabled = {use_sgx_key_provider}
address = "{kp_addr}"
port = {kp_port}
"#,
        dashboard_addr = r.dashboard_addr,
        image_path = r.image_path,
        vm_path = r.vm_path,
        qemu_path = r.qemu_path,
        platform = r.platform.vmm_str(),
        // SNP CVMs share the host dir via a virtual disk (9p doesn't play with
        // SNP memory encryption) and bind measurements via mrconfigid.
        use_mrconfigid = r.platform == Platform::AmdSevSnp,
        host_share_mode = match r.platform {
            Platform::AmdSevSnp => "vhd",
            Platform::Tdx => "9p",
        },
        kms_url = r.kms_url,
        kms_urls = r
            .kms_urls
            .iter()
            .map(|u| format!("\"{u}\""))
            .collect::<Vec<_>>()
            .join(", "),
        cid_start = r.cid_start,
        cid_pool_size = r.cid_pool_size,
        supervisor_exe = r.supervisor_exe,
        run_dir = r.run_dir,
        host_api_port = r.host_api_port,
        kp_addr = r.key_provider_addr,
        kp_port = r.key_provider_port,
        use_sgx_key_provider = r.platform == Platform::Tdx,
        auth_enabled = r.auth_enabled,
        auth_tokens = if r.auth_token.is_empty() {
            String::new()
        } else {
            format!("\"{}\"", r.auth_token)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmm_toml_is_valid_and_parameterized() {
        let r = VmmRender {
            dashboard_addr: "tcp:127.0.0.1:19080".into(),
            cid_start: 2000,
            host_api_port: 10001,
            kms_url: "https://127.0.0.1:13443".into(),
            auth_enabled: true,
            auth_token: "deadbeef".into(),
            ..Default::default()
        };
        let rendered = vmm_toml(&r);
        assert!(rendered.contains(r#"address = "tcp:127.0.0.1:19080""#));
        assert!(rendered.contains(r#"kms_url = "https://127.0.0.1:13443""#));
        assert!(rendered.contains("cid_start = 2000"));
        assert!(rendered.contains("port = 10001"));
        assert!(rendered.contains("enabled = true"));
        assert!(rendered.contains(r#"tokens = ["deadbeef"]"#));
        toml::from_str::<toml::Value>(&rendered).expect("vmm.toml must be valid TOML");
    }

    #[test]
    fn vmm_toml_port_mapping_allows_auto_picked_host_ports() {
        let rendered: toml::Value = toml::from_str(&vmm_toml(&VmmRender::default())).unwrap();
        let ranges = rendered["cvm"]["port_mapping"]["range"].as_array().unwrap();
        let covered = ranges.iter().any(|r| {
            r["protocol"].as_str() == Some("tcp")
                && r["from"].as_integer().unwrap()
                    <= i64::from(*crate::ports::AUTO_HOST_PORT_RANGE.start())
                && r["to"].as_integer().unwrap()
                    >= i64::from(*crate::ports::AUTO_HOST_PORT_RANGE.end())
        });
        assert!(
            covered,
            "port_mapping must cover ports::AUTO_HOST_PORT_RANGE"
        );
    }

    #[test]
    fn vmm_toml_auth_disabled_renders_empty_tokens() {
        let rendered = vmm_toml(&VmmRender::default());
        // default (no token) must still be valid TOML with an empty token list.
        assert!(rendered.contains("tokens = []"));
        let v: toml::Value = toml::from_str(&rendered).expect("vmm.toml must be valid TOML");
        assert_eq!(v["auth"]["enabled"].as_bool(), Some(false));
    }

    #[test]
    fn kms_toml_has_single_node_invariants() {
        let cfg = HostConfig {
            auth_webhook_url: "http://10.0.2.2:8001".into(),
            kms_bootstrap_domain: "10.0.2.2".into(),
            kms_admin_token_hash: "ab".repeat(32),
            ..Default::default()
        };
        let toml = kms_toml(&cfg);
        assert!(toml.contains("enforce_self_authorization = false"));
        let v: toml::Value = toml::from_str(&toml).unwrap();
        // the 0.6 KMS refuses to start on listener settings at their old
        // locations: [rpc], [core.admin], core.onboard.address/port.
        let top: Vec<&String> = v.as_table().unwrap().keys().collect();
        assert_eq!(top, ["core", "listeners"]);
        assert!(v["core"].get("admin").is_none());
        assert!(v["core"]["onboard"].get("address").is_none());
        assert!(v["core"]["onboard"].get("port").is_none());
        let listeners = &v["listeners"];
        assert_eq!(listeners["guest"]["port"].as_integer(), Some(8000));
        let admin = &listeners["admin"];
        assert_eq!(admin["enabled"].as_bool(), Some(true));
        assert_eq!(admin["address"].as_str(), Some("127.0.0.1"));
        assert_eq!(
            admin["auth_token_hash"].as_str(),
            Some("ab".repeat(32).as_str())
        );
        let tls = &listeners["default"]["tls"];
        assert_eq!(tls["key"].as_str(), Some("/kms/certs/rpc.key"));
        assert_eq!(tls["certs"].as_str(), Some("/kms/certs/rpc.crt"));
        // keep the root keys on the persistent kms-volume instead of /var/lib/kms.
        assert_eq!(v["core"]["keyring_dir"].as_str(), Some("/kms/keyring"));
        assert!(toml.contains(r#"auto_bootstrap_domain = "10.0.2.2""#));
        assert!(toml.contains(r#"type = "webhook""#));
        assert!(toml.contains(r#"url = "http://10.0.2.2:8001""#));
        // sanity: it parses as TOML.
        toml::from_str::<toml::Value>(&toml).expect("kms.toml must be valid TOML");
    }

    #[test]
    fn platform_specific_rendering() {
        // TDX defaults: no SNP key-release, 9p share, mrconfigid off, SGX provider.
        let tdx = kms_toml(&HostConfig::default());
        assert!(!tdx.contains("sev_snp_key_release"));
        toml::from_str::<toml::Value>(&tdx).expect("tdx kms.toml valid");
        let tdx_vmm = vmm_toml(&VmmRender::default());
        assert!(tdx_vmm.contains(r#"platform = "tdx""#));
        assert!(tdx_vmm.contains(r#"host_share_mode = "9p""#));
        assert!(tdx_vmm.contains("use_mrconfigid = false"));
        assert!(tdx_vmm.contains("[key_provider]\nenabled = true"));
        toml::from_str::<toml::Value>(&tdx_vmm).expect("tdx vmm.toml valid");
        assert!(kms_app_compose("x", "img", Platform::Tdx)
            .contains(r#""local_key_provider_enabled": true"#));

        // SNP: key-release gate set, vhd share, mrconfigid on, native sealing.
        let snp = kms_toml(&HostConfig {
            platform: Platform::AmdSevSnp,
            ..Default::default()
        });
        assert!(snp.contains("sev_snp_key_release = true"));
        toml::from_str::<toml::Value>(&snp).expect("snp kms.toml valid");
        let snp_vmm = vmm_toml(&VmmRender {
            platform: Platform::AmdSevSnp,
            ..Default::default()
        });
        assert!(snp_vmm.contains(r#"platform = "amd-sev-snp""#));
        assert!(snp_vmm.contains(r#"host_share_mode = "vhd""#));
        assert!(snp_vmm.contains("use_mrconfigid = true"));
        assert!(snp_vmm.contains("[key_provider]\nenabled = false"));
        toml::from_str::<toml::Value>(&snp_vmm).expect("snp vmm.toml valid");
        assert!(kms_app_compose("x", "img", Platform::AmdSevSnp)
            .contains(r#""local_key_provider_enabled": false"#));
        let snp_compose: serde_json::Value =
            serde_json::from_str(&kms_app_compose("x", "img", Platform::AmdSevSnp)).unwrap();
        assert_eq!(snp_compose["key_provider"], "sev-snp");
        assert_eq!(snp_compose["kms_enabled"], false);
    }

    #[test]
    fn allowlist_shape() {
        let cfg = HostConfig {
            os_image_hash: "0xabc".into(),
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&auth_allowlist_json(&cfg)).unwrap();
        assert_eq!(v["osImages"][0], "0xabc");
        assert_eq!(v["kms"]["mrAggregated"].as_array().unwrap().len(), 0);
        assert!(v["apps"].as_object().unwrap().is_empty());
    }
}
