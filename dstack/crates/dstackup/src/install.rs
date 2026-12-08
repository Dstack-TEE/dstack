// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! `dstackup install` — bring up the host stack and bootstrap the KMS-in-CVM.

use crate::cid::pick_cid_start;
use crate::cli::{InstallOpts, DEFAULT_AUTH_BIN, DEFAULT_SUPERVISOR_BIN, DEFAULT_VMM_BIN};
use crate::kms_bootstrap::{
    wait_and_verify_kms_bootstrap, wait_and_verify_registered_kms, ExpectedKms,
};
use crate::state::{read_state, write, write_state, State};
use crate::systemd::{auth_unit_file, install_unit, tool, unit_active, unit_name, vmm_unit_file};
use anyhow::{bail, Context, Result};
use dstack_cli_core::config::{self, HostConfig, VmmRender};
use dstack_cli_core::host::Platform;
use dstack_cli_core::layout::{path_string, InstallLayout};
use dstack_cli_core::vmm::Vmm;
use dstack_cli_core::{host, ports, rpc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command as PCommand;
use std::time::Duration;

const ANN_KMS_APP_ID: &str = "dstackup.kms.app_id";
const ANN_KMS_COMPOSE_HASH: &str = "dstackup.kms.compose_hash";
const ANN_KMS_OS_IMAGE_HASH: &str = "dstackup.kms.os_image_hash";
const ANN_KMS_PREFIX: &str = "dstackup.kms.";

const USER_BINARIES: &[(&str, &str)] = &[("dstack", "dstack")];

const DAEMON_BINARIES: &[(&str, &str)] = &[
    ("dstack-auth", "dstack-auth"),
    ("dstack-vmm", "dstack-vmm"),
    ("supervisor", "supervisor"),
];

pub(crate) async fn cmd_install(mut o: InstallOpts, release_api_base_url: &str) -> Result<()> {
    // --expose is not safe yet: the rendered vmm.toml now gates the management
    // API behind a generated token, but the transport is still plain HTTP, so
    // exposing it would send that bearer token in cleartext to anyone on-path.
    // Refuse until the TLS transport lands; the supported path is localhost + an
    // SSH tunnel.
    if let Some(ip) = &o.expose {
        bail!(
            "--expose {ip} is not yet safe: it would bind the VM-control plane on \
             {ip}:{port} over plain HTTP, leaking the API token in cleartext. reach \
             the dashboard over an SSH tunnel instead: ssh -L {port}:127.0.0.1:{port} <host>",
            port = o.dashboard_port
        );
    }

    println!("dstackup install — preflight");

    // 1. resolve the platform (auto-detects the host) and gate on the host
    //    actually supporting it: TDX needs SGX (local key provider); SNP needs
    //    /dev/sev.
    let platform = match host::Platform::parse_opt(&o.platform)? {
        Some(p) => p,
        None => host::Platform::detect().unwrap_or(host::Platform::Tdx),
    };
    host::require_platform(platform)?;
    println!("  [ok] platform: {}", platform.vmm_str());

    // 2. host IP (informational; used as the bind/SAN when --expose is set).
    match host::detect_host_ip() {
        Ok(ip) if host::is_link_local(&ip) => {
            println!("  [!]  host ip {ip} is link-local")
        }
        Ok(ip) => println!("  [ok] host ip: {ip}"),
        Err(e) => println!("  [!]  could not detect host ip: {e}"),
    }

    // 3. resolve paths (no side effects yet). The image dir resolves through the
    //    same helper the `image` subcommands use, so `install --prefix X` and
    //    `image pull --prefix X` always agree on where images live.
    let mut layout = InstallLayout::new(o.prefix.as_deref());
    apply_layout_overrides(&mut layout, &o);
    validate_layout(&layout)?;
    validate_install_opts(&o)?;
    let explicit_prefix = o.prefix.is_some();
    let images = crate::image::resolve_image_dir(o.image_path.as_deref(), o.prefix.as_deref());
    crate::image::validate_image_dir(&images)?;
    let mut st = read_state(&layout.state_dir).unwrap_or_default();

    let bind = o.expose.clone().unwrap_or_else(|| "127.0.0.1".to_string());
    let dashboard_addr = format!("tcp:{bind}:{}", o.dashboard_port);
    let client_url = format!("http://{bind}:{}", o.dashboard_port);
    let vm_dir = layout.state_dir.join("vm");
    let allow_path = layout.config_dir.join("auth-allowlist.json");

    // management-API token: reuse the one a prior install wrote (so re-runs and
    // an already-running VMM keep matching credentials), else mint a fresh one
    // below once the config dir exists. The existing token authenticates the
    // preflight probe against an already-running, auth-enabled VMM.
    let token_path = layout.config_dir.join("vmm-auth-token");
    let existing_token = read_token_file(&token_path);

    let persisted_kms = if o.no_kms {
        None
    } else {
        scan_persisted_kms_vm(&vm_dir, st.kms_vm_id.as_deref())?
    };
    let preferred_kms_id = st
        .kms_vm_id
        .as_deref()
        .or_else(|| persisted_kms.as_ref().map(|k| k.id.as_str()));
    let live_kms_probe = if o.no_kms {
        None
    } else {
        probe_live_kms_vm(&client_url, existing_token.as_deref(), preferred_kms_id).await?
    };
    if let Some(live_vm) = &live_kms_probe {
        reconcile_live_and_persisted_kms(
            persisted_kms.as_ref(),
            live_vm.as_ref(),
            &vm_dir,
            if st.vmm_unit.is_empty() {
                "dstack-vmm"
            } else {
                &st.vmm_unit
            },
        )?;
    }
    let live_kms_vm = live_kms_probe.flatten();
    let has_existing_kms_vm = persisted_kms.is_some();
    if !o.no_kms && !o.no_start && !has_existing_kms_vm {
        config::validate_kms_image(&o.kms_image)?;
    }
    let kms_port = resolve_kms_port(&o, &st, persisted_kms.as_ref())?;

    // 4. preflight - fail BEFORE any side effect (image download, key provider,
    //    dirs, units), so a CID/port/allowlist clash can't half-install the host.
    preflight_allowlist(&allow_path, o.no_kms, o.no_start, has_existing_kms_vm)?;
    let cid_start = pick_cid_start(o.cid_start, st.cid_start, &host::occupied_cid_ranges())?;
    let kms_owned = kms_port_owned(
        &st,
        persisted_kms.as_ref(),
        live_kms_vm.as_ref(),
        &client_url,
        kms_port,
        o.no_kms,
    );
    let port_plan = tcp_port_plan(
        &o,
        &st,
        platform,
        &bind,
        &client_url,
        kms_port,
        kms_owned,
        persisted_kms.as_ref(),
    );
    preflight_ports(&port_plan)?;

    // 5. resolve the guest image: explicit --image, else the newest present
    //    locally. In KMS mode, bootstrap needs an image with digest.txt now;
    //    if the image store is empty, download the latest CPU image through
    //    the verified image path. Pinning is validated before installing
    //    managed binaries, so an incompatible image fails without leaving a
    //    half-built host install.
    let required_image_files = required_image_files(!o.no_kms);
    if o.allow_unpinned_image && !o.no_kms {
        println!(
            "  [!]  --allow-unpinned-image is deprecated and ignored in KMS mode: KMS bootstrap \
             verification requires digest.txt"
        );
    }
    o.image = crate::image::resolve_or_pull_image(
        &images,
        o.image.as_deref(),
        !o.no_kms,
        required_image_files,
        release_api_base_url,
    )
    .await?;
    let os_image_hash = resolve_image_pin(&o, &images, platform)?;
    if !o.no_kms && !has_existing_kms_vm && platform == Platform::Tdx {
        if let Some(img) = o.image.as_deref() {
            if !Path::new(&images)
                .join(img)
                .join("measurement.tdx.cbor")
                .is_file()
            {
                println!(
                    "  [!]  image {img} has no measurement.tdx.cbor (legacy TDX); bootstrap \
                     verification will download the image archive from download.dstack.org \
                     if not cached"
                );
            }
        }
    }

    // 6. install the binaries managed by dstackup. The bootstrap installer only
    //    installs dstackup; this step owns the local dstack CLI and host daemons.
    prepare_managed_binaries(&mut o, &layout)?;

    // 7. lay out the installation directories.
    for dir in [
        layout.config_dir.clone(),
        layout.state_dir.clone(),
        layout.state_dir.join("certs"),
        layout.run_dir.clone(),
    ] {
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }

    // ensure a management-API token exists on disk (0600) before rendering the
    // config that references it. The local `dstack` CLI reads this path from the
    // install state, so it authenticates automatically.
    let vmm_token = match existing_token {
        Some(t) => t,
        None => generate_token()?,
    };
    write_token_file(&token_path, &vmm_token)?;
    // the KMS admin token, which the KMS config holds only as a hash.
    let kms_admin_token_path = layout.config_dir.join("kms-admin-token");
    let kms_admin_token = match read_token_file(&kms_admin_token_path) {
        Some(t) => t,
        None => generate_token()?,
    };
    write_token_file(&kms_admin_token_path, &kms_admin_token)?;

    // 8. resolve the key provider - run our own unless told to use an existing
    //    one (TDX only; SNP has no SGX local provider).
    let (kp_addr, kp_port, kp_own_project) =
        resolve_key_provider(&o, platform, !o.no_start, &layout)?;

    // KMS host port + URL, resolved during preflight so conflicts are caught
    // before image download, builds, or systemd writes.
    let (kms_url, kms_urls) = if o.no_kms {
        (String::new(), vec![])
    } else {
        (
            format!("https://127.0.0.1:{kms_port}"),
            vec![format!("https://10.0.2.2:{kms_port}")],
        )
    };

    // 9. render configs.
    let vmm = config::vmm_toml(&VmmRender {
        dashboard_addr: dashboard_addr.clone(),
        image_path: images.clone(),
        qemu_path: o.qemu.clone(),
        run_dir: layout.run_dir.display().to_string(),
        vm_path: layout.state_dir.join("vm").display().to_string(),
        supervisor_exe: o.supervisor_bin.clone(),
        cid_start,
        host_api_port: o.host_api_port,
        key_provider_addr: kp_addr,
        key_provider_port: kp_port as u32,
        kms_url: kms_url.clone(),
        kms_urls: kms_urls.clone(),
        platform,
        auth_enabled: true,
        auth_token: vmm_token.clone(),
        ..Default::default()
    });
    // the KMS-in-CVM reaches the host auth webhook at 10.0.2.2:<auth_port>.
    // We also PIN the app OS image in the webhook allowlist (resolved in
    // preflight, fail-closed): digest.txt holds the measured image hash the
    // KMS reports for an app (with platform measurement material such as
    // measurement.snp.cbor committed by sha256sum.txt), so an app cannot boot
    // under a different, unmeasured image and still receive keys.
    // bootAuth/kms ignores osImages, so the KMS bootstrap itself is unaffected.
    let os_image_hash_pin = os_image_hash.clone();
    let host_cfg = HostConfig {
        auth_webhook_url: format!("http://10.0.2.2:{}", o.auth_port),
        os_image_hash: os_image_hash.unwrap_or_default(),
        platform,
        kms_admin_token_hash: hex::encode(Sha256::digest(kms_admin_token.as_bytes())),
        ..Default::default()
    };
    let kms = config::kms_toml(&host_cfg);

    let vmm_path = layout.config_dir.join("vmm.toml");
    let kms_path = layout.config_dir.join("kms.toml");
    write(&vmm_path, &vmm)?;
    write(&kms_path, &kms)?;
    config::ensure_allowlist(&allow_path, &host_cfg)?;
    println!(
        "  [ok] wrote {}, {}, {}",
        vmm_path.display(),
        kms_path.display(),
        allow_path.display()
    );

    if o.no_start {
        println!("  (--no-start: configs written; not starting any process)");
        return Ok(());
    }

    st.prefix = layout.state_dir.display().to_string();
    st.install_prefix = layout.root.as_ref().map(|p| p.display().to_string());
    st.config_dir = layout.config_dir.display().to_string();
    st.state_dir = layout.state_dir.display().to_string();
    st.cache_dir = layout.cache_dir.display().to_string();
    st.run_dir = layout.run_dir.display().to_string();
    st.allowlist_path = allow_path.display().to_string();
    st.client_url = client_url.clone();
    st.client_token_path = token_path.display().to_string();
    st.auth_port = o.auth_port;
    st.cid_start = Some(cid_start);
    st.platform = platform.vmm_str().to_string();
    st.image = o.image.clone();
    let instance = effective_instance(&o, &layout, explicit_prefix);
    let auth_unit = unit_name("auth", &instance);
    let vmm_unit = unit_name("vmm", &instance);

    // 10. auth webhook systemd unit (idempotent).
    if unit_active(&auth_unit) {
        println!("  [ok] {auth_unit}.service already active");
    } else {
        install_unit(
            &auth_unit,
            &auth_unit_file(&o.auth_bin, &allow_path, o.auth_port, &layout.state_dir),
        )
        .context("installing the auth webhook unit")?;
        println!(
            "  [ok] started {auth_unit}.service on 127.0.0.1:{}",
            o.auth_port
        );
    }
    st.auth_unit = auth_unit.clone();

    // 11. VMM systemd unit (idempotent).
    if vmm_reachable(&client_url, Some(&vmm_token)).await {
        println!("  [ok] VMM already serving at {client_url}");
    } else {
        install_unit(
            &vmm_unit,
            &vmm_unit_file(&o.vmm_bin, &vmm_path, &layout.state_dir, &auth_unit),
        )
        .context("installing the VMM unit")?;
        println!("  [ok] started {vmm_unit}.service");
        print!("  [..] waiting for VMM at {client_url} ");
        if wait_ready(&client_url, Some(&vmm_token), Duration::from_secs(25)).await {
            println!("=> ready");
        } else {
            println!("=> not ready within timeout (journalctl -u {vmm_unit})");
        }
    }
    st.vmm_unit = vmm_unit.clone();

    // persist what we have so far (so a later step / destroy can see it).
    st.kp_own_project = kp_own_project;
    write_state(&layout.state_dir, &st)?;

    // 12. deploy + bootstrap the KMS-in-CVM and register epoch 0 (idempotent).
    if o.no_kms {
        println!("  (--no-kms: skipping KMS deploy)");
    } else {
        let vmm = Vmm::connect_with_token(&client_url, Some(&vmm_token))?;
        let ctx = KmsInstallCtx {
            vmm: &vmm,
            layout: &layout,
            vm_dir: &vm_dir,
            allow_path: &allow_path,
            vmm_unit: &vmm_unit,
            kms_toml: &kms,
            kms_image: &o.kms_image,
            guest_image: o.image.as_deref(),
            os_image_hash: os_image_hash_pin.as_deref(),
            kms_port,
            kms_url: &kms_url,
            platform,
            persisted_kms: persisted_kms.as_ref(),
        };
        ensure_kms_cvm(&ctx, &mut st).await?;
    }

    println!();
    println!("dashboard: {client_url}  (localhost — reach it via an SSH tunnel)");
    if !st.kms_url.is_empty() {
        println!(
            "kms:       {}  (apps reach it via this address)",
            st.kms_url
        );
    }
    let dstack_cmd = if layout.is_default() {
        "dstack".to_string()
    } else {
        path_string(&layout.bin_dir.join("dstack"))
    };
    println!(
        "deploy an app with: sudo {dstack_cmd} deploy -c {} --port <host_port>:<vm_port>",
        layout.hello_nginx_compose().display()
    );
    Ok(())
}

struct KmsInstallCtx<'a> {
    vmm: &'a Vmm,
    layout: &'a InstallLayout,
    vm_dir: &'a Path,
    allow_path: &'a Path,
    vmm_unit: &'a str,
    kms_toml: &'a str,
    kms_image: &'a str,
    guest_image: Option<&'a str>,
    os_image_hash: Option<&'a str>,
    kms_port: u16,
    kms_url: &'a str,
    platform: Platform,
    persisted_kms: Option<&'a PersistedKmsVm>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PersistedKmsVm {
    id: String,
    host_port: Option<u16>,
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct PersistedVmManifest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    port_map: Vec<PersistedPortMapping>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct PersistedPortMapping {
    #[serde(default)]
    from: u16,
    #[serde(default)]
    to: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedKmsIdentity {
    app_id: String,
    compose_hash: String,
    os_image_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExistingKmsBootstrap {
    /// Pre-0.6.6 KMS VM without `dstackup.kms.*` annotations; skip automatic
    /// registration so existing KMS keys are preserved.
    LegacyNoAnnotations,
    /// Saved 0.6.6+ bootstrap identity stored in VM annotations at `CreateVm`.
    Expected(SavedKmsIdentity),
}

async fn ensure_kms_cvm(ctx: &KmsInstallCtx<'_>, st: &mut State) -> Result<()> {
    let preferred_id = st
        .kms_vm_id
        .as_deref()
        .or_else(|| ctx.persisted_kms.map(|k| k.id.as_str()));
    let live_vm = find_existing_kms_vm(ctx.vmm, preferred_id).await?;
    reconcile_live_and_persisted_kms(
        ctx.persisted_kms,
        live_vm.as_ref(),
        ctx.vm_dir,
        ctx.vmm_unit,
    )?;
    match (ctx.persisted_kms, live_vm) {
        (Some(persisted), Some(vm)) => reuse_existing_kms(ctx, st, &vm, persisted).await,
        (None, None) => deploy_fresh_kms(ctx, st).await,
        // Already rejected by `reconcile_live_and_persisted_kms` above.
        (Some(_), None) | (None, Some(_)) => {
            bail!("internal error: mismatched persisted and live KMS VM state")
        }
    }
}

fn reconcile_live_and_persisted_kms(
    persisted_kms: Option<&PersistedKmsVm>,
    live_vm: Option<&rpc::VmInfo>,
    vm_dir: &Path,
    vmm_unit: &str,
) -> Result<()> {
    match (persisted_kms, live_vm) {
        (Some(persisted), Some(live)) if persisted.id == live.id => Ok(()),
        (Some(persisted), Some(live)) => bail!(
            "running VMM reports KMS VM {} while {} has persisted KMS VM {}; resolve the \
             mismatch before running install",
            live.id,
            vm_dir.display(),
            persisted.id
        ),
        (None, Some(live)) => bail!(
            "running VMM reports KMS VM {} that is not present under {}; check vmm.toml \
             run_path or stop the mismatched VMM before running install",
            live.id,
            vm_dir.display()
        ),
        (Some(persisted), None) => bail!(
            "KMS VM {} exists under {} but the VMM did not load it; check \
             `journalctl -u {vmm_unit}` (for example, a missing or moved guest image) — \
             refusing to deploy a second KMS",
            persisted.id,
            vm_dir.display()
        ),
        (None, None) => Ok(()),
    }
}

fn running_kms_needs_boot_wait(boot_progress: &str) -> bool {
    !matches!(boot_progress.trim(), "done" | "N/A" | "running")
}

async fn reuse_existing_kms(
    ctx: &KmsInstallCtx<'_>,
    st: &mut State,
    vm: &rpc::VmInfo,
    persisted: &PersistedKmsVm,
) -> Result<()> {
    let id = &vm.id;
    if st.kms_vm_id.as_deref() != Some(id.as_str()) || st.kms_url.is_empty() {
        st.kms_vm_id = Some(id.clone());
        st.kms_url = format!("https://10.0.2.2:{}", ctx.kms_port);
        write_state(&ctx.layout.state_dir, st)?;
    }

    let needs_boot_wait = if vm.running {
        println!("  [ok] KMS CVM already deployed (vm {id})");
        running_kms_needs_boot_wait(&vm.boot_progress)
    } else {
        println!("  [..] starting existing KMS CVM (vm {id})");
        ctx.vmm
            .start_vm(id)
            .await
            .with_context(|| format!("starting existing KMS CVM {id}"))?;
        true
    };

    if let Some(registered) = config::read_registered_kms_root(ctx.allow_path)? {
        if needs_boot_wait {
            wait_for_kms_vm_ready(ctx.vmm, id, Duration::from_secs(240)).await?;
        }
        print!(
            "  [..] verifying running KMS matches registered root epoch {} ",
            registered.current_epoch
        );
        let _ = std::io::stdout().flush();
        wait_and_verify_registered_kms(
            ctx.vmm,
            id,
            ctx.kms_url,
            ctx.platform,
            &registered,
            Duration::from_secs(180),
        )
        .await
        .with_context(|| {
            format!(
                "verifying running KMS against {} (check `dstack logs {id}` / VMM log)",
                ctx.allow_path.display()
            )
        })?;
        println!(
            "=> verified (kms 0x{}, epoch {})",
            registered.kms_app_id, registered.current_epoch
        );
        return Ok(());
    }

    match classify_existing_kms_annotations(&persisted.annotations, id)? {
        ExistingKmsBootstrap::LegacyNoAnnotations => {
            println!(
                "  [!]  existing KMS CVM (vm {id}) has no saved bootstrap identity and {} has \
                 no registered rootEpochs; skipping automatic root-epoch registration to \
                 preserve existing KMS keys",
                ctx.allow_path.display()
            );
            println!(
                "       see docs/onboarding.md (\"Upgrading the local KMS to root epochs\") \
                 to register kmsContractAddr and rootEpochs manually"
            );
            Ok(())
        }
        ExistingKmsBootstrap::Expected(saved) => {
            if needs_boot_wait {
                wait_for_kms_vm_ready(ctx.vmm, id, Duration::from_secs(240)).await?;
            }
            let expected = ExpectedKms {
                platform: ctx.platform,
                app_id: &saved.app_id,
                compose_hash: &saved.compose_hash,
                os_image_hash: &saved.os_image_hash,
            };
            verify_and_register_kms(ctx, id, &expected).await
        }
    }
}

async fn deploy_fresh_kms(ctx: &KmsInstallCtx<'_>, st: &mut State) -> Result<()> {
    let img = ctx
        .guest_image
        .context("kms deploy needs --image <version> (or pass --no-kms)")?
        .to_string();
    let os_image_hash = ctx
        .os_image_hash
        .context("kms deploy needs a guest image digest (digest.txt)")?;
    let compose = config::kms_app_compose(ctx.kms_toml, ctx.kms_image, ctx.platform);
    let mut cfg = rpc::VmConfiguration {
        name: "dstack-kms".into(),
        image: img.clone(),
        compose_file: compose,
        vcpu: 4,
        memory: 8192,
        disk_size: 20,
        ports: vec![rpc::PortMapping {
            protocol: "tcp".into(),
            host_address: "127.0.0.1".into(),
            host_port: ctx.kms_port as u32,
            vm_port: 8000,
            // Unpinned: this deploys the node default topology, which
            // is one NIC, and the VMM resolves that itself.
            nic_index: None,
        }],
        ..Default::default()
    };
    let expected_compose_hash = ctx
        .vmm
        .get_compose_hash(&cfg)
        .await
        .context("computing KMS compose hash")?;
    let norm_compose = config::norm_hex(&expected_compose_hash);
    let expected_app_id = norm_compose
        .get(..40)
        .context("KMS compose hash shorter than 20 bytes")?;
    // Defense in depth right before CreateVm: catches a pre-populated
    // conflicting kmsContractAddr (even when rootEpochs was empty in preflight).
    config::check_allowlist_ready_for_fresh_kms(ctx.allow_path, Some(expected_app_id))?;

    // Persist the expected KMS identity in VMM annotations (stored atomically
    // with vm-manifest.json and never passed to or measured by the guest), so
    // re-runs and non-purge destroy -> install still enforce the full check.
    cfg.annotations
        .insert(ANN_KMS_APP_ID.to_string(), expected_app_id.to_string());
    cfg.annotations
        .insert(ANN_KMS_COMPOSE_HASH.to_string(), norm_compose.clone());
    cfg.annotations.insert(
        ANN_KMS_OS_IMAGE_HASH.to_string(),
        config::norm_hex(os_image_hash),
    );

    println!("  [..] deploying KMS CVM (os {img}, kms {})", ctx.kms_image);
    let vm_id = ctx
        .vmm
        .create_vm(cfg)
        .await
        .context("createVm for the kms cvm failed")?;
    st.kms_vm_id = Some(vm_id.clone());
    st.kms_url = format!("https://10.0.2.2:{}", ctx.kms_port);
    write_state(&ctx.layout.state_dir, st)?;
    wait_for_kms_vm_ready(ctx.vmm, &vm_id, Duration::from_secs(240)).await?;
    let expected = ExpectedKms {
        platform: ctx.platform,
        app_id: expected_app_id,
        compose_hash: &norm_compose,
        os_image_hash,
    };
    verify_and_register_kms(ctx, &vm_id, &expected).await
}

async fn verify_and_register_kms(
    ctx: &KmsInstallCtx<'_>,
    vm_id: &str,
    expected: &ExpectedKms<'_>,
) -> Result<()> {
    let verifier_cache_dir = ctx.layout.cache_dir.join("verifier-images");
    print!("  [..] verifying KMS bootstrap attestation and registering root epoch 0 ");
    let _ = std::io::stdout().flush();
    let verified = wait_and_verify_kms_bootstrap(
        ctx.vmm,
        vm_id,
        ctx.kms_url,
        expected,
        &verifier_cache_dir,
        Duration::from_secs(180),
    )
    .await
    .with_context(|| {
        format!("verifying KMS bootstrap attestation (check `dstack logs {vm_id}` / VMM log)")
    })?;
    config::register_kms_root_epoch_in_allowlist(
        ctx.allow_path,
        &verified.kms_app_id,
        &verified.ca_pubkey,
        &verified.k256_pubkey,
    )?;
    println!("=> registered (kms 0x{})", verified.kms_app_id);
    Ok(())
}

/// Inspect `<state_dir>/vm/*/vm-manifest.json` for a non-removing VM named
/// `"dstack-kms"`. Used during preflight (before VMM is started, e.g. after a
/// non-purge `dstackup destroy` removed `dstackup-state.json`) so we preserve
/// the existing KMS VM's host port, refuse unreadable or ambiguous manifests,
/// and never deploy a second KMS alongside an unloaded one.
fn scan_persisted_kms_vm(vm_dir: &Path, saved_id: Option<&str>) -> Result<Option<PersistedKmsVm>> {
    let entries = match fs::read_dir(vm_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading VM dir {}", vm_dir.display())),
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();

    let mut matches = Vec::new();
    for dir in dirs {
        if dir.join(".removing").exists() {
            continue;
        }
        let manifest_path = dir.join("vm-manifest.json");
        let body = match fs::read_to_string(&manifest_path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "reading VM manifest {} (fix or remove the broken VM directory before \
                         running install)",
                        manifest_path.display()
                    )
                })
            }
        };
        let manifest: PersistedVmManifest = serde_json::from_str(&body).with_context(|| {
            format!(
                "parsing VM manifest {} (fix or remove the broken VM directory before running \
                 install)",
                manifest_path.display()
            )
        })?;
        let id = if !manifest.id.is_empty() {
            manifest.id
        } else {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string()
        };
        let host_port = manifest
            .port_map
            .iter()
            .find(|p| p.to == 8000 && p.from != 0)
            .map(|p| p.from);
        let vm = PersistedKmsVm {
            id: id.clone(),
            host_port,
            annotations: manifest.annotations,
        };
        if saved_id.is_some_and(|saved| !saved.is_empty() && saved == id) {
            return Ok(Some(vm));
        }
        if manifest.name == "dstack-kms" {
            matches.push(vm);
        }
    }

    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.into_iter().next()),
        _ => {
            let ids: Vec<&str> = matches.iter().map(|m| m.id.as_str()).collect();
            bail!(
                "found multiple persisted dstack-kms VMs under {} ({}); remove the extra VM \
                 before running install",
                vm_dir.display(),
                ids.join(", ")
            );
        }
    }
}

/// Probe an already-running VMM during preflight. Returns `Ok(None)` when no
/// VMM is reachable yet, or `Ok(Some(vm))` with the live KMS VM (if any) when
/// the VMM answered `Status`.
async fn probe_live_kms_vm(
    client_url: &str,
    token: Option<&str>,
    preferred_id: Option<&str>,
) -> Result<Option<Option<rpc::VmInfo>>> {
    let Ok(vmm) = Vmm::connect_with_token(client_url, token) else {
        return Ok(None);
    };
    let Ok(status) = vmm.status().await else {
        return Ok(None);
    };
    select_existing_kms_vm(&status.vms, preferred_id).map(Some)
}

/// Validate `auth-allowlist.json` during preflight before building binaries or
/// rewriting configs/units. Always validates existing allowlist JSON/schema;
/// when starting a fresh KMS install, fails fast if `rootEpochs` or a nonzero
/// `currentRootEpoch` is already present.
fn preflight_allowlist(
    allow_path: &Path,
    no_kms: bool,
    no_start: bool,
    has_existing_kms_vm: bool,
) -> Result<()> {
    config::read_registered_kms_root(allow_path).with_context(|| {
        format!(
            "checking allowlist {} (fix or remove it before running install)",
            allow_path.display()
        )
    })?;
    if !no_kms && !no_start && !has_existing_kms_vm {
        config::check_allowlist_ready_for_fresh_kms(allow_path, None)?;
    }
    Ok(())
}

async fn find_existing_kms_vm(vmm: &Vmm, saved_id: Option<&str>) -> Result<Option<rpc::VmInfo>> {
    let status = vmm
        .status()
        .await
        .context("querying VMM status for existing KMS VM")?;
    select_existing_kms_vm(&status.vms, saved_id)
}

fn select_existing_kms_vm(
    vms: &[rpc::VmInfo],
    saved_id: Option<&str>,
) -> Result<Option<rpc::VmInfo>> {
    if let Some(vm) = saved_id.and_then(|id| vms.iter().find(|vm| vm.id == id)) {
        if vm.status == "removing" {
            bail!(
                "existing KMS VM {} is currently being removed; wait for removal to finish \
                 and re-run `dstackup install`",
                vm.id
            );
        }
        return Ok(Some(vm.clone()));
    }

    let named: Vec<&rpc::VmInfo> = vms.iter().filter(|vm| vm.name == "dstack-kms").collect();
    let active: Vec<&rpc::VmInfo> = named
        .iter()
        .copied()
        .filter(|vm| vm.status != "removing")
        .collect();
    match active.len() {
        0 => {
            if let Some(removing) = named.first() {
                bail!(
                    "existing KMS VM {} is currently being removed; wait for removal to finish \
                     and re-run `dstackup install`",
                    removing.id
                );
            }
            Ok(None)
        }
        1 => Ok(Some(active[0].clone())),
        _ => {
            let ids: Vec<&str> = active.iter().map(|vm| vm.id.as_str()).collect();
            bail!(
                "VMM reports multiple dstack-kms VMs ({}); remove the extra VM before running \
                 `dstackup install`",
                ids.join(", ")
            );
        }
    }
}

async fn wait_for_kms_vm_ready(vmm: &Vmm, vm_id: &str, timeout: Duration) -> Result<()> {
    print!("  [..] waiting for KMS CVM boot (vm {vm_id}) ");
    let _ = std::io::stdout().flush();
    match wait_kms_vm_booted(vmm, vm_id, timeout).await {
        KmsVmBootState::Ready => {
            println!("=> booted");
            Ok(())
        }
        KmsVmBootState::Failed(reason) => {
            println!("=> failed ({reason}; check `dstack logs {vm_id}` / VMM log)");
            bail!("KMS CVM failed to boot: {reason}");
        }
        KmsVmBootState::Pending => {
            println!("=> not ready in time (check `dstack logs {vm_id}` / VMM log)");
            bail!("KMS CVM did not finish booting within timeout");
        }
    }
}

fn validate_hex_annotation(
    annotations: &BTreeMap<String, String>,
    key: &str,
    expected_bytes: usize,
    vm_id: &str,
) -> Result<String> {
    let raw = annotations
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| {
            format!(
                "KMS VM {vm_id} annotation `{key}` is missing or empty; cannot verify bootstrap \
                 attestation safely (register rootEpochs manually per docs/onboarding.md, or \
                 wipe and redeploy with `dstackup destroy --purge`)"
            )
        })?;
    let norm = config::norm_hex(raw);
    if norm.len() != expected_bytes * 2 || hex::decode(&norm).is_err() {
        bail!(
            "KMS VM {vm_id} annotation `{key}` is invalid ('{raw}'): expected {expected_bytes} \
             hex-encoded bytes"
        );
    }
    Ok(norm)
}

fn classify_existing_kms_annotations(
    annotations: &BTreeMap<String, String>,
    vm_id: &str,
) -> Result<ExistingKmsBootstrap> {
    if !annotations.keys().any(|k| k.starts_with(ANN_KMS_PREFIX)) {
        return Ok(ExistingKmsBootstrap::LegacyNoAnnotations);
    }
    let app_id = validate_hex_annotation(annotations, ANN_KMS_APP_ID, 20, vm_id)?;
    let compose_hash = validate_hex_annotation(annotations, ANN_KMS_COMPOSE_HASH, 32, vm_id)?;
    let os_image_hash = validate_hex_annotation(annotations, ANN_KMS_OS_IMAGE_HASH, 32, vm_id)?;
    Ok(ExistingKmsBootstrap::Expected(SavedKmsIdentity {
        app_id,
        compose_hash,
        os_image_hash,
    }))
}

fn apply_layout_overrides(layout: &mut InstallLayout, o: &InstallOpts) {
    if let Some(bin_dir) = &o.bin_dir {
        layout.bin_dir = PathBuf::from(bin_dir);
    }
    if let Some(libexec_dir) = &o.libexec_dir {
        layout.libexec_dir = PathBuf::from(libexec_dir);
    }
    if let Some(share_dir) = &o.share_dir {
        layout.share_dir = PathBuf::from(share_dir);
    }
}

fn validate_layout(layout: &InstallLayout) -> Result<()> {
    layout.validate()
}

fn effective_instance(
    o: &InstallOpts,
    layout: &InstallLayout,
    explicit_prefix: bool,
) -> Option<String> {
    o.instance.clone().or_else(|| {
        explicit_prefix
            .then(|| layout.root.as_deref().map(prefix_instance))
            .flatten()
    })
}

fn prefix_instance(prefix: &Path) -> String {
    let base = prefix
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("prefix");
    let slug = slugify_unit_part(base);
    format!(
        "{slug}-{:08x}",
        fnv1a32(prefix.to_string_lossy().as_bytes())
    )
}

fn slugify_unit_part(input: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in input.chars() {
        let valid = c.is_ascii_alphanumeric();
        if valid {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let slug = out.trim_matches('-');
    if slug.is_empty() {
        "prefix".to_string()
    } else {
        slug.to_string()
    }
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c9dc5u32;
    for b in bytes {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn prepare_managed_binaries(o: &mut InstallOpts, layout: &InstallLayout) -> Result<()> {
    if o.skip_managed_binaries {
        println!("  [ok] using configured binaries (--skip-managed-binaries)");
        return Ok(());
    }

    if o.vmm_bin == DEFAULT_VMM_BIN {
        o.vmm_bin = layout
            .libexec_dir
            .join(DEFAULT_VMM_BIN)
            .display()
            .to_string();
    }
    if o.auth_bin == DEFAULT_AUTH_BIN {
        o.auth_bin = layout
            .libexec_dir
            .join(DEFAULT_AUTH_BIN)
            .display()
            .to_string();
    }
    if o.supervisor_bin == DEFAULT_SUPERVISOR_BIN {
        o.supervisor_bin = layout
            .libexec_dir
            .join(DEFAULT_SUPERVISOR_BIN)
            .display()
            .to_string();
    }

    if o.no_start {
        println!(
            "  [ok] managed binary targets {}, {} (--no-start: not building)",
            layout.bin_dir.display(),
            layout.libexec_dir.display()
        );
        return Ok(());
    }

    let source = resolve_source_checkout(o, layout)?;
    let target_dir = layout.cargo_target_dir();
    create_build_owned_dir(&target_dir)?;
    build_managed_binaries(&source, &target_dir)?;
    install_managed_binaries(&target_dir, layout)?;
    install_share_assets(&source, layout)?;
    println!(
        "  [ok] installed dstack binaries into {}, host daemons into {}",
        layout.bin_dir.display(),
        layout.libexec_dir.display()
    );
    Ok(())
}

fn resolve_source_checkout(o: &InstallOpts, layout: &InstallLayout) -> Result<PathBuf> {
    if let Some(source) = o.source.as_deref() {
        return checked_source_checkout(PathBuf::from(source));
    }

    let cwd = env::current_dir().context("resolving current directory")?;
    if is_dstack_checkout(&cwd) {
        return checked_source_checkout(cwd);
    }

    let source = layout.source_dir();
    sync_source_cache(&source, &o.source_repo, &o.source_ref)?;
    checked_source_checkout(source)
}

fn checked_source_checkout(dir: PathBuf) -> Result<PathBuf> {
    if !is_dstack_checkout(&dir) {
        bail!("{} is not a dstack source checkout", dir.display());
    }
    let dir = dir
        .canonicalize()
        .with_context(|| format!("canonicalizing {}", dir.display()))?;

    // Accept either the monorepo root or its dstack/ core directory, but
    // normalize new-layout checkouts to the monorepo root so public examples
    // and other top-level assets remain reachable.
    if is_core_source(&dir) {
        if let Some(parent) = dir.parent() {
            if parent.join("dstack") == dir
                && parent.join("sdk").is_dir()
                && parent.join("os").is_dir()
            {
                return Ok(parent.to_path_buf());
            }
        }
    }
    Ok(dir)
}

fn sync_source_cache(source: &Path, repo: &str, git_ref: &str) -> Result<()> {
    let parent = source
        .parent()
        .with_context(|| format!("{} has no parent directory", source.display()))?;
    create_build_owned_dir(parent)?;

    if source.exists() {
        if !is_dstack_checkout(source) || !source.join(".git").is_dir() {
            bail!(
                "{} exists but is not a dstack git checkout; pass --source DIR or remove the cache",
                source.display()
            );
        }
        println!("  [..] updating dstack source cache {}", source.display());
        run_git_at(
            source,
            ["fetch", "--tags", "origin"],
            "fetching dstack source",
        )?;
        run_git_at(
            source,
            ["checkout", git_ref],
            "checking out dstack source ref",
        )?;
        let remote_ref = format!("origin/{git_ref}");
        if git_status_at(source, ["rev-parse", "--verify", &remote_ref])? {
            run_git_at(
                source,
                ["pull", "--ff-only", "origin", git_ref],
                "fast-forwarding dstack source",
            )?;
        }
    } else {
        println!("  [..] cloning dstack source into {}", source.display());
        let mut cmd = git_command();
        let status = cmd
            .arg("clone")
            .arg(repo)
            .arg(source)
            .status()
            .context("cloning dstack source")?;
        if !status.success() {
            bail!("failed to clone dstack source from {repo}");
        }
        run_git_at(
            source,
            ["fetch", "--tags", "origin"],
            "fetching dstack tags",
        )?;
        run_git_at(
            source,
            ["checkout", git_ref],
            "checking out dstack source ref",
        )?;
    }
    Ok(())
}

fn run_git_at<const N: usize>(dir: &Path, args: [&str; N], what: &str) -> Result<()> {
    let mut cmd = git_command();
    let status = cmd
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .with_context(|| format!("{what} in {}", dir.display()))?;
    if !status.success() {
        bail!("{what} failed in {}", dir.display());
    }
    Ok(())
}

fn git_status_at<const N: usize>(dir: &Path, args: [&str; N]) -> Result<bool> {
    Ok(git_command()
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .with_context(|| format!("running git in {}", dir.display()))?
        .success())
}

fn is_core_source(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir.join("crates/dstack-cli").is_dir()
        && dir.join("crates/dstack-auth").is_dir()
        && dir.join("vmm").is_dir()
        && dir.join("supervisor").is_dir()
}

fn is_dstack_checkout(dir: &Path) -> bool {
    is_core_source(&dir.join("dstack")) || is_core_source(dir)
}

fn core_source(source: &Path) -> PathBuf {
    let nested = source.join("dstack");
    if is_core_source(&nested) {
        nested
    } else {
        source.to_path_buf()
    }
}

fn build_managed_binaries(source: &Path, target_dir: &Path) -> Result<()> {
    let source = core_source(source);
    let mut cmd = cargo_build_command(target_dir)?;
    let target_dir_arg = path_string(target_dir);
    cmd.current_dir(&source).args([
        "build",
        "--release",
        "--locked",
        "--target-dir",
        &target_dir_arg,
        "-p",
        "dstack-cli",
        "-p",
        "dstack-auth",
        "-p",
        "dstack-vmm",
        "-p",
        "supervisor",
    ]);
    let status = cmd.status().context("building managed dstack binaries")?;
    if !status.success() {
        bail!("failed to build managed dstack binaries");
    }
    Ok(())
}

fn cargo_build_command(target_dir: &Path) -> Result<PCommand> {
    if let Some((user, home)) = sudo_build_user() {
        let cargo_home = home.join(".cargo/bin");
        let mut cmd = tool("sudo");
        cmd.args(["-H", "-u", &user, "env"]);
        cmd.arg(format!(
            "PATH={}:{}",
            cargo_home.display(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ));
        cmd.arg(format!("CARGO_TARGET_DIR={}", target_dir.display()));
        cmd.arg("cargo");
        return Ok(cmd);
    }

    let cargo =
        find_cargo().context("could not find cargo; install Rust before running install")?;
    let mut cmd = PCommand::new(cargo);
    if let Some(path) = env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("CARGO_TARGET_DIR", target_dir);
    Ok(cmd)
}

fn git_command() -> PCommand {
    if let Some((user, home)) = sudo_build_user() {
        let cargo_home = home.join(".cargo/bin");
        let mut cmd = tool("sudo");
        cmd.args(["-H", "-u", &user, "env"]);
        cmd.arg(format!(
            "PATH={}:{}",
            cargo_home.display(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ));
        cmd.arg("git");
        return cmd;
    }
    tool("git")
}

fn sudo_build_user() -> Option<(String, PathBuf)> {
    let user = env::var("SUDO_USER").ok()?;
    if user.is_empty() || user == "root" {
        return None;
    }
    let home = user_home(&user)?;
    if !home.join(".cargo/bin/cargo").is_file() {
        return None;
    }
    Some((user, home))
}

fn user_home(user: &str) -> Option<PathBuf> {
    let out = tool("getent").args(["passwd", user]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let body = String::from_utf8(out.stdout).ok()?;
    let home = body.lines().next()?.split(':').nth(5)?;
    Some(PathBuf::from(home))
}

fn find_cargo() -> Option<PathBuf> {
    if let Some(cargo) = env::var_os("CARGO").map(PathBuf::from) {
        if cargo.is_file() {
            return Some(cargo);
        }
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("cargo");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let cargo = home.join(".cargo/bin/cargo");
    cargo.is_file().then_some(cargo)
}

fn create_build_owned_dir(dir: &Path) -> Result<()> {
    if let Some((user, _)) = sudo_build_user() {
        let status = tool("install")
            .args(["-d", "-m", "0755", "-o", &user])
            .arg(dir)
            .status()
            .with_context(|| format!("creating {}", dir.display()))?;
        if !status.success() {
            bail!("failed to create {}", dir.display());
        }
        return Ok(());
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))
}

fn create_install_dir(dir: &Path) -> Result<()> {
    let status = tool("install")
        .args(["-d", "-m", "0755"])
        .arg(dir)
        .status()
        .with_context(|| format!("creating {}", dir.display()))?;
    if !status.success() {
        bail!("failed to create {}", dir.display());
    }
    Ok(())
}

fn install_managed_binaries(target_dir: &Path, layout: &InstallLayout) -> Result<()> {
    create_install_dir(&layout.bin_dir)?;
    create_install_dir(&layout.libexec_dir)?;

    for (built, installed, dest_dir) in USER_BINARIES
        .iter()
        .map(|(built, installed)| (*built, *installed, &layout.bin_dir))
        .chain(
            DAEMON_BINARIES
                .iter()
                .map(|(built, installed)| (*built, *installed, &layout.libexec_dir)),
        )
    {
        let src = target_dir.join("release").join(built);
        if !src.is_file() {
            bail!("expected built binary {}", src.display());
        }
        let dest = dest_dir.join(installed);
        let status = tool("install")
            .args(["-m", "0755"])
            .arg(&src)
            .arg(&dest)
            .status()
            .with_context(|| format!("installing {}", dest.display()))?;
        if !status.success() {
            bail!("failed to install {}", dest.display());
        }
    }
    Ok(())
}

fn install_share_assets(source: &Path, layout: &InstallLayout) -> Result<()> {
    let core = core_source(source);
    let examples = if source.join("examples").is_dir() {
        source.join("examples")
    } else {
        core.join("examples")
    };
    copy_dir_exact(&core, &layout.share_dir)?;
    copy_dir_exact(&examples, &layout.share_dir.join("examples"))?;
    println!(
        "  [ok] installed assets into {}",
        layout.share_dir.display()
    );
    Ok(())
}

fn copy_dir_exact(src: &Path, dest: &Path) -> Result<()> {
    if !src.is_dir() {
        bail!("required asset directory missing: {}", src.display());
    }
    if dest.exists() {
        fs::remove_dir_all(dest).with_context(|| format!("removing {}", dest.display()))?;
    }
    copy_dir_all(src, dest)
}

fn copy_dir_all(src: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).with_context(|| format!("creating {}", dest.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry.with_context(|| format!("reading {}", src.display()))?;
        let src_path = entry.path();
        let dest_path = dest.join(entry.file_name());
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type for {}", src_path.display()))?;
        if file_type.is_dir() {
            if matches!(
                entry.file_name().to_str(),
                Some(".git" | "__pycache__" | "node_modules" | "target" | "tests")
            ) {
                continue;
            }
            copy_dir_all(&src_path, &dest_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dest_path).with_context(|| {
                format!("copying {} to {}", src_path.display(), dest_path.display())
            })?;
            let metadata = entry
                .metadata()
                .with_context(|| format!("reading metadata for {}", src_path.display()))?;
            fs::set_permissions(&dest_path, metadata.permissions())
                .with_context(|| format!("setting permissions on {}", dest_path.display()))?;
        } else if file_type.is_symlink() {
            bail!(
                "source assets may not contain symlinks: {}",
                src_path.display()
            );
        }
    }
    Ok(())
}

/// resolve the key provider for this install. Returns (addr, port, own_project).
fn resolve_key_provider(
    o: &InstallOpts,
    platform: Platform,
    start: bool,
    layout: &InstallLayout,
) -> Result<(String, u16, Option<String>)> {
    if let Some(ep) = &o.use_existing_key_provider {
        let (addr, port) = split_addr_port(ep)?;
        println!("  [ok] using existing key provider at {addr}:{port}");
        return Ok((addr, port, None));
    }
    // AMD SEV-SNP derives its sealing seed inside the KMS CVM. The SGX
    // service's [key_provider] block is unused, so don't start that service.
    if platform == Platform::AmdSevSnp {
        println!("  [ok] native guest key provider (sev-snp)");
        return Ok(("127.0.0.1".to_string(), o.key_provider_port, None));
    }
    // TDX: run our in-tree provider under Gramine from the installed assets unless
    // the operator points at an external provider or build directory.
    let default_key_provider_src = layout.key_provider_dir();
    let src = match o.key_provider_src.as_deref() {
        Some(src) => PathBuf::from(src),
        None if !start
            || default_key_provider_src
                .join("docker-compose.yaml")
                .exists() =>
        {
            println!(
                "  [ok] using key provider source {}",
                default_key_provider_src.display()
            );
            default_key_provider_src
        }
        None => {
            bail!(
                "no key provider: pass --use-existing-key-provider ADDR:PORT, \
                 or --key-provider-src DIR to run our own"
            )
        }
    };
    let project = format!("dstack-kp-{}", o.key_provider_port);
    if !start {
        println!(
            "  [ok] key provider source {} selected (not started because --no-start was passed)",
            src.display()
        );
        return Ok(("127.0.0.1".to_string(), o.key_provider_port, None));
    }
    let status = tool("docker")
        .env("KEY_PROVIDER_PORT", o.key_provider_port.to_string())
        .args(["compose", "-p", &project, "-f"])
        .arg(src.join("docker-compose.yaml"))
        .args(["up", "-d"])
        .status()
        .context("running docker compose for the key provider")?;
    if !status.success() {
        bail!("failed to start our own key provider (docker compose up)");
    }
    println!(
        "  [ok] started our own key provider (project {project}, :{})",
        o.key_provider_port
    );
    Ok(("127.0.0.1".to_string(), o.key_provider_port, Some(project)))
}

fn split_addr_port(ep: &str) -> Result<(String, u16)> {
    let (addr, port) = ep
        .rsplit_once(':')
        .with_context(|| format!("expected ADDR:PORT, got '{ep}'"))?;
    Ok((
        addr.to_string(),
        port.parse()
            .with_context(|| format!("bad port in '{ep}'"))?,
    ))
}

fn os_image_digest_file(_platform: Platform) -> &'static str {
    "digest.txt"
}

fn required_image_files(require_pin: bool) -> &'static [&'static str] {
    if require_pin {
        &["digest.txt"]
    } else {
        &[]
    }
}

/// read the measured OS-image hash from the guest image's digest file,
/// used to pin which image apps may boot.
/// Returns None when there's no image selected or no readable digest.
fn resolve_os_image_hash(images: &str, image: Option<&str>, platform: Platform) -> Option<String> {
    let img = image?;
    let digest_file = os_image_digest_file(platform);
    let path = Path::new(images).join(img).join(digest_file);
    let hash = fs::read_to_string(path).ok()?.trim().to_string();
    (!hash.is_empty()).then_some(hash)
}

/// resolve the OS-image pin, failing CLOSED: in KMS mode a missing/empty
/// image digest is a hard error (KMS bootstrap attestation verification via
/// `CvmVerifier` requires `digest.txt`, and apps must be pinned to a measured
/// OS image). Returns `Some(hash)` when present, or `None` under `--no-kms`.
fn resolve_image_pin(o: &InstallOpts, images: &str, platform: Platform) -> Result<Option<String>> {
    let hash = resolve_os_image_hash(images, o.image.as_deref(), platform);
    match &hash {
        Some(h) => println!("  [ok] pinning app os image {h}"),
        None if o.no_kms => {}
        None => bail!(
            "no os-image pin: could not read {digest_file} for image {:?} under {images}. \
             {} KMS bootstrap verification and app pinning require {digest_file}; use \
             --image/--image-path with an image that contains {digest_file}, or pass --no-kms",
            o.image.as_deref().unwrap_or("<none>"),
            platform.vmm_str(),
            digest_file = os_image_digest_file(platform),
        ),
    }
    Ok(hash)
}

fn resolve_kms_port(
    o: &InstallOpts,
    st: &State,
    persisted_kms: Option<&PersistedKmsVm>,
) -> Result<u16> {
    if o.no_kms {
        return Ok(0);
    }
    if let Some(p) = o.kms_port {
        if let Some(existing) = persisted_kms {
            if let Some(existing_port) = existing.host_port {
                if p != existing_port {
                    bail!(
                        "existing KMS VM {} forwards host port {existing_port}; omit --kms-port \
                         or pass --kms-port {existing_port}",
                        existing.id
                    );
                }
            }
        }
        return Ok(p);
    }
    if let Some(p) = persisted_kms.and_then(|k| k.host_port) {
        return Ok(p);
    }
    if let Some(p) = state_kms_port(st) {
        return Ok(p);
    }
    ports::free_local_port()
}

fn state_kms_port(st: &State) -> Option<u16> {
    st.kms_url.rsplit(':').next().and_then(|s| s.parse().ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpPortCheck {
    what: &'static str,
    flag: &'static str,
    addr: String,
    port: u16,
    check_free: bool,
    fixed_conflict_msg: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn tcp_port_plan(
    o: &InstallOpts,
    st: &State,
    platform: Platform,
    bind: &str,
    client_url: &str,
    kms_port: u16,
    kms_owned: bool,
    persisted_kms: Option<&PersistedKmsVm>,
) -> Vec<TcpPortCheck> {
    let auth_owned =
        st.auth_port == o.auth_port && !st.auth_unit.is_empty() && unit_active(&st.auth_unit);
    let vmm_owned =
        st.client_url == client_url && !st.vmm_unit.is_empty() && unit_active(&st.vmm_unit);

    let mut ports = vec![
        TcpPortCheck {
            what: "dashboard",
            flag: "--dashboard-port",
            addr: bind.to_string(),
            port: o.dashboard_port,
            check_free: !vmm_owned,
            fixed_conflict_msg: None,
        },
        TcpPortCheck {
            what: "auth webhook",
            flag: "--auth-port",
            addr: "127.0.0.1".to_string(),
            port: o.auth_port,
            check_free: !auth_owned,
            fixed_conflict_msg: None,
        },
    ];
    if !o.no_kms {
        let fixed_conflict_msg = persisted_kms
            .filter(|k| k.host_port == Some(kms_port))
            .map(|k| {
                format!(
                    "existing KMS VM {} forwards host port 127.0.0.1:{kms_port}, which is \
                     already in use; free the port before re-running install",
                    k.id
                )
            });
        ports.push(TcpPortCheck {
            what: "kms",
            flag: "--kms-port",
            addr: "127.0.0.1".to_string(),
            port: kms_port,
            check_free: !kms_owned,
            fixed_conflict_msg,
        });
    }
    if platform == Platform::Tdx && o.use_existing_key_provider.is_none() {
        let expected_project = format!("dstack-kp-{}", o.key_provider_port);
        let key_provider_owned = st.kp_own_project.as_deref() == Some(expected_project.as_str());
        ports.push(TcpPortCheck {
            what: "key provider",
            flag: "--key-provider-port",
            addr: "127.0.0.1".to_string(),
            port: o.key_provider_port,
            check_free: !key_provider_owned,
            fixed_conflict_msg: None,
        });
    }
    ports
}

fn kms_port_owned(
    st: &State,
    persisted_kms: Option<&PersistedKmsVm>,
    live_kms_vm: Option<&rpc::VmInfo>,
    client_url: &str,
    kms_port: u16,
    no_kms: bool,
) -> bool {
    if no_kms || !live_kms_vm.is_some_and(|vm| vm.running) {
        return false;
    }
    let saved_match = st.client_url == client_url
        && state_kms_port(st) == Some(kms_port)
        && !st.vmm_unit.is_empty()
        && unit_active(&st.vmm_unit);
    let persisted_match = persisted_kms.and_then(|k| k.host_port) == Some(kms_port);
    saved_match || persisted_match
}

/// fail BEFORE any side effect if a port we need is already taken, so a clash
/// refuses cleanly instead of half-installing. CIDs auto-offset (see
/// `pick_cid_start`); ports are user-facing, so we refuse with guidance rather
/// than silently moving the address the operator will connect to.
fn preflight_ports(ports: &[TcpPortCheck]) -> Result<()> {
    for (idx, a) in ports.iter().enumerate() {
        for b in ports.iter().skip(idx + 1) {
            if a.port == b.port && listener_addrs_overlap(&a.addr, &b.addr) {
                bail!(
                    "{} and {} both use {}:{}; choose distinct ports",
                    a.flag,
                    b.flag,
                    common_listener_addr(&a.addr, &b.addr),
                    a.port
                );
            }
        }
    }
    for port in ports {
        if port.port == 0 {
            bail!("{} must be between 1 and 65535", port.flag);
        }
        if port.check_free && !ports::tcp_port_free(&port.addr, port.port) {
            if let Some(msg) = &port.fixed_conflict_msg {
                bail!("{msg}");
            }
            bail!(
                "{} port {}:{} is already in use; pass {} <free-port>",
                port.what,
                port.addr,
                port.port,
                port.flag
            );
        }
    }
    Ok(())
}

fn listener_addrs_overlap(a: &str, b: &str) -> bool {
    a == b || a == "0.0.0.0" || b == "0.0.0.0" || a == "::" || b == "::"
}

fn common_listener_addr(a: &str, b: &str) -> String {
    if a == b {
        a.to_string()
    } else {
        format!("{a}/{b}")
    }
}

fn validate_instance(instance: &str) -> Result<()> {
    if instance.is_empty() {
        bail!("--instance must not be empty");
    }
    if !instance
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("--instance may contain only ascii letters, digits, '-', '_', and '.'");
    }
    Ok(())
}

fn validate_install_opts(o: &InstallOpts) -> Result<()> {
    if let Some(instance) = o.instance.as_deref() {
        validate_instance(instance)?;
    }
    if o.key_provider_port == 0 {
        bail!("--key-provider-port must be between 1 and 65535");
    }
    if !o.no_kms && host::other_vmm_host_api_ports().contains(&o.host_api_port) {
        bail!(
            "host-api vsock port {} is already reserved by another dstack-vmm; pass --host-api-port <free-port>",
            o.host_api_port
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KmsVmBootState {
    Pending,
    Ready,
    Failed(String),
}

/// poll VMM-reported guest boot state until the KMS CVM has completed the guest
/// boot script. This avoids probing the KMS HTTPS endpoint before its CA is
/// available, which would require disabling TLS certificate validation.
async fn wait_kms_vm_booted(vmm: &Vmm, vm_id: &str, timeout: Duration) -> KmsVmBootState {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(status) = vmm.status().await {
            if let Some(vm) = status.vms.iter().find(|vm| vm.id == vm_id) {
                let state = kms_vm_boot_state(
                    &vm.status,
                    &vm.boot_progress,
                    &vm.boot_error,
                    vm.instance_id.as_deref(),
                );
                if state != KmsVmBootState::Pending {
                    return state;
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return KmsVmBootState::Pending;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn kms_vm_boot_state(
    status: &str,
    boot_progress: &str,
    boot_error: &str,
    instance_id: Option<&str>,
) -> KmsVmBootState {
    let boot_error = boot_error.trim();
    if !boot_error.is_empty() {
        return KmsVmBootState::Failed(format!("boot error: {boot_error}"));
    }
    match status {
        "exited" | "stopped" | "removing" => {
            return KmsVmBootState::Failed(format!("vm status {status}"));
        }
        _ => {}
    }
    let has_instance = instance_id.is_some_and(|id| !id.trim().is_empty());
    if status == "running" && boot_progress.trim() == "done" && has_instance {
        return KmsVmBootState::Ready;
    }
    KmsVmBootState::Pending
}

/// one-shot liveness probe of the VMM.
async fn vmm_reachable(client_url: &str, token: Option<&str>) -> bool {
    match Vmm::connect_with_token(client_url, token) {
        Ok(vmm) => vmm.status().await.is_ok(),
        Err(_) => false,
    }
}

/// poll the VMM `Status` RPC until it succeeds or the deadline passes.
async fn wait_ready(client_url: &str, token: Option<&str>, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(vmm) = Vmm::connect_with_token(client_url, token) {
            if vmm.status().await.is_ok() {
                return true;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// mint a 256-bit API token, hex-encoded, from the OS RNG.
fn generate_token() -> Result<String> {
    let mut buf = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom").context("opening /dev/urandom")?;
    std::io::Read::read_exact(&mut f, &mut buf).context("reading /dev/urandom")?;
    Ok(hex::encode(buf))
}

/// read a previously written management-API token, if the file exists and is
/// non-empty.
pub(crate) fn read_token_file(path: &Path) -> Option<String> {
    let token = fs::read_to_string(path).ok()?;
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_string())
}

/// write the management-API token atomically with owner-only (0600)
/// permissions — it is a bearer credential, so it is created 0600 up front
/// (never exposed with wider bits, even transiently).
fn write_token_file(path: &Path, token: &str) -> Result<()> {
    dstack_cli_core::fsutil::write_atomic_mode(path, token, 0o600)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_core_tree(root: &Path) {
        fs::create_dir_all(root.join("crates/dstack-cli")).unwrap();
        fs::create_dir_all(root.join("crates/dstack-auth")).unwrap();
        fs::create_dir_all(root.join("vmm")).unwrap();
        fs::create_dir_all(root.join("supervisor")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
    }

    fn tcp_check(what: &'static str, flag: &'static str, port: u16) -> TcpPortCheck {
        TcpPortCheck {
            what,
            flag,
            addr: "127.0.0.1".to_string(),
            port,
            check_free: false,
            fixed_conflict_msg: None,
        }
    }

    #[test]
    fn preflight_rejects_duplicate_requested_ports() {
        let checks = vec![
            tcp_check("dashboard", "--dashboard-port", 19080),
            tcp_check("kms", "--kms-port", 19080),
        ];
        let err = preflight_ports(&checks).unwrap_err().to_string();
        assert!(err.contains("--dashboard-port"));
        assert!(err.contains("--kms-port"));
    }

    #[test]
    fn recognizes_and_normalizes_monorepo_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        create_core_tree(&root.join("dstack"));
        fs::create_dir(root.join("sdk")).unwrap();
        fs::create_dir(root.join("os")).unwrap();
        fs::create_dir(root.join("examples")).unwrap();

        assert!(is_dstack_checkout(root));
        assert!(is_dstack_checkout(&root.join("dstack")));
        assert_eq!(core_source(root), root.join("dstack"));
        assert_eq!(
            checked_source_checkout(root.join("dstack")).unwrap(),
            root.canonicalize().unwrap()
        );
    }

    #[test]
    fn keeps_legacy_core_checkout_compatible() {
        let temp = tempfile::tempdir().unwrap();
        create_core_tree(temp.path());

        assert!(is_dstack_checkout(temp.path()));
        assert_eq!(core_source(temp.path()), temp.path());
        assert_eq!(
            checked_source_checkout(temp.path().to_path_buf()).unwrap(),
            temp.path().canonicalize().unwrap()
        );
    }

    #[test]
    fn source_asset_copy_skips_unneeded_workspace_directories() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        fs::create_dir_all(source.join("crate/src")).unwrap();
        fs::create_dir_all(source.join("crate/target/debug")).unwrap();
        fs::create_dir_all(source.join("crate/tests")).unwrap();
        fs::create_dir_all(source.join("ui/node_modules/package")).unwrap();
        fs::write(source.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(source.join("crate/src/lib.rs"), "").unwrap();
        fs::write(source.join("crate/target/debug/artifact"), "large").unwrap();
        fs::write(source.join("crate/tests/integration.rs"), "large").unwrap();
        fs::write(source.join("ui/node_modules/package/index.js"), "large").unwrap();

        copy_dir_all(&source, &destination).unwrap();

        assert!(destination.join("Cargo.toml").is_file());
        assert!(destination.join("crate/src/lib.rs").is_file());
        assert!(!destination.join("crate/target").exists());
        assert!(!destination.join("crate/tests").exists());
        assert!(!destination.join("ui/node_modules").exists());
    }

    #[test]
    fn preflight_rejects_zero_port() {
        let err = preflight_ports(&[tcp_check("kms", "--kms-port", 0)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("--kms-port"));
        assert!(err.contains("between 1 and 65535"));
    }

    #[test]
    fn instance_rejects_systemd_unsafe_characters() {
        for bad in ["", "a/b", "a b", "a%b"] {
            assert!(
                validate_instance(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        validate_instance("dstack-a_1.2").unwrap();
    }

    #[test]
    fn kms_vm_boot_state_requires_running_done_instance() {
        assert_eq!(
            kms_vm_boot_state("running", "done", "", Some("abc")),
            KmsVmBootState::Ready
        );
        assert_eq!(
            kms_vm_boot_state("running", "setting up docker", "", Some("abc")),
            KmsVmBootState::Pending
        );
        assert_eq!(
            kms_vm_boot_state("running", "done", "failed to start containers", Some("abc")),
            KmsVmBootState::Failed("boot error: failed to start containers".to_string())
        );
    }

    #[test]
    fn resolve_image_pin_requires_digest_in_kms_mode_even_with_deprecated_unpinned_flag() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("dstack-test")).unwrap();
        let images = dir.path().display().to_string();

        for args in [
            vec!["dstackup", "install", "--image", "dstack-test"],
            vec![
                "dstackup",
                "install",
                "--image",
                "dstack-test",
                "--allow-unpinned-image",
            ],
        ] {
            let cli = crate::cli::Cli::try_parse_from(args).unwrap();
            let crate::cli::Command::Install(opts) = cli.command else {
                unreachable!();
            };
            assert!(resolve_image_pin(&opts, &images, Platform::Tdx).is_err());
        }

        // --no-kms still works without digest.txt.
        let cli = crate::cli::Cli::try_parse_from([
            "dstackup",
            "install",
            "--no-kms",
            "--image",
            "dstack-test",
        ])
        .unwrap();
        let crate::cli::Command::Install(opts) = cli.command else {
            unreachable!();
        };
        assert_eq!(
            resolve_image_pin(&opts, &images, Platform::Tdx).unwrap(),
            None
        );

        // With digest.txt present, pinning succeeds.
        fs::write(dir.path().join("dstack-test/digest.txt"), "aa".repeat(32)).unwrap();
        let cli = crate::cli::Cli::try_parse_from([
            "dstackup",
            "install",
            "--image",
            "dstack-test",
            "--allow-unpinned-image",
        ])
        .unwrap();
        let crate::cli::Command::Install(opts) = cli.command else {
            unreachable!();
        };
        assert_eq!(
            resolve_image_pin(&opts, &images, Platform::Tdx).unwrap(),
            Some("aa".repeat(32))
        );
    }

    #[test]
    fn classify_existing_kms_annotations_distinguishes_legacy_malformed_and_complete() {
        // No dstackup.kms.* annotations means a pre-PR KMS VM: warn and skip.
        let mut annotations = BTreeMap::new();
        annotations.insert("other.tool/key".to_string(), "value".to_string());
        assert_eq!(
            classify_existing_kms_annotations(&annotations, "vm-1").unwrap(),
            ExistingKmsBootstrap::LegacyNoAnnotations
        );

        // Any partial or malformed dstackup.kms.* annotation fails closed.
        annotations.insert(ANN_KMS_APP_ID.to_string(), "11".repeat(20));
        assert!(classify_existing_kms_annotations(&annotations, "vm-1").is_err());

        annotations.insert(ANN_KMS_COMPOSE_HASH.to_string(), "22".repeat(32));
        assert!(classify_existing_kms_annotations(&annotations, "vm-1").is_err());

        annotations.insert(ANN_KMS_OS_IMAGE_HASH.to_string(), "not-hex".to_string());
        assert!(classify_existing_kms_annotations(&annotations, "vm-1").is_err());

        // Complete valid annotations survive non-purge destroy and verify cleanly.
        annotations.insert(ANN_KMS_OS_IMAGE_HASH.to_string(), "33".repeat(32));
        assert_eq!(
            classify_existing_kms_annotations(&annotations, "vm-1").unwrap(),
            ExistingKmsBootstrap::Expected(SavedKmsIdentity {
                app_id: "11".repeat(20),
                compose_hash: "22".repeat(32),
                os_image_hash: "33".repeat(32),
            })
        );
    }

    #[test]
    fn scan_persisted_kms_vm_rediscovers_port_annotations_and_rejects_broken_or_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        let vm_dir = dir.path();

        let app_dir = vm_dir.join("vm-app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("vm-manifest.json"),
            r#"{"id":"vm-app","name":"hello-nginx","port_map":[{"from":18080,"to":80}]}"#,
        )
        .unwrap();

        let removing_dir = vm_dir.join("vm-kms-old");
        fs::create_dir_all(&removing_dir).unwrap();
        fs::write(
            removing_dir.join("vm-manifest.json"),
            r#"{"id":"vm-kms-old","name":"dstack-kms","port_map":[{"from":19999,"to":8000}]}"#,
        )
        .unwrap();
        fs::write(removing_dir.join(".removing"), b"").unwrap();

        assert_eq!(scan_persisted_kms_vm(vm_dir, None).unwrap(), None);

        let kms_dir = vm_dir.join("vm-kms");
        fs::create_dir_all(&kms_dir).unwrap();
        fs::write(
            kms_dir.join("vm-manifest.json"),
            format!(
                r#"{{"id":"vm-kms","name":"dstack-kms","port_map":[{{"from":14567,"to":8000}}],"annotations":{{"{ANN_KMS_APP_ID}":"{}"}}}}"#,
                "11".repeat(20)
            ),
        )
        .unwrap();

        let found = scan_persisted_kms_vm(vm_dir, None).unwrap().unwrap();
        assert_eq!(found.id, "vm-kms");
        assert_eq!(found.host_port, Some(14567));
        assert_eq!(
            found.annotations.get(ANN_KMS_APP_ID).map(String::as_str),
            Some("11".repeat(20).as_str())
        );

        // resolve_kms_port preserves the rediscovered port when state was deleted
        // (non-purge destroy -> install) and rejects a conflicting explicit --kms-port.
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from(["dstackup", "install"]).unwrap();
        let crate::cli::Command::Install(opts) = cli.command else {
            unreachable!();
        };
        assert_eq!(
            resolve_kms_port(&opts, &State::default(), Some(&found)).unwrap(),
            14567
        );

        let cli_conflict =
            crate::cli::Cli::try_parse_from(["dstackup", "install", "--kms-port", "15000"])
                .unwrap();
        let crate::cli::Command::Install(opts_conflict) = cli_conflict.command else {
            unreachable!();
        };
        assert!(resolve_kms_port(&opts_conflict, &State::default(), Some(&found)).is_err());

        // Reconciling live and persisted KMS VMs enforces 1:1 identity and refuses unloaded
        // or mismatched states.
        let matching_live = rpc::VmInfo {
            id: "vm-kms".to_string(),
            name: "dstack-kms".to_string(),
            status: "running".to_string(),
            running: true,
            ..Default::default()
        };
        reconcile_live_and_persisted_kms(Some(&found), Some(&matching_live), vm_dir, "dstack-vmm")
            .unwrap();
        reconcile_live_and_persisted_kms(None, None, vm_dir, "dstack-vmm").unwrap();

        let err = reconcile_live_and_persisted_kms(Some(&found), None, vm_dir, "dstack-vmm")
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not load it"), "unexpected error: {err}");

        let err =
            reconcile_live_and_persisted_kms(None, Some(&matching_live), vm_dir, "dstack-vmm")
                .unwrap_err()
                .to_string();
        assert!(err.contains("not present under"), "unexpected error: {err}");

        let mismatched_live = rpc::VmInfo {
            id: "vm-kms-other".to_string(),
            ..matching_live
        };
        let err = reconcile_live_and_persisted_kms(
            Some(&found),
            Some(&mismatched_live),
            vm_dir,
            "dstack-vmm",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("resolve the mismatch"),
            "unexpected error: {err}"
        );

        // Multiple persisted dstack-kms VMs without a saved ID fail closed.
        let second_kms = vm_dir.join("vm-kms-2");
        fs::create_dir_all(&second_kms).unwrap();
        fs::write(
            second_kms.join("vm-manifest.json"),
            r#"{"id":"vm-kms-2","name":"dstack-kms","port_map":[{"from":14568,"to":8000}]}"#,
        )
        .unwrap();
        assert!(scan_persisted_kms_vm(vm_dir, None).is_err());
        assert_eq!(
            scan_persisted_kms_vm(vm_dir, Some("vm-kms"))
                .unwrap()
                .unwrap()
                .id,
            "vm-kms"
        );
        fs::remove_dir_all(&second_kms).unwrap();

        // Unparsable manifest fails closed instead of being silently skipped.
        let broken_dir = vm_dir.join("vm-broken");
        fs::create_dir_all(&broken_dir).unwrap();
        fs::write(broken_dir.join("vm-manifest.json"), "{not json").unwrap();
        assert!(scan_persisted_kms_vm(vm_dir, None).is_err());
    }

    #[test]
    fn preflight_allowlist_blocks_fresh_install_and_malformed_files() {
        let dir = tempfile::tempdir().unwrap();
        let allow_path = dir.path().join("auth-allowlist.json");

        // Fresh host with no allowlist passes.
        preflight_allowlist(&allow_path, false, false, false).unwrap();

        // Populate rootEpochs as after an earlier install + non-purge destroy.
        config::ensure_allowlist(&allow_path, &HostConfig::default()).unwrap();
        config::register_kms_root_epoch_in_allowlist(
            &allow_path,
            &"11".repeat(20),
            &[0x30; 48],
            &[0x02; 33],
        )
        .unwrap();

        // Fresh install (no existing KMS VM) fails fast in preflight.
        assert!(preflight_allowlist(&allow_path, false, false, false).is_err());
        // Re-install with an existing KMS VM or --no-start/--no-kms passes preflight.
        preflight_allowlist(&allow_path, false, false, true).unwrap();
        preflight_allowlist(&allow_path, false, true, false).unwrap();
        preflight_allowlist(&allow_path, true, false, false).unwrap();

        // Malformed allowlist fails in preflight even under --no-kms or --no-start.
        fs::write(&allow_path, "{not json").unwrap();
        assert!(preflight_allowlist(&allow_path, true, false, false).is_err());
        assert!(preflight_allowlist(&allow_path, false, true, true).is_err());
    }

    #[test]
    fn select_existing_kms_vm_matches_id_or_name_and_rejects_removing_or_ambiguous() {
        let vm = rpc::VmInfo {
            id: "vm-kms-1".to_string(),
            name: "dstack-kms".to_string(),
            status: "stopped".to_string(),
            running: false,
            ..Default::default()
        };
        let found = select_existing_kms_vm(std::slice::from_ref(&vm), None)
            .unwrap()
            .unwrap();
        assert_eq!(found.id, "vm-kms-1");

        let second = rpc::VmInfo {
            id: "vm-kms-2".to_string(),
            ..vm.clone()
        };
        assert!(select_existing_kms_vm(&[vm.clone(), second.clone()], None).is_err());
        assert_eq!(
            select_existing_kms_vm(&[vm.clone(), second], Some("vm-kms-2"))
                .unwrap()
                .unwrap()
                .id,
            "vm-kms-2"
        );

        let removing = rpc::VmInfo {
            status: "removing".to_string(),
            ..vm
        };
        assert!(select_existing_kms_vm(&[removing], None).is_err());
    }

    #[test]
    fn running_kms_needs_boot_wait_treats_done_na_and_running_as_ready() {
        assert!(!running_kms_needs_boot_wait("done"));
        assert!(!running_kms_needs_boot_wait("N/A"));
        assert!(!running_kms_needs_boot_wait("running"));
        assert!(running_kms_needs_boot_wait(""));
        assert!(running_kms_needs_boot_wait("booting"));
        assert!(running_kms_needs_boot_wait("setting up docker"));
    }

    #[test]
    fn preflight_ports_uses_fixed_conflict_message_for_persisted_kms_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut check = tcp_check("kms", "--kms-port", port);
        check.check_free = true;
        check.fixed_conflict_msg = Some(format!(
            "existing KMS VM vm-kms forwards host port 127.0.0.1:{port}, which is already in use"
        ));
        let err = preflight_ports(&[check]).unwrap_err().to_string();
        assert!(err.contains("existing KMS VM vm-kms"), "unexpected: {err}");
        assert!(!err.contains("pass --kms-port"), "unexpected: {err}");
    }
}
