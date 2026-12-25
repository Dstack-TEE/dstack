// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use crate::app::{
    launch_app_epoch, make_sys_config, needs_netd_interface, resolved_networks, settle_vhost,
    simulator_config_for_manifest, sync_tee_simulator_config, Image, VmConfig, VmWorkDir,
};
use crate::config::Config;
use crate::main_service;
use anyhow::{Context, Result};
use fs_err as fs;

/// Truncate by character: slicing at byte 200 panics inside a multi-byte character.
fn compose_preview(compose_file: &str) -> String {
    const PREVIEW_CHARS: usize = 200;
    let preview: String = compose_file.chars().take(PREVIEW_CHARS).collect();
    if preview.len() < compose_file.len() {
        format!("{preview}...")
    } else {
        preview
    }
}

pub async fn run_one_shot(
    vm_config_path: &str,
    config: Config,
    workdir_option: Option<String>,
    dry_run: bool,
) -> Result<()> {
    use dstack_types::AppCompose;
    use dstack_vmm_rpc::VmConfiguration;
    use main_service::create_manifest_from_vm_config;

    // Dynamically allocate CID by scanning running QEMU processes (ps aux method)
    let mut existing_cids = Vec::new();
    if let Ok(output) = std::process::Command::new("ps").args(["aux"]).output() {
        let ps_output = String::from_utf8_lossy(&output.stdout);
        let qemu_lines: Vec<&str> = ps_output
            .lines()
            .filter(|line| line.contains("qemu-system-x86_64") && line.contains("guest-cid"))
            .collect();

        for line in &qemu_lines {
            if let Some(cid_part) = line.split("guest-cid=").nth(1) {
                if let Some(cid_str) = cid_part.split_whitespace().next() {
                    if let Ok(cid) = cid_str.parse::<u32>() {
                        existing_cids.push(cid);
                    }
                }
            }
        }
    }

    // Allocate a free CID in the configured range
    let mut one_shot_cid = config.cvm.cid_start;
    while existing_cids.contains(&one_shot_cid) {
        one_shot_cid += 1;
        if one_shot_cid >= config.cvm.cid_start + config.cvm.cid_pool_size {
            anyhow::bail!(
                "CID pool exhausted - too many VMs running. Found CIDs: {:?}",
                existing_cids
            );
        }
    }

    println!(
        "# Allocated CID: {} (found {} existing QEMU VMs with CIDs: {:?})",
        one_shot_cid,
        existing_cids.len(),
        existing_cids
    );

    println!("# One-shot VM execution mode");
    println!("# Configuration: {}", vm_config_path);

    // Read and parse the VM configuration file
    let vm_config_json = fs_err::read_to_string(vm_config_path)
        .with_context(|| format!("Failed to read VM configuration file: {}", vm_config_path))?;

    // Parse VM configuration
    let vm_config: VmConfiguration = serde_json::from_str(&vm_config_json)
        .with_context(|| format!("Failed to parse VM configuration from: {}", vm_config_path))?;

    // Calculate compose_hash using the same logic as main_service
    let compose_hash = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&vm_config.compose_file);
        hex::encode(hasher.finalize())
    };

    // Create manifest using shared logic
    let manifest = create_manifest_from_vm_config(vm_config.clone(), &config.cvm)?;
    let gpus = manifest.gpus.as_ref().cloned().unwrap_or_default();
    crate::app::qemu::check_passthrough_pci64(&gpus, config.cvm.qemu_pci_hole64_size)?;

    // Load image
    let image_path = config.image.path.join(&manifest.image);
    let image = Image::load(&image_path)
        .with_context(|| format!("Failed to load image: {}", image_path.display()))?;

    // Create or use specified workdir and setup files
    let workdir_path = match workdir_option {
        Some(workdir_str) => std::path::PathBuf::from(workdir_str),
        None => {
            // Create a persistent directory in current working directory
            let vm_name = &manifest.name;
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let workdir_name = format!("dstack-oneshot-{}-{}", vm_name, timestamp);
            std::env::current_dir()?.join(workdir_name)
        }
    };

    let vm_work_dir = VmWorkDir::new(&workdir_path);
    if vm_work_dir.uses_sealed_env(&vm_config.encrypted_env, &vm_config.sealed_env)?
        && !image.info.sealed_env
    {
        anyhow::bail!("image {:?} does not support sealed_env; provide encrypted_env or choose a compatible image", manifest.image);
    }
    fs::create_dir_all(&workdir_path)
        .with_context(|| format!("failed to create workdir: {}", workdir_path.display()))?;

    vm_work_dir
        .put_manifest(&manifest)
        .context("Failed to write manifest")?;

    // Setup shared directory and files
    let shared_dir = vm_work_dir.shared_dir();
    fs_err::create_dir_all(&shared_dir).context("Failed to create shared directory")?;

    // Create app compose file content and parse AppCompose instance
    let (app_compose_content, _app_compose) = if vm_config.compose_file.is_empty() {
        // Create default compose JSON directly as string
        let gateway_enabled = !vm_config.gateway_urls.is_empty();
        let kms_enabled = !vm_config.kms_urls.is_empty();

        let default_compose = format!(
            r#"{{
"manifest_version": 1,
"name": "{}",
"runner": "none",
"gateway_enabled": {},
"tproxy_enabled": false,
"kms_enabled": {},
"public_logs": false,
"public_sysinfo": false,
"public_tcbinfo": true,
"local_key_provider_enabled": false,
"no_instance_id": false,
"secure_time": true,
"features": [],
"allowed_envs": []
}}"#,
            vm_config.name, gateway_enabled, kms_enabled
        );

        // Parse the default compose to get AppCompose instance for gateway_enabled() call
        let app_compose: AppCompose =
            serde_json::from_str(&default_compose).context("Failed to parse default AppCompose")?;

        (default_compose, app_compose)
    } else {
        // Parse AppCompose with enhanced error handling for flatten issues
        match serde_json::from_str::<AppCompose>(&vm_config.compose_file) {
            Ok(compose) => (vm_config.compose_file.clone(), compose),
            Err(e) => {
                let error_msg = e.to_string();
                if error_msg.contains("can only flatten structs and maps") {
                    anyhow::bail!(
                        "AppCompose flatten error when parsing compose_file: {}

This error occurs because the AppCompose struct has a flattened field for gateway settings.
The issue is likely in the compose_file content:

Common causes:
1. 'gateway_enabled' or 'tproxy_enabled' fields have wrong type (should be boolean)
2. Boolean fields are provided as strings (\"true\" instead of true)
3. Missing quotes around boolean values in JSON

Example of correct compose_file structure:
{{
\"manifest_version\": 1,
\"name\": \"my-app\",
\"runner\": \"none\",
\"gateway_enabled\": true,
\"tproxy_enabled\": false,
\"kms_enabled\": false
}}

Debug: Compose file content (first 200 chars):
{}",
                        error_msg,
                        compose_preview(&vm_config.compose_file)
                    );
                }

                return Err(e).with_context(|| {
                    format!(
                        "Failed to parse compose_file as AppCompose: {}

Compose file content (first 200 chars):
{}",
                        error_msg,
                        compose_preview(&vm_config.compose_file)
                    )
                });
            }
        }
    };

    // Write the JSON string directly (no serialization needed)
    fs_err::write(vm_work_dir.app_compose_path(), app_compose_content)
        .context("Failed to write app compose file")?;

    // Write other files if present
    vm_work_dir.write_env(&vm_config.encrypted_env, &vm_config.sealed_env)?;

    if !vm_config.user_config.is_empty() {
        fs_err::write(vm_work_dir.user_config_path(), &vm_config.user_config)
            .context("Failed to write user config")?;
    }

    // Create missing files that VMM's prepare_work_dir() and sync_dynamic_config() create

    // 1. Create .instance_info (needed for mrconfigid)
    let instance_info = serde_json::json!({
        "instance_id_seed": "4befb40617034796ce9aad5b07b812359d8817bd", // Use a fixed seed for one-shot
        "instance_id": "", // Empty like in the successful VM
        "app_id": &manifest.app_id
    });
    fs_err::write(
        vm_work_dir.instance_info_path(),
        serde_json::to_string(&instance_info)?,
    )
    .context("Failed to write instance info")?;

    // 2. Create .sys-config.json (critical for 0.5.x VMs)
    // Use manifest URLs if available, fallback to config URLs (matching VMM's sync_dynamic_config logic)
    let app_compose = vm_work_dir
        .app_compose()
        .context("Failed to get app compose")?;
    let app_epoch = launch_app_epoch(&manifest, &config, &app_compose, &image.info).await?;
    let mr_config = vm_work_dir
        .prepare_mr_config(&manifest, &config.cvm, &app_compose, app_epoch)
        .context("Failed to prepare mr_config")?;
    let sys_config_str = make_sys_config(
        &config,
        &manifest,
        &compose_hash,
        mr_config,
        Some(&app_compose),
    )?;
    let sys_config_path = vm_work_dir.shared_dir().join(".sys-config.json");
    fs_err::write(&sys_config_path, &sys_config_str).context("Failed to write sys config")?;
    let simulator_config = simulator_config_for_manifest(&config.cvm, &manifest)?;
    sync_tee_simulator_config(
        &vm_work_dir.shared_dir(),
        simulator_config.as_ref(),
        &sys_config_str,
    )?;

    // Create vm-state.json with initial state
    vm_work_dir
        .set_started(false)
        .context("Failed to create vm-state.json")?;

    // Build VM config and generate QEMU command

    let vm_builder_config = VmConfig {
        manifest: manifest.clone(),
        image,
        cid: one_shot_cid, // Avoid conflict with existing VMs
        workdir: workdir_path.clone(),
        gateway_enabled: app_compose.gateway_enabled(),
    };

    let mut runtime_networks = resolved_networks(&manifest, &config.cvm);
    // Settle the data plane before anything reads it, so `vhost_enabled()` is a
    // decision rather than a request and the launch does not warn about a
    // `/dev/vhost-net` the netdev it then builds never opens.
    settle_vhost(&mut runtime_networks);
    // Bridge and macvtap host interfaces belong to netd, whose lifecycle
    // one-shot does not manage. Refusing is the honest answer: the alternative
    // was to quietly build a different interface here than the server would,
    // and then report the VM as if it had the one it asked for.
    if !dry_run && runtime_networks.iter().any(needs_netd_interface) {
        anyhow::bail!(
            "one-shot execution does not manage netd interface lifecycle, which bridge and \
             macvtap networking need; run the VMM server directly or use --dry-run"
        );
    }

    let process_configs = vm_builder_config
        .config_qemu(&workdir_path, &config.cvm, &gpus, &runtime_networks)
        .context("Failed to build QEMU configuration")?;

    // Get the main QEMU process config (first in the list)
    let process_config = process_configs
        .into_iter()
        .next()
        .context("No QEMU process configuration generated")?;

    // Build the QEMU command
    let mut full_command = vec![process_config.command.clone()];
    full_command.extend(process_config.args.clone());

    println!("# Working directory: {}", workdir_path.display());
    println!("# Compose hash: {}", compose_hash);
    println!("# App ID: {}", manifest.app_id);
    println!("# VM ID: {}", manifest.id);
    println!("#");
    println!("# QEMU Command:");
    println!("{}", full_command.join(" "));

    if dry_run {
        println!("# Dry run mode - QEMU command not executed");
        println!(
            "# To execute, run: --one-shot {} (without --dry-run)",
            vm_config_path
        );
    } else {
        println!("# Executing QEMU...");

        crate::gpu_reset::sanitize_on_attach(&config.cvm.gpu, &gpus)
            .context("Failed to sanitize GPUs before QEMU launch")?;

        let mut cmd = std::process::Command::new(&process_config.command);
        cmd.args(&process_config.args);

        // Apply environment variables from ProcessConfig
        if !process_config.env.is_empty() {
            cmd.envs(&process_config.env);
        }

        // Configure stdio to match supervisor behavior
        if !process_config.stdout.is_empty() {
            let stdout_file =
                fs::File::create(&process_config.stdout).context("Failed to create stdout file")?;
            cmd.stdout(stdout_file.into_file());
        }
        if !process_config.stderr.is_empty() {
            let stderr_file =
                fs::File::create(&process_config.stderr).context("Failed to create stderr file")?;
            cmd.stderr(stderr_file.into_file());
        }

        cmd.current_dir(&workdir_path);
        cmd.stdin(std::process::Stdio::null());

        // Execute QEMU command
        let status = cmd.status().context("Failed to execute QEMU command")?;

        if status.success() {
            println!("# QEMU execution completed successfully");
        } else {
            eprintln!("# QEMU exited with status: {}", status);

            // Show output files if they exist
            if !process_config.stdout.is_empty() {
                if let Ok(stdout_content) = fs_err::read_to_string(&process_config.stdout) {
                    if !stdout_content.trim().is_empty() {
                        eprintln!("# QEMU stdout output:");
                        eprintln!("{}", stdout_content);
                    }
                }
            }
            if !process_config.stderr.is_empty() {
                if let Ok(stderr_content) = fs_err::read_to_string(&process_config.stderr) {
                    if !stderr_content.trim().is_empty() {
                        eprintln!("# QEMU stderr output:");
                        eprintln!("{}", stderr_content);
                    }
                }
            }

            eprintln!("# Try running with --dry-run to check the generated command");
            anyhow::bail!("QEMU exited with status: {status}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rocket::async_test]
    async fn sealed_env_requires_a_capable_image_before_writing_one_shot_state() {
        use rocket::figment::{
            providers::{Format, Toml},
            Figment,
        };
        for capability in [None, Some(false)] {
            for existing in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let mut config: Config = Figment::from(Toml::string(crate::config::DEFAULT_CONFIG))
                    .extract()
                    .unwrap();
                config.image.path = dir.path().join("images");
                let image_dir = config.image.path.join("legacy");
                fs::create_dir_all(&image_dir).unwrap();
                fs::write(image_dir.join("kernel"), b"kernel").unwrap();
                fs::write(image_dir.join("initrd"), b"initrd").unwrap();
                let mut metadata = serde_json::json!({"kernel": "kernel", "initrd": "initrd"});
                if let Some(capability) = capability {
                    metadata["sealed_env"] = capability.into();
                }
                fs::write(image_dir.join("metadata.json"), metadata.to_string()).unwrap();
                let workdir = dir.path().join("vm");
                let state = VmWorkDir::new(&workdir);
                if existing {
                    fs::create_dir_all(state.shared_dir()).unwrap();
                    // Presence alone selects the sealed format, even for an empty file.
                    fs::write(state.sealed_env_path(), b"").unwrap();
                    fs::write(state.manifest_path(), b"original manifest").unwrap();
                }
                let request = dstack_vmm_rpc::VmConfiguration {
                    name: "test".into(),
                    image: "legacy".into(),
                    vcpu: 1,
                    memory: 1024,
                    disk_size: 1,
                    compose_file: r#"{"manifest_version":2,"name":"test","runner":"none"}"#.into(),
                    sealed_env: if existing { vec![] } else { b"sealed".to_vec() },
                    ..Default::default()
                };
                let path = dir.path().join("vm.json");
                fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
                let error = run_one_shot(
                    path.to_str().unwrap(),
                    config,
                    Some(workdir.to_str().unwrap().into()),
                    true,
                )
                .await
                .unwrap_err();
                assert!(
                    format!("{error:#}").contains("does not support sealed_env"),
                    "{error:#}"
                );
                if existing {
                    assert_eq!(
                        fs::read(state.manifest_path()).unwrap(),
                        b"original manifest"
                    );
                } else {
                    assert!(!workdir.exists());
                }
            }
        }
    }

    #[test]
    fn compose_preview_truncates_by_character() {
        let preview = compose_preview(&"\u{4e2d}".repeat(250));
        assert_eq!(preview.chars().count(), 203);
    }
}
