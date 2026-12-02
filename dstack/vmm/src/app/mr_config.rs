// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Application identity and VM measurement-configuration derivation.

use anyhow::{bail, Context, Result};
use base64::prelude::*;
use dstack_kms_rpc::{kms_client::KmsClient, SealedEnvPubKeyRequest};
use dstack_types::mr_config::{MrConfig, MrConfigV3};
use dstack_types::{gpu_policy_hash, AppCompose, TeeVariant};
use fs_err as fs;
use ra_rpc::client::RaClient;
use sha2::{Digest, Sha256};

use super::{GpuConfig, ImageInfo, Manifest, VmWorkDir};
use crate::config::{Config, CvmConfig, CvmPlatform};

fn bind_init_script_hashes(mut mr_config: MrConfigV3, app_compose: &AppCompose) -> MrConfigV3 {
    if app_compose.manifest_version_u32().unwrap_or_default() >= 3 {
        let hashes = app_compose
            .init_script
            .iter()
            .map(|script| Sha256::digest(script.as_bytes()).to_vec())
            .collect();
        mr_config = mr_config.with_init_script_hashes(hashes);
    }
    mr_config
}

pub(super) const MR_CONFIG_V3_REQUIRED: &str =
    "key provider ID and app epoch pins require MrConfigV3, but use_mrconfigid is disabled";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MrConfigVersion {
    V1,
    V3,
}

pub(super) fn mr_config_version(
    manifest: &Manifest,
    platform: CvmPlatform,
    use_mrconfigid: bool,
    has_key_provider_id: bool,
) -> Result<Option<MrConfigVersion>> {
    if manifest.simulated_tee == Some(dstack_types::TeeVariant::DstackAmdSevSnp) {
        return Ok(Some(MrConfigVersion::V3));
    }
    if manifest.no_tee {
        return Ok(None);
    }
    let has_pins = has_key_provider_id || manifest.app_epoch.is_some();
    match platform {
        CvmPlatform::AmdSevSnp => Ok(Some(MrConfigVersion::V3)),
        CvmPlatform::Tdx if has_pins && !use_mrconfigid => bail!(MR_CONFIG_V3_REQUIRED),
        CvmPlatform::Tdx if !use_mrconfigid => Ok(None),
        CvmPlatform::Tdx if has_pins => Ok(Some(MrConfigVersion::V3)),
        CvmPlatform::Tdx => Ok(Some(MrConfigVersion::V1)),
    }
}

pub(super) fn tdx_mr_config_id(workdir: &VmWorkDir, app_compose: &AppCompose) -> Result<String> {
    if let Some(document) = workdir
        .sys_config()
        .context("failed to read sys config for tdx mrconfigid")?
        .mr_config
    {
        MrConfigV3::from_document(&document).context("invalid mr_config document")?;
        return Ok(BASE64_STANDARD.encode(MrConfigV3::tdx_mr_config_id_from_document(&document)));
    }

    let compose_hash = workdir
        .app_compose_hash()
        .context("failed to get compose hash")?;
    let mr_config = if app_compose.key_provider_id.is_empty() {
        MrConfig::V1 {
            compose_hash: &compose_hash,
        }
    } else {
        let instance_info = workdir
            .instance_info()
            .context("failed to get instance info")?;
        let app_id = if instance_info.app_id.is_empty() {
            &compose_hash[..20]
        } else {
            &instance_info.app_id
        };
        MrConfig::V2 {
            compose_hash: &compose_hash,
            app_id: &app_id.try_into().context("invalid app ID")?,
            key_provider: app_compose.key_provider(),
            key_provider_id: &app_compose.key_provider_id,
        }
    };
    Ok(BASE64_STANDARD.encode(mr_config.to_mr_config_id()))
}

pub(super) fn snp_host_data(workdir: &VmWorkDir) -> Result<String> {
    let document = workdir
        .sys_config()
        .context("failed to read sys config for amd sev-snp host-data")?
        .mr_config
        .context("mr_config is required for amd sev-snp host-data")?;
    MrConfigV3::from_document(&document).context("invalid mr_config document")?;
    Ok(BASE64_STANDARD.encode(MrConfigV3::snp_host_data_from_document(&document)))
}

/// The MrConfig version of a launch, refusing an app epoch pin it cannot bind.
fn launch_mr_config_version(
    manifest: &Manifest,
    config: &CvmConfig,
    app_compose: &AppCompose,
) -> Result<Option<MrConfigVersion>> {
    let version = mr_config_version(
        manifest,
        config.resolved_platform(),
        config.use_mrconfigid,
        !app_compose.key_provider_id.is_empty(),
    )?;
    if manifest.app_epoch.is_some() {
        if !app_compose.key_provider().is_kms() {
            bail!("an app epoch pin requires the KMS key provider");
        }
        if version != Some(MrConfigVersion::V3) {
            bail!("an app epoch pin requires a TEE launch that binds MrConfigV3");
        }
    }
    Ok(version)
}

fn is_snp_launch(manifest: &Manifest, platform: CvmPlatform) -> bool {
    manifest.simulated_tee == Some(TeeVariant::DstackAmdSevSnp)
        || (!manifest.no_tee && platform == CvmPlatform::AmdSevSnp)
}

/// KMS URLs the VMM tries from the host to resolve the current app epoch.
///
/// When the VM manifest does not override `kms_urls`, prefer the host-side
/// top-level `config.kms_url` ahead of `config.cvm.kms_urls`: under QEMU
/// user-mode networking `cvm.kms_urls` carries the guest-only `10.0.2.2`
/// alias, which is not routable from the host.
fn app_epoch_kms_urls<'a>(manifest: &'a Manifest, config: &'a Config) -> Vec<&'a str> {
    if !manifest.kms_urls.is_empty() {
        return manifest.kms_urls.iter().map(String::as_str).collect();
    }
    let mut urls = Vec::new();
    if !config.kms_url.is_empty() {
        urls.push(config.kms_url.as_str());
    }
    for url in &config.cvm.kms_urls {
        if !urls.contains(&url.as_str()) {
            urls.push(url.as_str());
        }
    }
    urls
}

/// The app epoch a launch binds in MrConfigV3: the pin, or on SEV-SNP with KMS
/// keys the KMS's current app epoch, since SEV-SNP has no runtime register to
/// measure the epoch the guest is served. Images predating the field get none.
pub(crate) async fn launch_app_epoch(
    manifest: &Manifest,
    config: &Config,
    app_compose: &AppCompose,
    image: &ImageInfo,
) -> Result<Option<u32>> {
    if !image.app_epoch_pin {
        if manifest.app_epoch.is_some() {
            bail!("image {:?} does not support app epoch pins", manifest.image);
        }
        return Ok(None);
    }
    if manifest.app_epoch.is_some()
        || !app_compose.key_provider().is_kms()
        || !is_snp_launch(manifest, config.cvm.resolved_platform())
    {
        return Ok(manifest.app_epoch);
    }
    let kms_urls = app_epoch_kms_urls(manifest, config);
    if kms_urls.is_empty() {
        bail!("an amd sev-snp launch with KMS keys needs a KMS URL to read the app epoch");
    }
    let app_id = hex::decode(&manifest.app_id).context("invalid app ID")?;
    let mut errors = vec![];
    for url in kms_urls {
        // The answer needs no authentication: it is measured, and the KMS
        // policy decides whether the epoch may serve this instance. The URL is
        // the one the guest derives (`kms_rpc_url` in dstack-util).
        let base = url.trim_end_matches('/');
        let url = if base.ends_with("/prpc") {
            base.to_string()
        } else {
            format!("{base}/prpc")
        };
        let request = SealedEnvPubKeyRequest {
            app_id: app_id.clone(),
            app_epoch: None,
        };
        let response = async {
            KmsClient::new(RaClient::new(url.clone(), true)?)
                .get_sealed_env_pub_key(request)
                .await
        };
        match response.await {
            Ok(response) => return Ok(Some(response.app_epoch)),
            Err(err) => errors.push(format!("{url}: {err:#}")),
        }
    }
    bail!(
        "failed to read the current app epoch from the KMS: {}",
        errors.join("; ")
    )
}

/// Refuse an app epoch pin at deployment rather than at the next launch.
pub(crate) fn validate_app_epoch_pin(
    manifest: &Manifest,
    config: &CvmConfig,
    compose_file: &str,
) -> Result<()> {
    if manifest.app_epoch.is_none() {
        return Ok(());
    }
    let app_compose: AppCompose =
        serde_json::from_str(compose_file).context("invalid app compose")?;
    launch_mr_config_version(manifest, config, &app_compose).map(drop)
}

impl VmWorkDir {
    /// `app_epoch` is what [`launch_app_epoch`] resolved for this launch.
    pub(crate) fn prepare_mr_config(
        &self,
        manifest: &Manifest,
        config: &CvmConfig,
        app_compose: &AppCompose,
        app_epoch: Option<u32>,
    ) -> Result<Option<String>> {
        match launch_mr_config_version(manifest, config, app_compose)? {
            Some(MrConfigVersion::V3) => self
                .prepare_mr_config_v3(
                    app_compose,
                    manifest.gpus.as_ref().is_some_and(GpuConfig::has_gpus),
                    app_epoch,
                )
                .map(Some),
            Some(MrConfigVersion::V1) | None => Ok(None),
        }
    }

    fn prepare_mr_config_v3(
        &self,
        app_compose: &AppCompose,
        has_gpus: bool,
        app_epoch: Option<u32>,
    ) -> Result<String> {
        let compose_hash = self
            .app_compose_hash()
            .context("failed to get compose hash")?;
        let gpu_policy_hash = if has_gpus {
            let compose_json = fs::read(self.app_compose_path())
                .context("failed to read app compose for GPU policy hash")?;
            Some(
                gpu_policy_hash(&compose_json)
                    .context("failed to hash raw GPU policy")?
                    .to_vec(),
            )
        } else {
            None
        };
        let mut instance_info = self
            .instance_info_or_default()
            .context("failed to get instance info")?;
        let app_id = if instance_info.app_id.is_empty() {
            compose_hash[..20].to_vec()
        } else {
            instance_info.app_id.clone()
        };
        if app_id.len() != 20 {
            bail!(
                "invalid app ID length: expected 20 bytes, got {}",
                app_id.len()
            );
        }

        let disk_reusable = !app_compose.key_provider().is_none();
        if !disk_reusable || instance_info.instance_id_seed.is_empty() {
            instance_info.instance_id_seed = {
                let mut seed = vec![0_u8; 20];
                getrandom::fill(&mut seed).context("failed to generate instance ID seed")?;
                seed
            };
        }

        let instance_id = if app_compose.no_instance_id {
            Vec::new()
        } else {
            let mut id_path = instance_info.instance_id_seed.clone();
            id_path.extend_from_slice(&app_id);
            Sha256::digest(id_path)[..20].to_vec()
        };
        instance_info.app_id = app_id.clone();
        instance_info.instance_id = instance_id.clone();
        safe_write::safe_write(
            self.instance_info_path(),
            serde_json::to_string(&instance_info).context("failed to serialize instance info")?,
        )
        .context("failed to write instance info")?;

        // Manifest v3 is the fail-closed capability signal: older guests
        // reject its string version instead of seeing an unknown MrConfigV3
        // field generated by a newer VMM.
        let mr_config = MrConfigV3::new(
            app_id,
            compose_hash.to_vec(),
            gpu_policy_hash,
            app_compose.key_provider(),
            app_compose.key_provider_id.clone(),
            instance_id,
        )
        .with_app_epoch(app_epoch);
        Ok(bind_init_script_hashes(mr_config, app_compose).to_canonical_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dstack_types::KeyProviderKind;

    #[test]
    fn relaunch_preserves_snp_sealing_parameters() {
        let temp = tempfile::tempdir().unwrap();
        let workdir = VmWorkDir::new(temp.path());
        fs::create_dir_all(workdir.shared_dir()).unwrap();
        let mut compose = app_compose(serde_json::json!("3"));
        compose.key_provider = Some(KeyProviderKind::SevSnp);
        fs::write(
            workdir.app_compose_path(),
            serde_json::to_vec(&compose).unwrap(),
        )
        .unwrap();
        let original = serde_json::json!({
            "instance_id_seed": "11".repeat(20),
            "instance_id": "22".repeat(20),
            "app_id": "33".repeat(20),
            "snp_sealing": {"version": 1, "tcb_version": "257"}
        });
        fs::write(workdir.instance_info_path(), original.to_string()).unwrap();
        workdir.prepare_mr_config_v3(&compose, false, None).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(workdir.instance_info_path()).unwrap()).unwrap();
        assert_eq!(saved["snp_sealing"], original["snp_sealing"]);
        assert_eq!(saved["instance_id_seed"], original["instance_id_seed"]);
    }

    fn app_compose(manifest_version: serde_json::Value) -> AppCompose {
        serde_json::from_value(serde_json::json!({
            "manifest_version": manifest_version,
            "name": "test",
            "runner": "docker-compose"
        }))
        .unwrap()
    }

    fn base_mr_config() -> MrConfigV3 {
        MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            KeyProviderKind::None,
            Vec::new(),
            vec![0x33; 20],
        )
    }

    #[test]
    fn manifest_v2_omits_init_script_hashes() {
        let document =
            bind_init_script_hashes(base_mr_config(), &app_compose(serde_json::json!(2)))
                .to_canonical_json();
        let document: serde_json::Value = serde_json::from_str(&document).unwrap();
        assert!(document.get("init_script_hashes").is_none());
    }

    #[test]
    fn manifest_v3_includes_empty_init_script_hashes() {
        let document =
            bind_init_script_hashes(base_mr_config(), &app_compose(serde_json::json!("3")))
                .to_canonical_json();
        let document: serde_json::Value = serde_json::from_str(&document).unwrap();
        assert_eq!(document["init_script_hashes"], serde_json::json!([]));
    }

    #[test]
    fn app_epoch_kms_urls_prefers_host_kms_url() {
        let mut config: Config = crate::Figment::from(crate::config::load_config_figment(None))
            .extract()
            .unwrap();
        config.kms_url = "https://127.0.0.1:13443".into();
        config.cvm.kms_urls = vec![
            "https://10.0.2.2:13443".into(),
            "https://127.0.0.1:13443".into(),
        ];

        let mut manifest = Manifest::from_json(serde_json::json!({
            "id": "vm-1",
            "name": "vm-1",
            "app_id": "11".repeat(20),
            "vcpu": 2,
            "memory": 2048,
            "disk_size": 1024,
            "image": "dstack-0.6.7",
            "port_map": [],
            "created_at_ms": 0
        }))
        .unwrap();

        assert_eq!(
            app_epoch_kms_urls(&manifest, &config),
            vec!["https://127.0.0.1:13443", "https://10.0.2.2:13443"]
        );

        manifest.kms_urls = vec!["https://override.example".into()];
        assert_eq!(
            app_epoch_kms_urls(&manifest, &config),
            vec!["https://override.example"]
        );

        manifest.kms_urls.clear();
        config.kms_url.clear();
        assert_eq!(
            app_epoch_kms_urls(&manifest, &config),
            vec!["https://10.0.2.2:13443", "https://127.0.0.1:13443"]
        );
    }
}
