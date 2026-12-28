// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Application identity and VM measurement-configuration derivation.

use anyhow::{bail, Context, Result};
use base64::prelude::*;
use dstack_kms_rpc::{kms_client::KmsClient, SealedEnvPubKeyRequest};
use dstack_types::mr_config::{MrConfig, MrConfigV3};
use dstack_types::version::Version;
use dstack_types::{gpu_policy_hash, AppCompose, InstanceInfo, TeeVariant};
use fs_err as fs;
use mock_attestation::platform_provides_tpm;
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

/// Whether the guest uses the instance ID derived here. On a platform with its
/// own TPM it also hashes in a key of that TPM. Without a key provider, guests
/// up to 0.6.8 replace the seed on every boot unless they run on SEV-SNP.
fn guest_uses_derived_instance_id(
    manifest: &Manifest,
    platform: CvmPlatform,
    app_compose: &AppCompose,
    image: &ImageInfo,
) -> bool {
    const LAST_REPLACING: Version = Version::new(0, 6, 8);
    let hashes_tpm_key = manifest.simulated_tee.is_some_and(platform_provides_tpm);
    let keeps_seed = !app_compose.key_provider().is_none()
        || is_snp_launch(manifest, platform)
        || image
            .version()
            .is_some_and(|version| version > LAST_REPLACING);
    keeps_seed && !hashes_tpm_key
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
        image: &ImageInfo,
        app_epoch: Option<u32>,
    ) -> Result<Option<String>> {
        let version = launch_mr_config_version(manifest, config, app_compose)?;
        let instance_info = self.prepare_instance_info(&manifest.app_id, app_compose, image)?;
        let platform = config.resolved_platform();
        if !guest_uses_derived_instance_id(manifest, platform, app_compose, image) {
            // The VMM shows the stored ID, and none is better than a wrong one.
            self.put_instance_info(&InstanceInfo {
                instance_id: Vec::new(),
                ..instance_info.clone()
            })?;
        }
        match version {
            Some(MrConfigVersion::V3) => self
                .prepare_mr_config_v3(
                    app_compose,
                    instance_info,
                    manifest.gpus.as_ref().is_some_and(GpuConfig::has_gpus),
                    app_epoch,
                )
                .map(Some),
            Some(MrConfigVersion::V1) | None => Ok(None),
        }
    }

    /// Fill in and store the identity the guest boots with. Only the VMM
    /// writes it.
    fn prepare_instance_info(
        &self,
        manifest_app_id: &str,
        app_compose: &AppCompose,
        image: &ImageInfo,
    ) -> Result<InstanceInfo> {
        let manifest_app_id = manifest_app_id
            .strip_prefix("0x")
            .unwrap_or(manifest_app_id);
        let manifest_app_id = hex::decode(manifest_app_id).context("invalid app ID")?;
        let mut instance_info = self
            .instance_info_or_default()
            .context("failed to read instance info")?;
        if instance_info.app_id.is_empty() {
            instance_info.app_id = if manifest_app_id.is_empty() {
                self.app_compose_hash()
                    .context("failed to get compose hash")?[..20]
                    .to_vec()
            } else {
                manifest_app_id
            };
        } else if !manifest_app_id.is_empty() && instance_info.app_id != manifest_app_id {
            bail!("instance info app ID does not match the manifest");
        }
        if instance_info.app_id.len() != 20 {
            bail!(
                "invalid app ID length: expected 20 bytes, got {}",
                instance_info.app_id.len()
            );
        }
        if instance_info.instance_id_seed.is_empty() {
            image.ensure_accepts_new_seed()?;
            instance_info.instance_id_seed = vec![0_u8; 20];
            getrandom::fill(&mut instance_info.instance_id_seed)
                .context("failed to generate instance ID seed")?;
        }
        instance_info.instance_id = if app_compose.no_instance_id {
            Vec::new()
        } else {
            let id_path = [&instance_info.instance_id_seed[..], &instance_info.app_id].concat();
            Sha256::digest(id_path)[..20].to_vec()
        };
        self.put_instance_info(&instance_info)?;
        Ok(instance_info)
    }

    fn put_instance_info(&self, instance_info: &InstanceInfo) -> Result<()> {
        safe_write::safe_write(
            self.instance_info_path(),
            serde_json::to_string(instance_info).context("failed to serialize instance info")?,
        )
        .context("failed to write instance info")
    }

    fn prepare_mr_config_v3(
        &self,
        app_compose: &AppCompose,
        instance_info: InstanceInfo,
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

        // Manifest v3 is the fail-closed capability signal: older guests
        // reject its string version instead of seeing an unknown MrConfigV3
        // field generated by a newer VMM.
        let mr_config = MrConfigV3::new(
            instance_info.app_id,
            compose_hash.to_vec(),
            gpu_policy_hash,
            app_compose.key_provider(),
            app_compose.key_provider_id.clone(),
            instance_info.instance_id,
        )
        .with_app_epoch(app_epoch);
        Ok(bind_init_script_hashes(mr_config, app_compose).to_canonical_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dstack_types::KeyProviderKind;

    fn new_workdir(temp: &tempfile::TempDir) -> VmWorkDir {
        let workdir = VmWorkDir::new(temp.path());
        fs::create_dir_all(workdir.shared_dir()).unwrap();
        workdir
    }

    fn image(version: &str) -> ImageInfo {
        serde_json::from_value(serde_json::json!({
            "kernel": "bzImage", "initrd": "initrd", "version": version,
        }))
        .unwrap()
    }

    #[test]
    fn launch_rederives_the_instance_id_of_a_stored_instance_info() {
        let temp = tempfile::tempdir().unwrap();
        let workdir = new_workdir(&temp);
        let stored = serde_json::json!({
            "instance_id_seed": "11".repeat(20),
            "instance_id": "",
            "app_id": "33".repeat(20),
        });
        fs::write(workdir.instance_info_path(), stored.to_string()).unwrap();
        let compose = app_compose(serde_json::json!("3"));
        let info = workdir
            .prepare_instance_info(&"33".repeat(20), &compose, &image("0.5.5"))
            .unwrap();
        let id_path = [[0x11; 20], [0x33; 20]].concat();
        assert_eq!(info.instance_id_seed, vec![0x11; 20]);
        assert_eq!(info.instance_id, Sha256::digest(id_path)[..20].to_vec());
        assert!(workdir
            .prepare_instance_info(&"44".repeat(20), &compose, &image("0.5.5"))
            .is_err());
        let compose = AppCompose {
            no_instance_id: true,
            ..compose
        };
        let info = workdir
            .prepare_instance_info(&"33".repeat(20), &compose, &image("0.5.5"))
            .unwrap();
        assert_eq!(info.instance_id_seed, vec![0x11; 20]);
        assert!(info.instance_id.is_empty());
    }

    #[test]
    fn launch_without_mr_config_v3_stores_the_instance_info() {
        let mut config: Config = crate::Figment::from(crate::config::load_config_figment(None))
            .extract()
            .unwrap();
        config.cvm.platform = Some(CvmPlatform::Tdx);
        let manifest = Manifest::from_json(serde_json::json!({
            "id": "vm-1",
            "name": "vm-1",
            "app_id": "33".repeat(20),
            "vcpu": 2,
            "memory": 2048,
            "disk_size": 1024,
            "image": "dstack-0.6.8",
            "port_map": [],
            "created_at_ms": 0
        }))
        .unwrap();
        for use_mrconfigid in [false, true] {
            config.cvm.use_mrconfigid = use_mrconfigid;
            let temp = tempfile::tempdir().unwrap();
            let workdir = new_workdir(&temp);
            let document = workdir
                .prepare_mr_config(
                    &manifest,
                    &config.cvm,
                    &app_compose(serde_json::json!(2)),
                    &image("0.6.9"),
                    None,
                )
                .unwrap();
            assert!(document.is_none());
            let info = workdir.instance_info().unwrap();
            assert_eq!(info.app_id, vec![0x33; 20]);
            assert_eq!(info.instance_id_seed.len(), 20);
            assert_eq!(info.instance_id.len(), 20);
        }
    }

    #[test]
    fn launch_stores_the_instance_id_only_if_the_guest_uses_it() {
        use CvmPlatform::{AmdSevSnp, Tdx};
        let mut config: Config = crate::Figment::from(crate::config::load_config_figment(None))
            .extract()
            .unwrap();
        for (platform, simulated_tee, key_provider, version, used) in [
            (Tdx, None, "kms", "0.6.8", true),
            (Tdx, None, "none", "0.6.8", false),
            (Tdx, None, "none", "0.6.9", true),
            (AmdSevSnp, None, "none", "0.6.8", true),
            (Tdx, Some("dstack-tdx"), "kms", "0.6.8", true),
            (Tdx, Some("dstack-amd-sev-snp"), "none", "0.6.8", true),
            (Tdx, Some("dstack-gcp-tdx"), "kms", "0.6.9", false),
            (Tdx, Some("dstack-aws-nitro-tpm"), "kms", "0.6.9", false),
        ] {
            config.cvm.platform = Some(platform);
            let manifest = Manifest::from_json(serde_json::json!({
                "id": "vm-1",
                "name": "vm-1",
                "app_id": "33".repeat(20),
                "vcpu": 2,
                "memory": 2048,
                "disk_size": 1024,
                "image": "dstack",
                "port_map": [],
                "created_at_ms": 0,
                "no_tee": simulated_tee.is_some(),
                "simulated_tee": simulated_tee,
            }))
            .unwrap();
            let temp = tempfile::tempdir().unwrap();
            let workdir = new_workdir(&temp);
            let compose = serde_json::json!({
                "manifest_version": 2,
                "name": "test",
                "runner": "docker-compose",
                "key_provider": key_provider,
            });
            fs::write(workdir.app_compose_path(), compose.to_string()).unwrap();
            let compose = workdir.app_compose().unwrap();
            let document = workdir
                .prepare_mr_config(&manifest, &config.cvm, &compose, &image(version), None)
                .unwrap();
            let info = workdir.instance_info().unwrap();
            assert_eq!(info.instance_id_seed.len(), 20);
            assert_eq!(
                !info.instance_id.is_empty(),
                used,
                "{platform:?} {simulated_tee:?} {key_provider} {version}"
            );
            if let Some(document) = document {
                let measured = MrConfigV3::from_document(&document).unwrap().instance_id;
                assert_eq!(measured, Some(info.instance_id));
            }
        }
    }

    #[test]
    fn launch_persists_a_seed_for_an_instance_info_without_one() {
        let temp = tempfile::tempdir().unwrap();
        let workdir = new_workdir(&temp);
        let stored = serde_json::json!({ "app_id": "33".repeat(20) });
        fs::write(workdir.instance_info_path(), stored.to_string()).unwrap();
        let compose = app_compose(serde_json::json!("3"));
        assert!(workdir
            .prepare_instance_info(&"33".repeat(20), &compose, &image("0.5.5"))
            .is_err());
        assert!(workdir.instance_info().unwrap().instance_id_seed.is_empty());
        let info = workdir
            .prepare_instance_info(&"33".repeat(20), &compose, &image("0.5.6"))
            .unwrap();
        assert_eq!(info.instance_id_seed.len(), 20);
        let again = workdir
            .prepare_instance_info(&"33".repeat(20), &compose, &image("0.5.6"))
            .unwrap();
        assert_eq!(again.instance_id, info.instance_id);
    }

    #[test]
    fn first_launch_derives_the_instance_info_from_the_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let workdir = new_workdir(&temp);
        let compose = app_compose(serde_json::json!("3"));
        let info = workdir
            .prepare_instance_info(&format!("0x{}", "33".repeat(20)), &compose, &image("0.5.6"))
            .unwrap();
        let id_path = [&info.instance_id_seed[..], &[0x33; 20]].concat();
        assert_eq!(info.app_id, vec![0x33; 20]);
        assert_eq!(info.instance_id, Sha256::digest(id_path)[..20].to_vec());
        assert_eq!(
            workdir.instance_info().unwrap().instance_id,
            info.instance_id
        );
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
