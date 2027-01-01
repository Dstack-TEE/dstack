// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use crate::{
    config::{
        Config, DiskPrealloc, Networking, NetworkingMode, NicNetworking, ProcessAnnotation,
        Protocol,
    },
    logrotate,
    netd::{self, InterfaceIdentity, PrepareBridgeRequest, PrepareMacvtapRequest},
};

use anyhow::{bail, Context, Result};
use bon::Builder;
use dstack_kms_rpc::kms_client::KmsClient;
use dstack_types::mr_config::MrConfigV3;
use dstack_types::shared_filenames::{
    APP_COMPOSE, ENCRYPTED_ENV, SEALED_ENV, SYS_CONFIG, TEE_SIMULATOR_CONFIG, USER_CONFIG,
};
use dstack_types::version::Version;
use dstack_types::AppCompose;
use dstack_vmm_rpc::{
    self as pb, GpuInfo, ReloadVmsResponse, StatusRequest, StatusResponse, VmConfiguration,
};
use fs_err as fs;
use guest_api::client::DefaultClient as GuestClient;
use id_pool::IdPool;
use nix::unistd::Uid;
use or_panic::ResultOrPanic;
use ra_rpc::client::RaClient;
use rand::seq::SliceRandom;
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};
use supervisor_client::SupervisorClient;
use tracing::{debug, error, info, warn};

pub use image::{Image, ImageInfo};
pub(crate) use mr_config::{launch_app_epoch, validate_app_epoch_pin};
pub(crate) use network::{
    filters_bridge_traffic, mode_carries_ingress, needs_netd_interface, resolve_networking,
    resolved_networks, settle_vhost, stranded_ingress, validate_resolved_network,
    validate_resolved_networks,
};
pub use qemu::VmConfig;
// Exported so the RPC layer can assert that everything it reports is
// something it also accepts.
#[cfg(test)]
pub(crate) use vm_info::networking_to_proto;
pub use workdir::VmWorkDir;

mod host_share;
mod id_pool;
mod image;
mod mr_config;
pub(crate) mod network;
pub(crate) mod qemu;
mod vm_info;
mod workdir;

fn signal_pidfd(pid: u32, signal: Signal) -> std::io::Result<()> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid pid {pid}"),
            )
        })?;
    pidfd_send_signal(pidfd_open(pid, PidfdFlags::empty())?, signal)?;
    Ok(())
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub address: IpAddr,
    pub protocol: Protocol,
    pub from: u16,
    pub to: u16,
    /// Which NIC carries this mapping. `None` resolves by the node's rule; see
    /// [`crate::app::network::ingress_nic`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_index: Option<usize>,
}

/// An extra disk attached to the VM (e.g. a pre-baked verity volume). `source`
/// is an absolute host path already resolved and validated by the VMM against
/// `cvm.volumes_dir`.
#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct VmVolume {
    pub source: String,
}

#[derive(Deserialize, Serialize, Clone, Builder, Debug)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub app_id: String,
    pub vcpu: u32,
    pub memory: u32,
    pub disk_size: u32,
    pub image: String,
    pub port_map: Vec<PortMapping>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub hugepages: bool,
    #[serde(default)]
    pub pin_numa: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpus: Option<GpuConfig>,
    #[serde(default)]
    pub kms_urls: Vec<String>,
    #[serde(default)]
    pub gateway_urls: Vec<String>,
    #[serde(default)]
    pub no_tee: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulated_tee: Option<dstack_types::TeeVariant>,
    /// Deployment-time decision to attach QEMU swtpm.
    #[serde(default)]
    pub swtpm: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NicNetworking>,
    #[serde(default)]
    pub volumes: Vec<VmVolume>,
    /// Host-side preallocation used when the data disk is created. Resolved
    /// once at deployment from the request and the node default, so a later
    /// change to `cvm.disk_prealloc` leaves existing VMs alone.
    #[serde(default)]
    pub disk_prealloc: DiskPrealloc,
    /// Opaque metadata for host-side tooling; see `VmConfiguration.annotations`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Written to the guest's sys-config, never returned by the RPCs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_ticket: Option<String>,
    /// App key epoch pinned in MrConfigV3; see `VmConfiguration.app_epoch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_epoch: Option<u32>,
}

impl Manifest {
    pub fn from_json(value: serde_json::Value) -> serde_json::Result<Self> {
        let mut map = value;
        if let Some(obj) = map.as_object_mut() {
            if !obj.contains_key("networks")
                || obj["networks"].as_array().is_some_and(|a| a.is_empty())
            {
                if let Some(legacy) = obj.remove("networking") {
                    obj.insert("networks".into(), serde_json::Value::Array(vec![legacy]));
                }
            }
        }
        serde_json::from_value(map)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AttachMode {
    All,
    #[default]
    Listed,
}

impl std::fmt::Display for AttachMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttachMode::All => write!(f, "all"),
            AttachMode::Listed => write!(f, "listed"),
        }
    }
}

impl AttachMode {
    pub fn is_all(&self) -> bool {
        matches!(self, AttachMode::All)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuConfig {
    pub attach_mode: AttachMode,
    #[serde(default)]
    pub gpus: Vec<GpuSpec>,
    #[serde(default)]
    pub bridges: Vec<GpuSpec>,
}

impl GpuConfig {
    pub fn has_gpus(&self) -> bool {
        !self.gpus.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        if self.attach_mode.is_all() {
            return false;
        }
        self.gpus.is_empty() && self.bridges.is_empty()
    }
}

/// Round up a value to the nearest multiple of another value.
/// If the value is already a multiple, it remains unchanged.
/// Left unchanged if the next multiple overflows, rather than wrapping to a tiny value.
pub(crate) fn round_up(value: u32, multiple: u32) -> u32 {
    if multiple <= 1 {
        return value;
    }

    let remainder = value % multiple;
    if remainder == 0 {
        return value;
    }

    value.checked_add(multiple - remainder).unwrap_or(value)
}

/// Get the NUMA node associated with a PCI device.
pub(crate) fn pci_numa_node(device: &str) -> Result<String> {
    // Ensure the device string only contains valid hexadecimal characters and colons.
    if !device
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    {
        bail!("Invalid device string");
    }

    let numa_node_path = format!("/sys/bus/pci/devices/0000:{device}/numa_node");
    let numa_node = fs::read_to_string(&numa_node_path)
        .with_context(|| format!("Failed to read NUMA node from {numa_node_path}"))?
        .trim()
        .to_string();

    // If the NUMA node is -1, default to 0.
    if numa_node == "-1" {
        return Ok("0".to_string());
    }

    Ok(numa_node)
}

/// NUMA nodes used by the QEMU hugepage layout: GPU count by host node, in
/// host node order, which is the guest node order.
///
/// This mirrors the launch path: only GPU devices determine the split, while
/// bridges/NVSwitches are attached after the NUMA topology is constructed.  If
/// no GPU is attached, QEMU still creates a single node (node 0).
pub(crate) fn hugepage_numa_nodes(gpus: &GpuConfig) -> Result<BTreeMap<u32, u32>> {
    let mut numa_nodes = BTreeMap::new();

    for device in &gpus.gpus {
        let node = pci_numa_node(&device.slot)?
            .parse()
            .with_context(|| format!("invalid NUMA node of {}", device.slot))?;
        *numa_nodes.entry(node).or_insert(0) += 1;
    }

    if numa_nodes.is_empty() {
        numa_nodes.insert(0, 0);
    }

    Ok(numa_nodes)
}

/// Bus number of the first guest node's `pxb-pcie`.
const FIRST_PXB_BUS: u8 = 5;

/// Bus number of each guest node's `pxb-pcie`, in guest node order.
///
/// An expander's range runs up to the next one's bus: its own bus and one
/// per GPU root port.
pub(crate) fn pxb_buses(numa_nodes: &BTreeMap<u32, u32>) -> Result<Vec<u8>> {
    let mut next = u32::from(FIRST_PXB_BUS);
    let buses = numa_nodes
        .values()
        .map(|&gpus| {
            let bus = next;
            next += gpus + 1;
            u8::try_from(bus).ok()
        })
        .collect::<Option<_>>();
    match buses {
        Some(buses) if next <= 0x100 => Ok(buses),
        _ => bail!(
            "the PXB bus ranges of {} NUMA nodes exceed bus 255",
            numa_nodes.len()
        ),
    }
}

/// Guest RAM in MiB. The hugepage layout gives every node the same whole
/// number of GiB: the request, rounded down to whole GiB, then up to a
/// multiple of the node count.
pub(crate) fn effective_memory_mb(requested_mb: u32, hugepage_numa_node_count: Option<u32>) -> u32 {
    match hugepage_numa_node_count {
        Some(nodes) => round_up(requested_mb / 1024, nodes.max(1)).saturating_mul(1024),
        None => requested_mb,
    }
}

/// Effective vCPU count used for both QEMU `-smp` and SNP launch measurement.
///
/// QEMU launches at least one vCPU and, with hugepage NUMA layout enabled,
/// rounds the vCPU count up so it can be split evenly across NUMA nodes.  The
/// SEV-SNP launch measurement includes one measured VMSA page per vCPU, so the
/// measurement input must use this same effective count rather than the raw
/// manifest value.
pub(crate) fn effective_vcpu_count(
    requested_vcpu: u32,
    hugepage_numa_node_count: Option<u32>,
) -> u32 {
    let vcpus = requested_vcpu.max(1);
    match hugepage_numa_node_count {
        Some(numa_nodes) => round_up(vcpus, numa_nodes.max(1)),
        None => vcpus,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuSpec {
    #[serde(default)]
    pub slot: String,
}

/// First delay before a removal asks netd again to release a VM's interfaces.
#[cfg(not(test))]
const RELEASE_RETRY_INITIAL: Duration = Duration::from_secs(2);
#[cfg(test)]
const RELEASE_RETRY_INITIAL: Duration = Duration::from_millis(20);
/// Longest delay between those attempts.
const RELEASE_RETRY_MAX: Duration = Duration::from_secs(60);
/// How long a start waits for a VM that is still stopping to exit. Tearing
/// down a large TD takes seconds; this only bounds a wedged one.
const STOPPING_EXIT_TIMEOUT: Duration = Duration::from_secs(60);
/// How often a wait for a VM to exit asks the supervisor.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct App {
    pub config: Arc<Config>,
    pub supervisor: SupervisorClient,
    state: Arc<Mutex<AppState>>,
    /// One lock per VM, held across a launch or a teardown. See
    /// [`App::launch_lock`].
    launch_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

const GUEST_AGENT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

impl App {
    pub(crate) fn lock(&self) -> MutexGuard<'_, AppState> {
        self.state.lock().or_panic("mutex poisoned")
    }

    pub(crate) fn vm_dir(&self) -> PathBuf {
        self.config.run_path.clone()
    }

    pub(crate) fn work_dir(&self, id: &str) -> Result<VmWorkDir> {
        validate_vm_id(id)?;
        Ok(VmWorkDir::new(self.config.run_path.join(id)))
    }

    pub fn new(config: Config, supervisor: SupervisorClient) -> Self {
        let cid_start = config.cvm.cid_start;
        let cid_end = cid_start.saturating_add(config.cvm.cid_pool_size);
        let cid_pool = IdPool::new(cid_start, cid_end);
        Self {
            supervisor: supervisor.clone(),
            state: Arc::new(Mutex::new(AppState {
                cid_pool,
                vms: HashMap::new(),
                removing: HashSet::new(),
            })),
            config: Arc::new(config),
            launch_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Serializes everything that creates or deletes one VM's host interfaces.
    ///
    /// A launch reads whether QEMU is already up and then spends many awaits --
    /// a GPU reset, a whole netd conversation, building the QEMU arguments --
    /// before it launches anything. Nothing used to cover that window. Two
    /// `StartVm` calls, or one racing the auto-restart timer, could both read
    /// "not running", and the loser's sweep would delete the TAPs the winner's
    /// QEMU was already holding open: a live VM silently loses its networking,
    /// and the loser's error path then clears the winner's record of it. The
    /// authoritative rejection lives in the supervisor, which is reached long
    /// after the damage is done.
    ///
    /// A tokio mutex, because it is held across awaits. Per VM, because a slow
    /// start must not stall unrelated ones. Taken by stop and by removal as
    /// well as by start: those delete the same interfaces from the other side.
    pub(crate) async fn launch_lock(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.launch_lock_handle(id).lock_owned().await
    }

    fn launch_lock_handle(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.launch_locks.lock().or_panic("mutex poisoned");
        // A VM that is neither starting nor stopping leaves the map holding
        // the only reference, so the map stays the size of what is in flight
        // rather than of every VM this process has ever touched.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        locks.entry(id.to_string()).or_default().clone()
    }

    pub async fn load_vm(
        &self,
        work_dir: impl AsRef<Path>,
        cids_assigned: &HashMap<String, u32>,
        auto_start: bool,
    ) -> Result<()> {
        let vm_work_dir = VmWorkDir::new(work_dir.as_ref());
        let manifest = vm_work_dir.manifest().context("Failed to read manifest")?;
        let image_path = self.config.image.image_dir(&manifest.image)?;
        let image = Image::load(&image_path).context("Failed to load image")?;
        let vm_id = manifest.id.clone();
        let mut runtime_networks = vm_work_dir.runtime_networks();
        if runtime_networks.is_empty() && cids_assigned.contains_key(&vm_id) {
            runtime_networks = self.inferred_runtime_networks(&manifest);
            if let Err(err) = vm_work_dir.set_runtime_networks(&runtime_networks) {
                warn!(id = %vm_id, "failed to persist inferred runtime networks: {err}");
            }
        }
        let app_compose = vm_work_dir
            .app_compose()
            .context("Failed to read compose file")?;
        {
            let mut states = self.lock();
            let cid = states
                .get(&vm_id)
                .map(|vm| vm.config.cid)
                .or_else(|| cids_assigned.get(&vm_id).cloned())
                .or_else(|| states.cid_pool.allocate())
                .context("CID pool exhausted")?;
            let vm_config = VmConfig {
                manifest,
                image,
                cid,
                gateway_enabled: app_compose.gateway_enabled(),
            };
            match states.get_mut(&vm_id) {
                Some(vm) => {
                    vm.config = vm_config.into();
                    vm.state.runtime_networks = runtime_networks;
                }
                None => {
                    let mut vm_state = VmState::new(vm_config);
                    vm_state.state.runtime_networks = runtime_networks;
                    states.add(vm_state);
                }
            }
        };
        if auto_start && vm_work_dir.started().unwrap_or_default() {
            // Not an explicit start: re-read `started` under the launch lock
            // so a stop that lands meanwhile sticks.
            self.start_vm_with_restart_policy(&vm_id, false).await?;
        }
        Ok(())
    }

    /// Refuses an operation on a VM that is being removed.
    ///
    /// Cheap, and taken before the launch lock as well as under it. Removal
    /// holds that lock until the VM has exited -- hours, by its own estimate --
    /// so anything that only asked afterwards would wait the removal out in
    /// order to be told no.
    pub(crate) fn refuse_if_removing(&self, id: &str) -> Result<()> {
        if self.lock().is_removing(id) {
            bail!("VM is being removed");
        }
        Ok(())
    }

    pub async fn start_vm(&self, id: &str) -> Result<()> {
        let result = self.start_vm_with_restart_policy(id, true).await;
        if let Err(err) = &result {
            self.set_boot_error(id, err);
        }
        result
    }

    fn set_boot_error(&self, id: &str, err: &anyhow::Error) {
        if let Some(vm) = self.lock().get_mut(id) {
            vm.state.boot_error = ra_rpc::log_text(&format!("{err:#}"));
            vm.state.boot_progress = "failed".into();
        }
    }

    /// Runs the start in its own task. A dropped request -- a client that gave
    /// up, an HTTP/2 stream reset -- would otherwise cancel it wherever it is,
    /// including between deploying QEMU and returning, which releases the
    /// launch lock while the deploy may still land. The next start then reads
    /// "not running" and deploys a second QEMU next to the untracked one.
    async fn start_vm_with_restart_policy(
        &self,
        id: &str,
        reset_restart_policy: bool,
    ) -> Result<()> {
        let app = self.clone();
        let id = id.to_string();
        tokio::spawn(async move { app.run_start(&id, reset_restart_policy).await })
            .await
            .context("VM start task failed")?
    }

    async fn run_start(&self, id: &str, reset_restart_policy: bool) -> Result<()> {
        if reset_restart_policy {
            if let Some(vm) = self.lock().get_mut(id) {
                vm.state.auto_restart.reset();
            }
        }
        // Before the lock as well as after it. Removal holds the lock until the
        // VM has exited, so a launch that only asked afterwards would wait that
        // out -- hours, by removal's own estimate -- to be told no. Asking
        // first is not sufficient on its own, because the marker can be set
        // while this waits; asking again under the lock is what makes it
        // authoritative.
        self.refuse_if_removing(id)?;
        // Everything below reads whether this VM is running and acts on the
        // answer for as long as the launch takes. See [`App::launch_lock`].
        let launch = self.launch_lock(id).await;
        self.refuse_if_removing(id)?;
        // A restart decided before a stop must not outlive it. The decision
        // read `started` from disk; `stop_vm` writes it false under this lock,
        // so re-reading it here is what makes the stop stick. An explicit start
        // sets the flag itself and has nothing to re-read.
        if !reset_restart_policy && !self.work_dir(id)?.started().unwrap_or(false) {
            debug!(id, "skipping automatic restart: the VM was stopped");
            return Ok(());
        }
        let process = self.supervisor.info(id).await?;
        let mut is_running = process
            .as_ref()
            .is_some_and(|info| info.state.status.is_running());
        // A stop only signals QEMU, which exits some time later. Treating a VM
        // told to stop as running would make this start a silent no-op that
        // leaves the VM down once QEMU is gone, so wait for the exit instead.
        if is_running && process.is_some_and(|info| !info.state.started) {
            if !self.wait_for_exit(id, STOPPING_EXIT_TIMEOUT).await? {
                bail!("VM is still stopping, try again once it has exited");
            }
            is_running = false;
        }
        // Launch inputs are written for a launch only. A running guest copied
        // its own at boot and never reads these again, so rewriting them from
        // a manifest edited since would only make the host's copy disagree
        // with the measured one. Adopting it also leaves its boot's env window
        // as it is: open only while a boot this VMM launched has not reached
        // application code, and closed for a guest it did not launch.
        let env_update = if is_running {
            None
        } else {
            let app_epoch = self.launch_app_epoch(id).await?;
            self.sync_dynamic_config(id, app_epoch)?;
            Some(self.sha256_of_env(id)?)
        };
        self.set_started(id, true)?;
        let vm_config = {
            let mut state = self.lock();
            let vm_state = state.get_mut(id).context("VM not found")?;
            if env_update.is_some() {
                vm_state.state.env_update = env_update;
            }
            // Older images does not support for progress reporting
            if vm_state.config.image.info.shared_ro {
                vm_state.state.start(is_running);
            } else {
                vm_state.state.reset_na();
            }
            vm_state.config.clone()
        };
        if !is_running {
            let devices = self.try_allocate_gpus(&vm_config.manifest)?;
            if let Err(err) =
                qemu::check_passthrough_pci64(&devices, self.config.cvm.qemu_pci_hole64_size)
            {
                self.set_started(id, false)?;
                self.vm_event_report(vm_config.cid, "boot.error", format!("{err:#}"))?;
                return Err(err);
            }
            let work_dir = self.work_dir(id)?;
            for path in [work_dir.serial_pty(), work_dir.qmp_socket()] {
                if path.symlink_metadata().is_ok() {
                    fs::remove_file(path)?;
                }
            }
            // Archive the previous boot into segments, which also clears the
            // live logs for this boot. QEMU runs with logappend=on and no
            // longer truncates serial.log on open, so a boot is simply another
            // rotation trigger and boot boundaries land on segment boundaries.
            for path in rotatable_logs(&work_dir, true) {
                rotate_log(&path, self.config.cvm.log.max_backups);
                // The logs are opened in append mode, so this marks the start
                // of the new boot rather than replacing anything.
                append_boot_separator(&path);
            }

            let mut runtime_networks = self.runtime_networks(&vm_config.manifest);
            let gpu_host_config = self.config.cvm.gpu.clone();
            let devices_to_sanitize = devices.clone();
            tokio::task::spawn_blocking(move || {
                crate::gpu_reset::sanitize_on_attach(&gpu_host_config, &devices_to_sanitize)
            })
            .await
            .context("GPU sanitization task failed")??;
            self.prepare_netd_networks(&vm_config, &mut runtime_networks)
                .await?;
            // Off the async executor: this writes the guest config files and,
            // when the VM preallocates, creates the data disk. `full` on a
            // large disk writes the whole thing, which is minutes of blocking
            // work, and even `falloc` is not instant.
            //
            // The launch lock travels into the task and back out. A dropped
            // request -- a client that gave up, a proxy timeout -- cancels
            // this future but not the blocking work, and the disk is only
            // published when that work finishes. Leaving the lock with the
            // future would let the next attempt run qemu-img against the same
            // paths while the abandoned one is still writing them.
            let qemu_config = vm_config.clone();
            let app_config = self.config.clone();
            let qemu_workdir = work_dir.path().to_path_buf();
            let qemu_devices = devices.clone();
            let qemu_networks = runtime_networks.clone();
            let (launch, configured) = match tokio::task::spawn_blocking(move || {
                let result = qemu_config.config_qemu(
                    &qemu_workdir,
                    &app_config.cvm,
                    &qemu_devices,
                    &qemu_networks,
                );
                (launch, result)
            })
            .await
            {
                Ok(configured) => configured,
                Err(join_error) => {
                    self.release_vm_interfaces(&vm_config.manifest.id).await;
                    return Err(join_error).context("QEMU configuration task failed");
                }
            };
            // Back in this future's hands, and held until the launch is done.
            let _launch = launch;
            let processes = match configured {
                Ok(processes) => processes,
                Err(error) => {
                    self.release_vm_interfaces(&vm_config.manifest.id).await;
                    return Err(error);
                }
            };
            if let Err(error) = work_dir.set_runtime_networks(&runtime_networks) {
                self.release_vm_interfaces(&vm_config.manifest.id).await;
                return Err(error);
            }
            {
                let mut state = self.lock();
                let vm_state = state.get_mut(id).context("VM not found")?;
                vm_state.state.runtime_networks = runtime_networks.clone();
            }
            for process in processes {
                if let Err(err) = self.supervisor.deploy(&process).await {
                    if self.release_vm_interfaces(&vm_config.manifest.id).await {
                        if let Err(clear_err) = work_dir.clear_runtime_networks() {
                            warn!(
                                id,
                                "failed to clear runtime networks after start failure: {clear_err}"
                            );
                        }
                    }
                    if let Some(vm_state) = self.lock().get_mut(id) {
                        vm_state.state.runtime_networks.clear();
                    }
                    return Err(err)
                        .with_context(|| format!("failed to start process {}", process.id));
                }
            }

            let mut state = self.lock();
            let vm_state = state.get_mut(id).context("VM not found")?;
            vm_state.state.devices = devices;
        }
        Ok(())
    }

    fn set_started(&self, id: &str, started: bool) -> Result<()> {
        let work_dir = self.work_dir(id)?;
        work_dir
            .set_started(started)
            .context("Failed to set started")
    }

    pub async fn stop_vm(&self, id: &str) -> Result<()> {
        // Removal stops the VM itself and holds the launch lock while it does,
        // so this would otherwise wait hours to do again what is already being
        // done.
        self.refuse_if_removing(id)?;
        if let Some(vm) = self.lock().get_mut(id) {
            vm.state.auto_restart.reset();
        }
        // Teardown deletes the same interfaces a launch creates, and derives
        // their names rather than reading a record, so it must not overlap one.
        let _launch = self.launch_lock(id).await;
        self.refuse_if_removing(id)?;
        self.set_started(id, false)?;
        self.stop_vm_process(id).await?;
        // Not fallible: a VM that has been asked to stop is stopped whether or
        // not netd could be reached. What is left behind keeps its marker and
        // is released by `reconcile_network_cleanup`, the next launch, or the
        // removal, whichever comes first.
        self.release_vm_interfaces(id).await;
        Ok(())
    }

    /// Waits until the supervisor no longer reports the VM running. Returns
    /// whether it exited within `timeout`.
    async fn wait_for_exit(&self, id: &str, timeout: Duration) -> Result<bool> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let running = self
                .supervisor
                .info(id)
                .await?
                .is_some_and(|info| info.state.status.is_running());
            if !running {
                return Ok(true);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(EXIT_POLL_INTERVAL).await;
        }
    }

    async fn prepare_netd_networks(
        &self,
        vm: &VmConfig,
        networks: &mut [Networking],
    ) -> Result<()> {
        // Before the early return, because a mapping with nowhere to go is a
        // property of the resolved topology and not of whether netd is in it.
        // Deployment refuses every way of asking for one, so reaching this
        // means an edit removed the NIC out from under a mapping that named it.
        for mapping in stranded_ingress(&vm.manifest.port_map, networks) {
            warn!(
                vm_id = %vm.manifest.id,
                "port mapping {} {}:{} names NIC {:?}, which this VM no longer has a backend \
                 for; it will not be published",
                mapping.protocol.as_str(),
                mapping.address,
                mapping.from,
                mapping.nic_index,
            );
        }

        // Whatever an earlier boot left behind: a failed stop, a crash between
        // creating an interface and using it, a NIC this VM no longer has, or
        // a backend it no longer uses. Prepare replaces the names it is about
        // to use, but only those, so an index nothing will claim again is only
        // reachable from here.
        //
        // Before the early return: a VM that moved from a bridge to user-mode
        // networking still has to give back what it held.
        let vm_workdir = self.work_dir(&vm.manifest.id)?;
        self.release_vm_interfaces(&vm.manifest.id).await;
        if !networks.iter().any(needs_netd_interface) {
            return Ok(());
        }
        // Still set only if the release above did not land, in which case netd
        // may hold something from before this launch no matter how it ends.
        let held_before_launch = vm_workdir.network_cleanup_pending();
        vm_workdir.mark_network_cleanup_pending()?;
        let qemu_uid = Uid::effective().as_raw();
        // Only ever read back out of a log line: netd is told where the VM
        // lives so an operator holding an opaque TAP name can reach the VM
        // without going through the VMM first.
        let workdir = self
            .work_dir(&vm.manifest.id)
            .map(|dir| dir.path().display().to_string())
            .unwrap_or_default();
        let mut prepared = Vec::new();
        for (nic_index, network) in networks.iter_mut().enumerate() {
            if !needs_netd_interface(network) {
                continue;
            }
            let identity = InterfaceIdentity {
                instance_id: self.config.cvm.instance_id.clone(),
                vm_id: vm.manifest.id.clone(),
                nic_index: nic_index as u32,
            };
            let mac = network::mac_address_for_vm_index(
                &vm.manifest.id,
                &network.mac_prefix_bytes(),
                nic_index,
            );
            let queues = network.queue_pairs();
            let filtered = filters_bridge_traffic(network, &self.config.cvm);
            let netd = netd::client(&self.config.netd.socket);
            let (result, method) = match network.nic.mode {
                NetworkingMode::Bridge => (
                    netd.prepare_bridge(PrepareBridgeRequest {
                        identity: Some(identity.clone()),
                        bridge: network.nic.bridge.clone(),
                        mac,
                        qemu_uid,
                        // Which filter, and with what parameters, is netd's
                        // to decide from its own configuration. An unfiltered
                        // TAP is only asked for by multiqueue, where the node
                        // may not run libvirt at all.
                        filtered,
                        queues,
                        workdir: workdir.clone(),
                    })
                    .await,
                    "PrepareBridge",
                ),
                NetworkingMode::Macvtap => (
                    netd.prepare_macvtap(PrepareMacvtapRequest {
                        identity: Some(identity.clone()),
                        parent: network.nic.parent.clone(),
                        mac,
                        qemu_uid,
                        mode: network.macvtap_mode.clone(),
                        queues,
                        workdir: workdir.clone(),
                    })
                    .await,
                    "PrepareMacvtap",
                ),
                NetworkingMode::User | NetworkingMode::Custom | NetworkingMode::Passt => continue,
            };
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    let unreachable = netd::is_unreachable(&error);
                    if unreachable && prepared.is_empty() && !held_before_launch {
                        // The first request of this launch never reached a
                        // netd, so none holds anything for this VM. Keeping
                        // the marker would make every later stop and removal
                        // wait for a netd this node may never run.
                        if let Err(clear_error) = vm_workdir.clear_network_cleanup_pending() {
                            warn!(%clear_error, "failed to clear pending network cleanup");
                        }
                    } else {
                        // The client may have timed out while netd was still
                        // finishing this Prepare. Remove the in-flight identity
                        // first; netd runs operations in arrival order, so the
                        // removal runs after the Prepare completes.
                        if let Err(cleanup_error) = netd.remove_interface(identity.clone()).await {
                            warn!(%cleanup_error, "failed to roll back in-flight netd network");
                        }
                        self.roll_back_prepared_networks(prepared).await;
                    }
                    // netd's own message is about a socket or a TAP, so
                    // neither the NIC that asked nor what a node has to install
                    // to satisfy it appears anywhere in the failure.
                    let mode = network.nic.mode.as_str();
                    let socket = self.config.netd.socket.display();
                    let secs = netd::REQUEST_TIMEOUT.as_secs();
                    let context = if error.chain().any(|e| e.is::<tokio::time::error::Elapsed>()) {
                        format!("netd {method} on {socket} did not answer within {secs}s")
                    } else {
                        format!("netd {method} on {socket} failed")
                    };
                    let error = Err(error.context(context))
                        .context("failed to prepare netd-managed networking");
                    return if unreachable {
                        error.with_context(|| {
                            format!(
                                "interface {nic_index} is {mode}, whose host interface only netd \
                                 can build; run dstack-vmm netd on this host"
                            )
                        })
                    } else {
                        error.with_context(|| format!("interface {nic_index} is {mode}"))
                    };
                }
            };
            prepared.push(identity.clone());
            // Everything below runs after netd already built a host interface,
            // so a failure has to unwind the same way a failed Prepare does.
            let accepted = (|| {
                if network.nic.mode == NetworkingMode::Macvtap {
                    if response.device.is_empty() {
                        bail!("netd response omitted macvtap device");
                    }
                    network.device = response.device.clone();
                }
                // QEMU refuses a TAP whose IFF_MULTI_QUEUE state disagrees with
                // its own `queues=`, and reports it from inside the per-VM
                // launcher. netd echoes what it built, so a mismatch fails
                // here, where the reason is legible.
                if queues > 1 && response.queues != queues {
                    bail!(
                        "netd prepared interface {nic_index} with {} queue pairs instead of \
                         {queues}",
                        response.queues
                    );
                }
                Ok(())
            })();
            if let Err(error) = accepted {
                self.roll_back_prepared_networks(prepared).await;
                return Err(error);
            }
        }
        Ok(())
    }

    /// The NICs a VM has now, or would get if it were started.
    ///
    /// While QEMU is up this is what the launch actually built. Once it is
    /// down the snapshot describes a boot that is over: the node configuration
    /// and the VM's own manifest can both have changed since, so reporting it
    /// would answer a question about the past with the grammar of the present.
    /// Predict instead, the same way the next launch will.
    fn effective_networks(&self, info: &vm_info::VmInfo) -> Vec<Networking> {
        if info.running && !info.runtime_networks.is_empty() {
            return info.runtime_networks.clone();
        }
        self.merge_networks(&info.manifest)
    }

    /// Launch-time view of a VM's NICs: node defaults merged in and the
    /// vCPU-scaled queue count made concrete.
    pub(crate) fn runtime_networks(&self, manifest: &Manifest) -> Vec<Networking> {
        self.merge_networks(manifest)
    }

    /// A running VM whose snapshot is missing, because a VMM that predates the
    /// snapshot started it.
    ///
    /// Guessing is all that is left, so guess the way that VMM would have, and
    /// then write the guess down, so what is reported for this boot does not
    /// drift with node configuration that may by then have moved.
    ///
    /// The way *that* VMM would have, not this one: a build old enough to leave
    /// no snapshot had no vhost and no multiqueue at all, so whatever this
    /// node's defaults say now, the QEMU process actually running was given one
    /// queue pair and no vhost. Asking `runtime_networks` would apply today's
    /// defaults to a launch that predates them, and the guess is persisted, so
    /// it would keep describing that VM wrongly for the life of its boot.
    fn inferred_runtime_networks(&self, manifest: &Manifest) -> Vec<Networking> {
        let mut networks = self.merge_networks(manifest);
        for network in &mut networks {
            network.nic.vhost = Some(false);
            network.nic.queues = Some(1);
        }
        networks
    }

    /// The merge itself: node defaults applied, then the data plane settled so
    /// that every later stage reads one answer instead of recomputing it.
    fn merge_networks(&self, manifest: &Manifest) -> Vec<Networking> {
        let mut resolved = resolved_networks(manifest, &self.config.cvm);
        settle_vhost(&mut resolved);
        resolved
    }

    /// Removes interfaces netd already built for a launch that then failed.
    async fn roll_back_prepared_networks(&self, prepared: Vec<InterfaceIdentity>) {
        let netd = netd::client(&self.config.netd.socket);
        for identity in prepared.into_iter().rev() {
            if let Err(cleanup_error) = netd.remove_interface(identity).await {
                warn!(%cleanup_error, "failed to roll back prepared network interface");
            }
        }
    }

    /// Releases every host interface netd holds for this VM.
    ///
    /// Gated on `.netd-pending` alone, never on the VM's current networking:
    /// a VM whose NIC was a bridge when its TAP was built and is a user-mode
    /// NIC now still holds that TAP. Non-fatal, because a VM must be able to
    /// stop when netd cannot be reached; what a failed release leaves behind
    /// keeps its marker, and [`App::reconcile_network_cleanup`], the next
    /// launch or the removal retries it.
    ///
    /// Returns whether netd is known to hold nothing for this VM any more.
    /// A removal reads that to decide whether it may delete the workdir: the
    /// directory is what says to try again, and deleting it over a failed
    /// release is what strands an interface with nothing left to reach it.
    pub(crate) async fn release_vm_interfaces(&self, vm_id: &str) -> bool {
        let workdir = match self.work_dir(vm_id) {
            Ok(workdir) => workdir,
            Err(error) => {
                warn!(vm_id, %error, "cannot locate network cleanup state");
                return false;
            }
        };
        if !workdir.network_cleanup_pending() {
            return true;
        }
        // Ask for the release, rather than asking whether it can be asked for.
        // A probe first would put a second round trip in front of every stop
        // and -- worse -- would make a *busy* netd look like an absent one and
        // skip the release entirely. The operation itself cannot be misread
        // that way: it succeeds, or it says netd is not there, or netd answers
        // with a refusal.
        let request = netd::VmRef {
            instance_id: self.config.cvm.instance_id.clone(),
            vm_id: vm_id.to_string(),
        };
        match netd::client(&self.config.netd.socket)
            .remove_vm(request)
            .await
        {
            Ok(netd::RemoveVmResponse { removed }) => {
                if let Err(error) = workdir.clear_network_cleanup_pending() {
                    warn!(vm_id, %error, "cannot clear pending network cleanup");
                    return false;
                }
                if removed > 0 {
                    info!(vm_id, removed, "released netd-managed interfaces");
                }
                true
            }
            Err(error) if netd::is_unreachable(&error) => {
                debug!(vm_id, %error, "no netd to release interfaces from");
                false
            }
            Err(error) => {
                warn!(
                    vm_id,
                    "failed to release netd-managed interfaces: {error:#}"
                );
                false
            }
        }
    }

    pub(crate) async fn stop_vm_process(&self, id: &str) -> Result<()> {
        let Some(info) = self.supervisor.info(id).await? else {
            return Ok(());
        };
        // VMs without sidecars or inherited descriptors run QEMU directly and
        // keep the existing Supervisor stop path. Only the vm-launcher hidden
        // subcommand implements graceful child-process shutdown.
        if info.config.args.first().map(String::as_str) != Some("vm-launcher") {
            return self.supervisor.stop(id).await;
        }
        if info.state.status.is_running() {
            let pid = info.state.pid.context("running VM launcher has no PID")?;
            if let Err(error) = signal_pidfd(pid, Signal::Term) {
                warn!(id, %pid, %error, "failed to signal VM launcher gracefully; forcing shutdown");
                return self.supervisor.stop(id).await;
            }
            if self.wait_for_exit(id, Duration::from_secs(15)).await? {
                // Synchronize Supervisor's `started` flag after the launcher
                // completed its graceful child cleanup.
                return self.supervisor.stop(id).await;
            }
            warn!(id, "VM launcher did not stop gracefully; forcing shutdown");
        }
        self.supervisor.stop(id).await
    }

    pub async fn remove_vm(&self, id: &str) -> Result<()> {
        {
            let mut state = self.lock();
            state.get(id).context("VM not found")?;
            if !state.start_removing(id) {
                // Already being removed — idempotent
                return Ok(());
            }
        }

        // Clears the in-memory mark if the removal cannot start. In particular,
        // a removal that cannot persist its crash-recovery marker must not
        // start: a crash would then forget it.
        let mark = RemovalMark::new(self.clone(), id);
        self.work_dir(id)?
            .set_removing()
            .with_context(|| format!("failed to write .removing marker for {id}"))?;

        // User-initiated removal always deletes the workdir
        let app = self.clone();
        tokio::spawn(async move {
            let id = mark.id.clone();
            if let Err(err) = app.finish_remove_vm(mark, true).await {
                error!("Background cleanup failed for {id}: {err:?}");
            }
        });

        Ok(())
    }

    /// Background cleanup: stop supervisor process, wait for it to exit,
    /// remove from supervisor, optionally delete workdir, and free CID.
    ///
    /// `delete_workdir`: true for user-initiated removal, false for orphan cleanup.
    ///
    /// Owns the removal mark, which is cleared however this ends, including the
    /// `?`s below and a panic in the task.
    async fn finish_remove_vm(&self, mark: RemovalMark, delete_workdir: bool) -> Result<()> {
        let id = mark.id.as_str();
        // Held across the stop, the wait and the release, not just the release.
        // `removing` turns launches away, but a launch that passed that check
        // before the marker was set is already inside the lock: it has not
        // deployed yet, so the wait below sees nothing running and returns at
        // once, and the release then deletes the interfaces of the QEMU that
        // launch went on to start. Taking the lock first means the launch
        // finishes before removal decides anything, and removal then stops what
        // it actually started.
        let _launch = self.launch_lock(id).await;
        // Stop the supervisor process (idempotent if already stopped)
        if let Err(err) = self.stop_vm_process(id).await {
            debug!("graceful VM stop during removal failed: {err:?}");
        }

        // Poll until the process is no longer running, then remove it. The
        // stop above is a SIGKILL, so this is however long the kernel takes to
        // tear the VM down -- seconds for a large TD, unbounded for one wedged
        // in a device reset. Waiting is still right: what follows deletes the
        // interfaces and the workdir it is using.
        let mut poll_count: u64 = 0;
        loop {
            match self.supervisor.info(id).await {
                Ok(Some(info)) if info.state.status.is_running() => {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    poll_count += 1;
                    if poll_count.is_multiple_of(30) {
                        info!(
                            "VM {id} still running after {}m during removal, waiting...",
                            poll_count * 2 / 60
                        );
                    }
                }
                Ok(Some(_)) => {
                    // Not running — remove from supervisor
                    if let Err(err) = self.supervisor.remove(id).await {
                        warn!("supervisor.remove({id}) failed: {err:?}");
                    }
                    break;
                }
                Ok(None) => {
                    // Already gone from supervisor
                    break;
                }
                Err(err) => {
                    warn!("supervisor.info({id}) failed during removal: {err:?}");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            }
        }

        let vm_path = self.work_dir(id)?;
        // Only delete the workdir for user-initiated removal or if .removing marker exists.
        // Orphaned supervisor processes without the marker keep their data intact.
        if !(delete_workdir || vm_path.is_removing()) {
            self.release_vm_interfaces(id).await;
            if vm_path.path().exists() {
                info!(
                    "VM {id} workdir preserved (orphan cleanup): {}",
                    vm_path.path().display()
                );
            }
        } else {
            // The directory holds `.netd-pending`, the only record of what netd
            // may still hold for this VM, so it goes only once the release has
            // landed. The release is idempotent: retry until it does. The VM
            // stays marked as being removed meanwhile, so nothing can start it,
            // and a repeated removal request is already in progress.
            let mut delay = RELEASE_RETRY_INITIAL;
            while !self.release_vm_interfaces(id).await {
                warn!(
                    "VM {id} is waiting for netd to release its interfaces; retrying in {delay:?}"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(RELEASE_RETRY_MAX);
            }
            if let Err(err) = vm_path.remove_all() {
                // `.removing` is deleted last, so what is left is resumed by
                // the next reload.
                error!("failed to remove VM directory for {id}: {err:?}");
            }
        }

        // Free CID and remove from memory (last step)
        {
            let mut state = self.lock();
            if let Some(vm_state) = state.remove(id) {
                state.cid_pool.free(vm_state.config.cid);
            }
        }

        info!("VM {id} removed successfully");
        Ok(())
    }

    /// Spawn a background task to clean up a VM (stop + remove from supervisor).
    /// Workdir deletion is based on the `.removing` marker (only present for user-initiated removal).
    /// Returns false if a cleanup task is already running for this VM.
    fn spawn_finish_remove(&self, id: &str) -> bool {
        {
            // Claimed in the set rather than in the entry: an orphaned
            // supervisor process has no entry, and that is exactly the case
            // where the launch lock is held with nothing turning waiters away.
            if !self.lock().start_removing(id) {
                // Already being cleaned up — skip
                return false;
            }
        }
        let mark = RemovalMark::new(self.clone(), id);
        let app = self.clone();
        tokio::spawn(async move {
            let id = mark.id.clone();
            // Don't pass delete_workdir=true; rely on .removing marker check inside
            if let Err(err) = app.finish_remove_vm(mark, false).await {
                error!("Background cleanup failed for {id}: {err:?}");
            }
        });
        true
    }

    pub async fn reload_vms(&self) -> Result<()> {
        let vm_path = self.vm_dir();
        let running_vms = self.supervisor.list().await.context("Failed to list VMs")?;
        let running_vms: Vec<(ProcessAnnotation, _)> = running_vms
            .into_iter()
            .map(|p| (serde_json::from_str(&p.config.note).unwrap_or_default(), p))
            .collect();
        let occupied_cids = running_vms
            .iter()
            .filter(|(note, _)| note.is_cvm())
            .flat_map(|(_, p)| p.config.cid.map(|cid| (p.config.id.clone(), cid)))
            .collect::<HashMap<_, _>>();
        {
            let mut state = self.lock();
            for (vm_id, cid) in occupied_cids.iter() {
                // These CIDs come from processes that are already running, not
                // from the pool, so a CID left over from an earlier cid_start /
                // cid_pool_size must not stop the VMM from starting.
                if let Err(err) = state.cid_pool.occupy(*cid) {
                    warn!(id = %vm_id, "not tracking cid {cid} in the pool: {err}");
                }
            }
        }

        // Track VMs with .removing marker — load them but resume cleanup
        let mut removing_ids = Vec::new();

        if vm_path.exists() {
            for entry in fs::read_dir(&vm_path).context("Failed to read VM directory")? {
                let entry = entry.context("Failed to read directory entry")?;
                let vm_path = entry.path();
                if vm_path.is_dir() {
                    let workdir = VmWorkDir::new(&vm_path);
                    let is_removing = workdir.is_removing();
                    // Load all VMs into memory (including removing ones, so they show in UI)
                    if let Err(err) = self.load_vm(&vm_path, &occupied_cids, !is_removing).await {
                        error!("Failed to load VM: {err:?}");
                    }
                    if is_removing {
                        if let Some(id) = vm_path.file_name().and_then(|n| n.to_str()) {
                            info!("Found VM {id} with .removing marker, resuming cleanup");
                            removing_ids.push(id.to_string());
                        }
                    }
                }
            }
        }

        // Resume cleanup for VMs with .removing marker
        for id in removing_ids {
            self.spawn_finish_remove(&id);
        }

        // Clean up orphaned supervisor processes (in supervisor but not loaded as VMs).
        // A process whose workdir is still there belongs to a VM that failed to
        // load, not to one that is gone: stopping it would take a running VM
        // down over a missing image or an unreadable manifest.
        let loaded_vm_ids: HashSet<String> = self.lock().vms.keys().cloned().collect();
        for (_, process) in &running_vms {
            let id = &process.config.id;
            if loaded_vm_ids.contains(id) {
                continue;
            }
            if self.work_dir(id).is_ok_and(|dir| dir.path().exists()) {
                error!(id, "VM failed to load, leaving its running process alone");
                continue;
            }
            info!("Cleaning up orphaned supervisor process: {id}");
            self.spawn_finish_remove(id);
        }

        Ok(())
    }

    /// Reload VMs directory and sync with memory state while preserving statistics
    pub async fn reload_vms_sync(&self) -> Result<ReloadVmsResponse> {
        let vm_path = self.vm_dir();
        let mut loaded = 0u32;
        let mut updated = 0u32;
        let mut removed = 0u32;

        // Get running VMs to preserve CIDs and process info
        let running_vms = self.supervisor.list().await.context("Failed to list VMs")?;
        let running_vms_map: HashMap<String, _> = running_vms
            .into_iter()
            .map(|p| (p.config.id.clone(), p))
            .collect();
        let occupied_cids = running_vms_map
            .iter()
            .filter(|(_, p)| {
                serde_json::from_str::<ProcessAnnotation>(&p.config.note)
                    .unwrap_or_default()
                    .is_cvm()
            })
            .flat_map(|(id, p)| p.config.cid.map(|cid| (id.clone(), cid)))
            .collect::<HashMap<_, _>>();

        // Rebuild the CID pool from every CID that is still spoken for
        {
            let mut state = self.lock();
            let reserved = cids_to_reserve(
                &occupied_cids,
                state.vms.iter().map(|(id, vm)| (id.clone(), vm.config.cid)),
            );
            state.cid_pool.clear();
            for (cid, vm_id) in reserved {
                // Same as in reload_vms(): an out-of-range CID from an earlier
                // configuration is reported, not fatal.
                if let Err(err) = state.cid_pool.occupy(cid) {
                    warn!(id = %vm_id, "not tracking cid {cid} in the pool: {err}");
                }
            }
        }

        // Get VM IDs currently in memory and their CIDs, before the directory
        // scan: a VM created after the scan would otherwise be in memory but
        // not in the scan, and be torn down as if its directory were gone.
        let (memory_vm_ids, existing_cids): (HashSet<String>, HashSet<u32>) = {
            let state = self.lock();
            (
                state.vms.keys().cloned().collect(),
                state.vms.values().map(|vm| vm.config.cid).collect(),
            )
        };

        // Get VM IDs from filesystem
        let mut fs_vm_ids = HashSet::new();
        if vm_path.exists() {
            for entry in fs::read_dir(&vm_path).context("Failed to read VM directory")? {
                let entry = entry.context("Failed to read directory entry")?;
                let vm_dir_path = entry.path();
                if vm_dir_path.is_dir() {
                    // Try to get VM ID from directory name or manifest
                    if let Some(vm_id) = vm_dir_path.file_name().and_then(|n| n.to_str()) {
                        fs_vm_ids.insert(vm_id.to_string());
                    }
                }
            }
        }

        // Remove VMs that no longer exist in filesystem
        let to_remove: Vec<String> = memory_vm_ids.difference(&fs_vm_ids).cloned().collect();
        for vm_id in &to_remove {
            if self.spawn_finish_remove(vm_id) {
                removed += 1;
                info!("VM {vm_id} scheduled for removal (directory no longer exists)");
            }
        }

        // Load or update VMs from filesystem
        let mut removing_ids = Vec::new();
        if vm_path.exists() {
            for entry in fs::read_dir(vm_path).context("Failed to read VM directory")? {
                let entry = entry.context("Failed to read directory entry")?;
                let vm_path = entry.path();
                if vm_path.is_dir() {
                    let workdir = VmWorkDir::new(&vm_path);
                    let is_removing = workdir.is_removing();
                    // Load all VMs (including removing ones, so they show in UI)
                    match self
                        .load_or_update_vm(&vm_path, &occupied_cids, !is_removing)
                        .await
                    {
                        Ok(is_new) => {
                            if is_new {
                                loaded += 1;
                            } else {
                                updated += 1;
                            }
                        }
                        Err(err) => {
                            error!("Failed to load or update VM: {err:?}");
                        }
                    }
                    if is_removing {
                        if let Some(id) = vm_path.file_name().and_then(|n| n.to_str()) {
                            removing_ids.push(id.to_string());
                        }
                    }
                }
            }
        }
        for id in &removing_ids {
            if self.spawn_finish_remove(id) {
                info!("Resuming cleanup for VM {id} (.removing marker)");
            }
        }

        // Clean up any orphaned CIDs that aren't being used
        {
            let mut state = self.lock();
            let used_cids: HashSet<u32> = state.vms.values().map(|vm| vm.config.cid).collect();
            let orphaned_cids: Vec<u32> = existing_cids.difference(&used_cids).cloned().collect();
            for cid in orphaned_cids {
                state.cid_pool.free(cid);
                info!("Released orphaned CID {cid}");
            }
        }

        Ok(ReloadVmsResponse {
            loaded,
            updated,
            removed,
        })
    }

    /// Load or update a VM, preserving existing statistics
    async fn load_or_update_vm(
        &self,
        work_dir: impl AsRef<Path>,
        cids_assigned: &HashMap<String, u32>,
        auto_start: bool,
    ) -> Result<bool> {
        let vm_work_dir = VmWorkDir::new(work_dir.as_ref());
        let manifest = vm_work_dir.manifest().context("Failed to read manifest")?;
        let image_path = self.config.image.image_dir(&manifest.image)?;
        let image = Image::load(&image_path).context("Failed to load image")?;
        let vm_id = manifest.id.clone();
        let already_running = cids_assigned.contains_key(&vm_id);
        let mut runtime_networks = vm_work_dir.runtime_networks();
        if runtime_networks.is_empty() && already_running {
            runtime_networks = self.inferred_runtime_networks(&manifest);
            if let Err(err) = vm_work_dir.set_runtime_networks(&runtime_networks) {
                warn!(id = %vm_id, "failed to persist inferred runtime networks: {err}");
            }
        }
        let app_compose = vm_work_dir
            .app_compose()
            .context("Failed to read compose file")?;

        let mut is_new = false;
        {
            let mut states = self.lock();

            // For existing VMs, keep their current CID
            // For new VMs, try to use assigned CID or allocate a new one
            let cid = if let Some(existing_vm) = states.get(&vm_id) {
                // Keep existing CID
                existing_vm.config.cid
            } else if let Some(assigned_cid) = cids_assigned.get(&vm_id) {
                // Use assigned CID from running processes
                *assigned_cid
            } else {
                // Allocate new CID only for truly new VMs
                states.cid_pool.allocate().context("CID pool exhausted")?
            };

            let vm_config = VmConfig {
                manifest,
                image,
                cid,
                gateway_enabled: app_compose.gateway_enabled(),
            };

            match states.get_mut(&vm_id) {
                Some(vm) => {
                    // Update existing VM but preserve statistics and CID
                    let mut old_state = vm.state.clone();
                    if old_state.runtime_networks.is_empty() {
                        old_state.runtime_networks = runtime_networks;
                    }
                    vm.config = vm_config.into();
                    vm.state = old_state; // Preserve the existing state with statistics
                }
                None => {
                    // Assigned CIDs were occupied above, while allocate() reserves a new CID.
                    let mut vm_state = VmState::new(vm_config);
                    vm_state.state.runtime_networks = runtime_networks;
                    states.add(vm_state);
                    is_new = true;
                }
            }
        };

        if auto_start && vm_work_dir.started().unwrap_or_default() {
            if already_running {
                info!("Skipping, {vm_id} is already running");
            } else {
                // See `load_vm`.
                self.start_vm_with_restart_policy(&vm_id, false).await?;
            }
        }

        Ok(is_new)
    }

    pub async fn list_vms(&self, request: StatusRequest) -> Result<StatusResponse> {
        let vms = self
            .supervisor
            .list()
            .await
            .context("Failed to list VMs")?
            .into_iter()
            .map(|p| (p.config.id.clone(), p))
            .collect::<HashMap<_, _>>();

        let mut infos = self
            .lock()
            .iter_vms()
            .filter(|vm| {
                if !request.ids.is_empty() && !request.ids.contains(&vm.config.manifest.id) {
                    return false;
                }
                if request.keyword.is_empty() {
                    true
                } else {
                    vm.config.manifest.name.contains(&request.keyword)
                        || vm.config.manifest.id.contains(&request.keyword)
                        || vm.config.manifest.app_id.contains(&request.keyword)
                        || vm.config.manifest.image.contains(&request.keyword)
                }
            })
            .cloned()
            .collect::<Vec<_>>();
        if !request.status.is_empty() {
            infos.retain(|vm| match self.work_dir(&vm.config.manifest.id) {
                Ok(work_dir) => {
                    vm.runtime_status(vms.get(&vm.config.manifest.id), &work_dir) == request.status
                }
                Err(_) => false,
            });
        }
        infos.sort_by(|a, b| {
            a.config
                .manifest
                .created_at_ms
                .cmp(&b.config.manifest.created_at_ms)
        });

        let total = infos.len() as u32;
        let vms = paginate(infos, request.page, request.page_size)
            .map(|vm| {
                let work_dir = self.work_dir(&vm.config.manifest.id)?;
                let info = vm.merged_info(vms.get(&vm.config.manifest.id), &work_dir);
                let networks = self.effective_networks(&info);
                Ok(info.to_pb(&self.config.gateway, request.brief, &networks))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(StatusResponse {
            vms,
            port_mapping_enabled: self.config.cvm.port_mapping.enabled,
            total,
        })
    }

    pub fn list_images(&self) -> Result<Vec<(String, ImageInfo)>> {
        let image_path = self.config.image.path.clone();
        let images = fs::read_dir(image_path).context("Failed to read image directory")?;
        Ok(images
            .flat_map(|entry| {
                let path = entry.ok()?.path();
                let img = Image::load(&path).ok()?;
                Some((path.file_name()?.to_string_lossy().to_string(), img.info))
            })
            .collect())
    }

    pub async fn vm_info(&self, id: &str) -> Result<Option<pb::VmInfo>> {
        let proc_state = self.supervisor.info(id).await?;
        // Snapshot under the lock, then release it: the global state lock is
        // held by every other VM's operations, and describing one VM has no
        // business keeping it across the work that follows.
        let info = {
            let state = self.lock();
            let Some(vm_state) = state.get(id) else {
                return Ok(None);
            };
            vm_state.merged_info(proc_state.as_ref(), &self.work_dir(id)?)
        };
        let networks = self.effective_networks(&info);
        Ok(Some(info.to_pb(&self.config.gateway, false, &networks)))
    }

    pub(crate) fn vm_event_report(&self, cid: u32, event: &str, body: String) -> Result<()> {
        if event.len() > self.config.max_event_name_len {
            error!(cid, "event name too large, skipping");
            return Ok(());
        }
        info!(cid, event, "VM event");
        if body.len() > 1024 * 4 {
            error!("Event body too large, skipping");
            return Ok(());
        }
        let mut state = self.lock();
        let Some(vm) = state.vms.values_mut().find(|vm| vm.config.cid == cid) else {
            bail!("VM not found");
        };
        vm.state.events.push_back(pb::GuestEvent {
            event: event.into(),
            body: body.clone(),
            timestamp: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        });
        while vm.state.events.len() > self.config.event_buffer_size {
            vm.state.events.pop_front();
        }
        match event {
            "boot.progress" => {
                // Application code (init and pre-launch scripts, containers)
                // runs from here on, so the guest OS can no longer vouch for
                // an env update.
                if matches!(
                    body.as_str(),
                    "init-script"
                        | "pre-launch"
                        | "starting containers"
                        | "running main script"
                        | "done"
                ) {
                    vm.state.env_update = None;
                }
                vm.state.boot_progress = body;
            }
            "boot.error" => vm.state.boot_error = body,
            "shutdown.progress" => {
                let powering_off = body == "powering off";
                vm.state.shutdown_progress = body;
                let id = vm.config.manifest.id.clone();
                drop(state);
                if powering_off && self.refuse_if_removing(&id).is_ok() {
                    let app = self.clone();
                    tokio::spawn(async move { app.record_guest_power_off(&id).await });
                }
            }
            // Only the VMM writes `.instance_info`. Refuse sealing parameters
            // so a sealing guest stops before it formats a disk it cannot
            // unlock after a restart.
            "instance.info" => {
                let report: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                if !report["snp_sealing"].is_null() || !report["tdx_sealing"].is_null() {
                    bail!("persisting sealing parameters is not supported");
                }
            }
            _ => error!("Guest reported unknown event: {event}"),
        }
        Ok(())
    }

    /// Clears `started` for a guest that is powering itself off, so it is not
    /// restarted. Under the launch lock like every other transition, and only
    /// while the report is still current: a start that landed since reset the
    /// shutdown progress, and is the later word.
    async fn record_guest_power_off(&self, id: &str) {
        let _launch = self.launch_lock(id).await;
        let current = {
            let state = self.lock();
            !state.is_removing(id)
                && state
                    .get(id)
                    .is_some_and(|vm| vm.state.shutdown_progress == "powering off")
        };
        if current {
            if let Err(err) = self.set_started(id, false) {
                error!(id, "failed to record guest power-off: {err:?}");
            }
        }
    }

    /// Close the boot's env update window and store the encrypted env the
    /// guest re-encrypted, if any. Accepted once per boot, before application
    /// code runs, and only over the env the VM booted with, so an update made
    /// since then is never overwritten.
    ///
    /// Once the VM is found, the window is closed and the call succeeds whether
    /// or not the env is stored: the guest starts application code only after
    /// an answer.
    pub(crate) async fn update_sealed_env(&self, cid: u32, env: Vec<u8>) -> Result<()> {
        let id = self
            .lock()
            .vms
            .values()
            .find(|vm| vm.config.cid == cid)
            .context("VM not found")?
            .config
            .manifest
            .id
            .clone();
        let _launch = self.launch_lock(&id).await;
        let (boot_env, supports_sealed_env) = {
            let mut state = self.lock();
            let vm = state.vms.get_mut(&id).context("VM not found")?;
            if vm.config.cid != cid {
                bail!("VM CID changed");
            }
            (vm.state.env_update.take(), vm.config.image.info.sealed_env)
        };
        let stored = (|| {
            let Some(boot_env) = boot_env else {
                bail!("the env can only be updated once per boot, before applications start");
            };
            if env.is_empty() {
                return Ok(false);
            }
            if !supports_sealed_env {
                bail!("the VM image does not support sealed_env");
            }
            if self.sha256_of_env(&id)? != boot_env {
                bail!("the env changed since the VM booted; not replacing it");
            }
            self.work_dir(&id)?.write_env(&[], &env)?;
            Ok(true)
        })();
        match stored {
            Ok(true) => info!(id, "stored sealed env from the guest"),
            Ok(false) => {}
            Err(err) => warn!(id, "not storing the guest's sealed env: {err:#}"),
        }
        Ok(())
    }

    fn sha256_of_env(&self, id: &str) -> Result<[u8; 32]> {
        let shared = self.shared_dir(id)?;
        let mut hasher = Sha256::new();
        for name in [ENCRYPTED_ENV, SEALED_ENV] {
            hasher.update(name.as_bytes());
            match fs::read(shared.join(name)) {
                Ok(data) => {
                    hasher.update([1]);
                    hasher.update((data.len() as u64).to_le_bytes());
                    hasher.update(data);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => hasher.update([0]),
                Err(err) => return Err(err).context("failed to read env"),
            }
        }
        Ok(hasher.finalize().into())
    }

    pub(crate) fn compose_file_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.shared_dir(id)?.join(APP_COMPOSE))
    }

    pub(crate) fn user_config_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.shared_dir(id)?.join(USER_CONFIG))
    }

    pub(crate) fn shared_dir(&self, id: &str) -> Result<PathBuf> {
        validate_vm_id(id)?;
        Ok(self.config.run_path.join(id).join("shared"))
    }

    pub(crate) fn prepare_work_dir(&self, id: &str, req: &VmConfiguration) -> Result<VmWorkDir> {
        VmWorkDir::validate_env_update(&req.encrypted_env, &req.sealed_env)?;
        let work_dir = self.work_dir(id)?;
        let shared_dir = work_dir.join("shared");
        fs::create_dir_all(&shared_dir).context("Failed to create shared directory")?;
        fs::write(shared_dir.join(APP_COMPOSE), &req.compose_file)
            .context("Failed to write compose file")?;
        work_dir.write_env(&req.encrypted_env, &req.sealed_env)?;
        if !req.user_config.is_empty() {
            fs::write(shared_dir.join(USER_CONFIG), &req.user_config)
                .context("Failed to write user config")?;
        }
        Ok(work_dir)
    }

    async fn launch_app_epoch(&self, id: &str) -> Result<Option<u32>> {
        let work_dir = self.work_dir(id)?;
        let manifest = work_dir.manifest().context("Failed to read manifest")?;
        let app_compose = work_dir
            .app_compose()
            .context("Failed to get app compose")?;
        let image_dir = self.config.image.image_dir(&manifest.image)?;
        let image = Image::load(&image_dir)
            .with_context(|| format!("failed to load image {:?}", manifest.image))?;
        launch_app_epoch(&manifest, &self.config, &app_compose, &image.info).await
    }

    pub(crate) fn sync_dynamic_config(&self, id: &str, app_epoch: Option<u32>) -> Result<()> {
        let work_dir = self.work_dir(id)?;
        let shared_dir = self.shared_dir(id)?;
        let manifest = work_dir.manifest().context("Failed to read manifest")?;
        let cfg = &self.config;
        let compose_hash = sha256_file(shared_dir.join(APP_COMPOSE))?;
        let app_compose = work_dir
            .app_compose()
            .context("Failed to get app compose")?;
        let image_dir = cfg.image.image_dir(&manifest.image)?;
        let image = Image::load(&image_dir)
            .with_context(|| format!("failed to load image {:?}", manifest.image))?;
        let mr_config = work_dir
            .prepare_mr_config(&manifest, &cfg.cvm, &app_compose, &image.info, app_epoch)
            .context("Failed to prepare mr_config")?;
        let sys_config_str = make_sys_config(
            cfg,
            &manifest,
            &hex::encode(compose_hash),
            mr_config,
            Some(&app_compose),
        )?;
        fs::write(shared_dir.join(SYS_CONFIG), &sys_config_str)
            .context("Failed to write vm config")?;
        let simulator_config = simulator_config_for_manifest(&self.config.cvm, &manifest)?;
        sync_tee_simulator_config(&shared_dir, simulator_config.as_ref(), &sys_config_str)?;
        Ok(())
    }

    pub(crate) fn kms_client(&self) -> Result<KmsClient<RaClient>> {
        if self.config.kms_url.is_empty() {
            bail!("KMS is not configured");
        }
        let url = format!("{}/prpc", self.config.kms_url);
        let prpc_client = RaClient::new(url, true)?;
        Ok(KmsClient::new(prpc_client))
    }

    pub(crate) fn guest_agent_client(&self, id: &str) -> Result<GuestClient> {
        let cid = self.lock().get(id).context("vm not found")?.config.cid;
        Ok(guest_api::client::new_client_with_timeout(
            format!("vsock://{cid}:8000/api"),
            GUEST_AGENT_RPC_TIMEOUT,
        ))
    }

    fn try_allocate_gpus(&self, manifest: &Manifest) -> Result<GpuConfig> {
        if !self.config.cvm.gpu.enabled {
            return Ok(GpuConfig::default());
        }
        Ok(manifest.gpus.clone().unwrap_or_default())
    }

    pub(crate) async fn list_gpus(&self) -> Result<Vec<GpuInfo>> {
        if !self.config.cvm.gpu.enabled {
            return Ok(Vec::new());
        }
        let gpus = self
            .config
            .cvm
            .gpu
            .list_devices()?
            .iter()
            .map(|dev| GpuInfo {
                slot: dev.slot.clone(),
                product_id: dev.full_product_id().clone(),
                description: dev.description.clone(),
                is_free: !dev.in_use(),
            })
            .collect();
        Ok(gpus)
    }

    /// Rotate any live log that has grown past the configured cap.
    pub(crate) async fn rotate_oversized_logs(&self) -> Result<()> {
        let max_bytes = self.config.cvm.log.max_bytes;
        if max_bytes == 0 {
            return Ok(());
        }
        let max_backups = self.config.cvm.log.max_backups;
        let running = self
            .supervisor
            .list()
            .await
            .context("failed to list VMs")?
            .into_iter()
            .filter(|process| process.state.status.is_running());
        for process in running {
            let Ok(work_dir) = self.work_dir(&process.config.id) else {
                continue;
            };
            let serial = serial_log_is_rotatable(&process.config.note);
            for path in rotatable_logs(&work_dir, serial) {
                if let Some(rotated) = logrotate::rotate_if_oversized(&path, max_bytes, max_backups)
                {
                    logrotate::append_rotation_note(&path, &rotated);
                    info!(
                        id = process.config.id,
                        log = %path.display(),
                        bytes = rotated.bytes,
                        "rotated oversized log"
                    );
                }
            }
        }
        Ok(())
    }

    /// Releases what netd still holds for VMs that are not running.
    ///
    /// A stop whose release failed, or a VM that exited on its own, leaves
    /// `.netd-pending` behind with nothing scheduled to act on it. Checking
    /// here makes that state converge without waiting for the VM to be
    /// started or removed. Costs a file check per VM when nothing is pending.
    pub(crate) async fn reconcile_network_cleanup(&self) {
        let ids: Vec<String> = self.lock().vms.keys().cloned().collect();
        let pending: Vec<String> = ids
            .into_iter()
            .filter(|id| {
                self.work_dir(id)
                    .is_ok_and(|workdir| workdir.network_cleanup_pending())
            })
            .collect();
        if pending.is_empty() {
            return;
        }
        // A running VM keeps its marker for as long as it runs. One listing
        // skips those up front, so a pass does not queue behind every running
        // VM's launch lock only to find it running. Each remaining VM is still
        // checked again under its lock.
        let running: HashSet<String> = match self.supervisor.list().await {
            Ok(processes) => processes
                .into_iter()
                .filter(|process| process.state.status.is_running())
                .map(|process| process.config.id)
                .collect(),
            Err(error) => {
                debug!("skipping network cleanup: {error:#}");
                return;
            }
        };
        for id in pending {
            if !running.contains(&id) {
                self.reconcile_vm_network_cleanup(&id).await;
            }
        }
    }

    async fn reconcile_vm_network_cleanup(&self, id: &str) {
        let pending = self
            .work_dir(id)
            .is_ok_and(|workdir| workdir.network_cleanup_pending());
        // A removal releases the VM itself, and holds the launch lock for as
        // long as that takes.
        if !pending || self.refuse_if_removing(id).is_err() {
            return;
        }
        // A launch holds this lock until QEMU is deployed, so the running
        // check below cannot see a launch half done.
        let _launch = self.launch_lock(id).await;
        if self.refuse_if_removing(id).is_err() {
            return;
        }
        match self.supervisor.info(id).await {
            Ok(Some(info)) if info.state.status.is_running() => return,
            Ok(_) => {}
            Err(error) => {
                debug!(id, "skipping network cleanup: {error:#}");
                return;
            }
        }
        self.release_vm_interfaces(id).await;
    }

    pub(crate) async fn try_restart_exited_vms(&self) -> Result<()> {
        let running_vms = self
            .supervisor
            .list()
            .await
            .context("Failed to list VMs")?
            .iter()
            .filter(|v| v.state.status.is_running())
            .map(|v| v.config.id.clone())
            .collect::<BTreeSet<_>>();
        let now = std::time::Instant::now();
        let mut restart_vms = Vec::new();
        {
            let mut state = self.lock();
            for vm in state.vms.values_mut() {
                let id = &vm.config.manifest.id;
                if vm.state.removing {
                    vm.state.auto_restart.reset();
                    continue;
                }
                if running_vms.contains(id) {
                    if vm
                        .state
                        .auto_restart
                        .observe_running(now, self.config.cvm.auto_restart.reset_window)
                    {
                        info!(
                            id,
                            "automatic restart retry budget reset after healthy window"
                        );
                    }
                    continue;
                }
                let Ok(workdir) = self.work_dir(id) else {
                    warn!(id, "skipping restart: invalid VM id");
                    vm.state.auto_restart.reset();
                    continue;
                };
                let started = workdir.started().unwrap_or(false);
                if !started {
                    vm.state.auto_restart.reset();
                    continue;
                }
                match vm
                    .state
                    .auto_restart
                    .observe_exited(now, &self.config.cvm.auto_restart)
                {
                    AutoRestartDecision::Scheduled { delay_secs } => {
                        info!(id, delay_secs, "automatic restart scheduled");
                    }
                    AutoRestartDecision::Restart {
                        attempt,
                        next_delay_secs,
                    } => {
                        info!(id, attempt, next_delay_secs, "automatic restart attempt");
                        restart_vms.push(id.clone());
                    }
                    AutoRestartDecision::Exhausted { attempts } => {
                        warn!(id, attempts, "automatic restart retry limit exhausted");
                        vm.state.events.push_back(pb::GuestEvent {
                            event: "vmm.auto_restart.exhausted".into(),
                            body: format!(
                                "Automatic restart stopped after {attempts} failed attempts"
                            ),
                            timestamp: SystemTime::now()
                                .duration_since(SystemTime::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64,
                        });
                        while vm.state.events.len() > self.config.event_buffer_size {
                            vm.state.events.pop_front();
                        }
                    }
                    AutoRestartDecision::Wait => {}
                }
            }
        }
        for id in restart_vms {
            // A manual stop may have landed after the restart decision was made.
            let Ok(workdir) = self.work_dir(&id) else {
                warn!(id, "skipping restart: invalid VM id");
                continue;
            };
            if !workdir.started().unwrap_or(false) {
                continue;
            }
            if let Err(error) = self.start_vm_with_restart_policy(&id, false).await {
                self.set_boot_error(&id, &error);
                warn!(id, %error, "automatic restart attempt failed");
            }
        }
        Ok(())
    }
}

/// Leading bytes of the separator written by [`append_boot_separator`].
///
/// Written to stdout, stderr and the serial log at each boot so a log read in
/// isolation still shows where a boot began.
const BOOT_SEPARATOR_PREFIX: &str = "\n===== boot @ ";

/// Append a boot separator line with timestamp to an append-mode log file.
fn append_boot_separator(path: &std::path::Path) {
    use std::io::Write;
    if !path.exists() {
        return;
    }
    let Ok(mut file) = fs::OpenOptions::new().append(true).open(path) else {
        return;
    };
    let timestamp = humantime::format_rfc3339_seconds(std::time::SystemTime::now());
    let _ = writeln!(file, "{BOOT_SEPARATOR_PREFIX}{timestamp} =====\n");
}

/// Logs a CVM writes into its work directory, subject to retention.
///
/// stdout and stderr are written by the supervisor, which always opens them
/// with `append(true)`, so they satisfy [`crate::logrotate`]'s contract no
/// matter which VMM launched the VM.
/// serial.log is written by QEMU, whose fd only appends when *we* passed
/// `logappend=on`, so it is included only when `serial` says so.
fn rotatable_logs(work_dir: &VmWorkDir, serial: bool) -> Vec<PathBuf> {
    let mut paths = vec![work_dir.stdout_file(), work_dir.stderr_file()];
    if serial {
        paths.push(work_dir.serial_file());
    }
    paths
}

/// Rotate a log and record where its output went.
///
/// The rotation itself is generic (see [`crate::logrotate`]); the note is here
/// because the VMM log API serves only the live file.
fn rotate_log(path: &Path, max_backups: usize) {
    if let Some(rotated) = logrotate::rotate(path, max_backups) {
        logrotate::append_rotation_note(path, &rotated);
    }
}

/// Whether a supervised process's serial log may be rotated in place.
///
/// Rotation truncates the log while QEMU holds it open, which only works when
/// QEMU opened it with `logappend=on`. Anything we cannot positively confirm —
/// an annotation from an older VMM, an unparseable note — answers `false`.
fn serial_log_is_rotatable(note: &str) -> bool {
    serde_json::from_str::<ProcessAnnotation>(note)
        .unwrap_or_default()
        .serial_logappend
}

pub(crate) fn simulator_config_for_manifest(
    cvm: &crate::config::CvmConfig,
    manifest: &Manifest,
) -> Result<Option<dstack_types::TeeSimulatorConfig>> {
    let Some(platform) = manifest.simulated_tee else {
        return Ok(None);
    };
    let mut config = cvm
        .tee_simulator
        .clone()
        .context("tee simulator credentials are not configured on this VMM")?;
    config.platform = platform;
    Ok(Some(config))
}

pub(crate) fn sync_tee_simulator_config(
    shared_dir: &Path,
    simulator_config: Option<&dstack_types::TeeSimulatorConfig>,
    sys_config: &str,
) -> Result<()> {
    let path = shared_dir.join(TEE_SIMULATOR_CONFIG);
    let Some(simulator_config) = simulator_config else {
        if path.exists() {
            fs::remove_file(&path).context("failed to remove stale TEE simulator config")?;
        }
        return Ok(());
    };

    let sys_config: dstack_types::SysConfig = serde_json::from_str(sys_config)?;
    let mut simulator_config = simulator_config.clone();
    simulator_config.mr_config = sys_config.mr_config;
    let vm_config_value: serde_json::Value = serde_json::from_str(&sys_config.vm_config)?;
    simulator_config.aws_pcr_replay = vm_config_value
        .get("aws_pcr_replay")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .context("invalid aws_pcr_replay in vm_config")?;
    simulator_config.gcp_tpm_replay = vm_config_value
        .get("gcp_tpm_replay")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .context("invalid gcp_tpm_replay in vm_config")?;
    simulator_config.vm_config = Some(sys_config.vm_config);
    fs::write(path, serde_json::to_vec(&simulator_config)?)
        .context("failed to write TEE simulator config")
}

pub(crate) fn make_sys_config(
    cfg: &Config,
    manifest: &Manifest,
    compose_hash: &str,
    mr_config: Option<String>,
    app_compose: Option<&AppCompose>,
) -> Result<String> {
    let image_path = cfg.image.path.join(&manifest.image);
    let image = Image::load(image_path).context("Failed to load image info")?;
    let img_ver = image
        .info
        .version()
        .with_context(|| format!("Unparseable image version: {:?}", image.info.version))?;
    let mut kms_urls = if manifest.kms_urls.is_empty() {
        cfg.cvm.kms_urls.clone()
    } else {
        manifest.kms_urls.clone()
    };
    if cfg.cvm.shuffle_kms_urls {
        kms_urls.shuffle(&mut rand::thread_rng());
    }
    let mut gateway_urls = if manifest.gateway_urls.is_empty() {
        cfg.cvm.gateway_urls.clone()
    } else {
        manifest.gateway_urls.clone()
    };
    let mut gateway_clusters = cfg.cvm.gateway_clusters.clone();
    if cfg.cvm.shuffle_gateway_urls {
        // Give each CVM an independent starting gateway. The guest preserves
        // these orders when it has no previously successful gateway to prefer.
        let mut rng = rand::thread_rng();
        gateway_urls.shuffle(&mut rng);
        for cluster in &mut gateway_clusters {
            cluster.urls.shuffle(&mut rng);
        }
    }
    if img_ver < Version::new(0, 5, 0) {
        bail!("Unsupported image version: {img_ver}");
    }

    let vm_config = make_vm_config(
        cfg,
        manifest,
        &image,
        compose_hash,
        mr_config.clone(),
        app_compose,
    )?;
    let mut sys_config = json!({
        "kms_urls": kms_urls,
        "gateway_urls": gateway_urls,
        "gateway_clusters": gateway_clusters,
        "pccs_url": cfg.cvm.pccs_url,
        "collateral_urls": { "pccs": cfg.cvm.pccs_url },
        "nvidia_attestation_proxy_url": cfg.cvm.nvidia_attestation_proxy_url,
        "docker_registry": cfg.cvm.docker_registry,
        "host_api_url": format!("vsock://2:{}/api", cfg.host_api.port),
        "vm_config": serde_json::to_string(&vm_config)?,
    });
    // Omitted when unconfigured so an existing node's sys-config does not
    // change shape just because this setting exists.
    if cfg.cvm.guest_agent_api != Default::default() {
        sys_config["guest_agent_api"] = serde_json::to_value(&cfg.cvm.guest_agent_api)?;
    }
    if let Some(ticket) = &manifest.launch_ticket {
        sys_config["launch_ticket"] = ticket.as_str().into();
    }
    // No attestation trust anchor is ever written here. Simulated deployments
    // receive only the development seed through `.tee-simulator.json`; the
    // in-guest simulator derives the matching roots itself and publishes them
    // to the guest verifier. A host cannot be allowed to choose the root that
    // authenticates the guest's key provider.
    if let Some(mr_config) = mr_config {
        MrConfigV3::from_document(&mr_config).context("Invalid mr_config document")?;
        sys_config["mr_config"] = serde_json::to_value(mr_config)?;
    } else if let Some(mr_config) = mr_config_from_vm_config(&sys_config)? {
        sys_config["mr_config"] = serde_json::to_value(mr_config)?;
    }
    let sys_config_str =
        serde_json::to_string(&sys_config).context("Failed to serialize vm config")?;
    Ok(sys_config_str)
}

fn mr_config_from_vm_config(sys_config: &serde_json::Value) -> Result<Option<String>> {
    let Some(vm_config) = sys_config.get("vm_config").and_then(|value| value.as_str()) else {
        return Ok(None);
    };
    let vm_config: serde_json::Value = serde_json::from_str(vm_config)?;
    let Some(mr_config) = vm_config.get("mr_config") else {
        return Ok(None);
    };
    let mr_config = mr_config
        .as_str()
        .context("mr_config must be a JSON string")?;
    MrConfigV3::from_document(mr_config).context("Invalid mr_config document")?;
    Ok(Some(mr_config.to_string()))
}

fn sha256_file(path: impl AsRef<Path>) -> Result<[u8; 32]> {
    let data = fs::read(path).context("Failed to read file for sha256")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    Ok(out)
}

fn image_supports_tdx_lite(image: &Image) -> bool {
    image
        .digest
        .as_deref()
        .is_some_and(|d| !d.trim().is_empty())
        && image.tdx_measurement.is_some()
}

fn tdx_attestation_variant_from_requirements(
    requirements: Option<&dstack_types::Requirements>,
) -> Option<dstack_types::TdxAttestationVariant> {
    requirements
        .and_then(|requirements| requirements.tdx_measure_acpi_tables)
        .map(|measure_acpi_tables| {
            if measure_acpi_tables {
                dstack_types::TdxAttestationVariant::Legacy
            } else {
                dstack_types::TdxAttestationVariant::Lite
            }
        })
}

fn make_vm_config(
    cfg: &Config,
    manifest: &Manifest,
    image: &Image,
    _compose_hash: &str,
    mr_config: Option<String>,
    app_compose: Option<&AppCompose>,
) -> Result<serde_json::Value> {
    let requirements = app_compose.and_then(|compose| compose.requirements.as_ref());
    let platform = cfg.cvm.resolved_platform();
    let is_amd_sev_snp = platform == crate::config::CvmPlatform::AmdSevSnp && !manifest.no_tee;
    // A simulated TDX guest gets the vm_config of a TDX guest, so the simulator
    // can derive its measurements from the same lite measurement document. The
    // lite ACPI measurement does not cover swtpm, so a simulated guest with one
    // keeps the placeholder measurements.
    let is_tdx = (platform == crate::config::CvmPlatform::Tdx && !manifest.no_tee)
        || (manifest.simulated_tee == Some(dstack_types::TeeVariant::DstackTdx) && !manifest.swtpm);
    let is_gcp_tdx = manifest.simulated_tee == Some(dstack_types::TeeVariant::DstackGcpTdx);
    let is_aws_nitro_tpm =
        manifest.simulated_tee == Some(dstack_types::TeeVariant::DstackAwsNitroTpm);
    let tdx_attestation_variant = if is_tdx {
        tdx_attestation_variant_from_requirements(requirements).unwrap_or_else(|| {
            cfg.cvm
                .tdx_attestation_variant
                .resolve(image_supports_tdx_lite(image))
        })
    } else {
        dstack_types::TdxAttestationVariant::Legacy
    };
    // All dstack OS-image verification modes use the same public image
    // identity: digest.txt = sha256(sha256sum.txt). Lite TDX/SNP carry extra
    // split CBOR measurement material, but that material is committed by
    // sha256sum.txt instead of defining a second image hash.
    let os_image_hash = image
        .digest
        .as_ref()
        .and_then(|d| hex::decode(d).ok())
        .unwrap_or_default();
    // Attach the lite measurement material whenever the image provides it,
    // regardless of the resolved attestation variant, so the config shape stays
    // uniform across images. It does not widen how the boot is verified:
    // verifiers select the path from `tdx_attestation_variant` alone, and a
    // legacy-resolved boot is verified through the image download even with the
    // document attached. `tdx_attestation_variant` keeps its original meaning of
    // "the scheme the VMM/KMS resolved for this boot".
    let tdx_measurement = if is_tdx {
        if tdx_attestation_variant.is_lite() {
            Some(image.tdx_measurement.clone().context(
                "tdx lite attestation requested but image is missing \
                 measurement.tdx.cbor/sha256sum.txt measurement material",
            )?)
        } else {
            image.tdx_measurement.clone()
        }
    } else {
        None
    };
    let gpus = if cfg.cvm.gpu.enabled {
        manifest.gpus.clone().unwrap_or_default()
    } else {
        GpuConfig::default()
    };
    let hugepage_nodes = manifest
        .hugepages
        .then(|| hugepage_numa_nodes(&gpus))
        .transpose()?;
    let numa_node_count = hugepage_nodes.as_ref().map(|nodes| nodes.len() as u32);
    let effective_vcpus = effective_vcpu_count(manifest.vcpu, numa_node_count);
    let memory_mb = effective_memory_mb(manifest.memory, numa_node_count);
    // The expanders' bus numbers shape RTMR0. Record them unless the legacy
    // fields imply them: one node, with its expander on the first bus exactly
    // when GPUs are attached.
    let pxb_buses = match &hugepage_nodes {
        Some(nodes) => pxb_buses(nodes)?,
        None => vec![],
    };
    let numa_nodes = if pxb_buses == [FIRST_PXB_BUS] && !gpus.gpus.is_empty() {
        vec![]
    } else {
        pxb_buses
            .into_iter()
            .map(|bus| dstack_types::NumaNodeConfig { pxb_bus: Some(bus) })
            .collect()
    };
    // Each resolved network interface becomes one virtio-net-pci device in the
    // QEMU command (see `VmConfig::config_qemu`), which changes the guest's
    // ACPI/DSDT layout and therefore RTMR0. Measure the interface count so the
    // verifier reconstructs the exact device layout.
    let num_nics = resolved_networks(manifest, &cfg.cvm).len() as u32;
    let num_verity_volumes = manifest.volumes.len() as u32;
    let swtpm = manifest.swtpm;
    let gcp_measurement = if is_gcp_tdx {
        Some(
            image
                .gcp_measurement
                .clone()
                .context("GCP TDX image is missing measurement.gcp.cbor measurement material")?,
        )
    } else {
        None
    };
    let aws_measurement =
        if is_aws_nitro_tpm {
            Some(image.aws_measurement.clone().context(
                "AWS NitroTPM image is missing measurement.aws.cbor measurement material",
            )?)
        } else {
            None
        };
    let mut config = serde_json::to_value(dstack_types::VmConfig {
        os_image_hash,
        cpu_count: effective_vcpus,
        memory_size: memory_mb as u64 * 1024 * 1024,
        qemu_single_pass_add_pages: cfg.cvm.qemu_single_pass_add_pages,
        pic: cfg.cvm.qemu_pic,
        qemu_version: Some(cfg.cvm.resolve_qemu_version()?),
        pci_hole64_size: cfg.cvm.qemu_pci_hole64_size,
        hugepages: manifest.hugepages,
        numa_nodes,
        num_gpus: gpus.gpus.len() as u32,
        num_nvswitches: gpus.bridges.len() as u32,
        num_nics,
        num_verity_volumes,
        extra_root_devices: Vec::new(),
        swtpm,
        host_share_mode: cfg.cvm.host_share_mode.clone(),
        hotplug_off: cfg.cvm.qemu_hotplug_off,
        image: Some(manifest.image.clone()),
        ovmf_variant: image.info.ovmf_variant,
        tdx_attestation_variant,
        tdx_measurement,
        gcp_measurement,
        aws_measurement,
    })?;
    // For backward compatibility
    config["spec_version"] = serde_json::Value::from(1);
    if is_aws_nitro_tpm {
        let replay = image
            .aws_pcr_replay
            .as_ref()
            .context("AWS NitroTPM simulation requires measurement.aws.replay.json")?;
        let replay_measurement = dstack_types::AwsOsImageMeasurement::from_boot_pcrs(
            &replay.pcr4,
            &replay.pcr7,
            &replay.pcr12,
        )
        .map_err(anyhow::Error::msg)?;
        let image_measurement = image
            .aws_measurement
            .as_ref()
            .context("AWS NitroTPM image is missing measurement.aws.cbor")?
            .decode_measurement()
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            replay_measurement == image_measurement,
            "measurement.aws.replay.json does not match measurement.aws.cbor"
        );
        config["aws_pcr_replay"] = serde_json::to_value(replay)?;
    }
    if is_gcp_tdx {
        config["gcp_tpm_replay"] = serde_json::to_value(
            image
                .gcp_tpm_replay
                .as_ref()
                .context("GCP TDX simulation requires measurement.gcp.eventlog.bin")?,
        )?;
    }
    if is_amd_sev_snp {
        if let Some(mr_config) = mr_config {
            MrConfigV3::from_document(&mr_config).context("Invalid mr_config document")?;
            config["mr_config"] = serde_json::Value::String(mr_config);
        }
        let image_measurement = image.sev_measurement.as_ref().context(
            "amd sev-snp image is missing measurement.snp.cbor/sha256sum.txt measurement material",
        )?;
        let measurement = dstack_mr::sev::SnpMeasurementDocument {
            checksum_file: image_measurement.checksum_file.clone(),
            measurement: image_measurement.measurement.clone(),
            vcpus: effective_vcpus,
            vcpu_type: Some("EPYC-v4".to_string()),
            guest_features: dstack_mr::sev::launch_guest_features(
                app_compose.is_some_and(|compose| compose.secure_time),
            ),
        };
        config["sev_snp_measurement"] = serde_json::Value::String(
            serde_json::to_string(&measurement)
                .context("Failed to serialize amd sev-snp measurement input")?,
        );
    }
    Ok(config)
}

pub(crate) fn needs_swtpm(
    key_provider: dstack_types::KeyProviderKind,
    simulated_tee: Option<dstack_types::TeeVariant>,
) -> bool {
    matches!(key_provider, dstack_types::KeyProviderKind::Tpm)
        && !simulated_tee.is_some_and(mock_attestation::platform_provides_tpm)
}

#[cfg(test)]
mod tests {
    use super::mr_config::{mr_config_version, MrConfigVersion, MR_CONFIG_V3_REQUIRED};
    use super::*;

    #[test]
    fn signal_pidfd_rejects_unrepresentable_pid() {
        for pid in [0, u32::MAX] {
            let err = signal_pidfd(pid, Signal::Term).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), format!("invalid pid {pid}"));
        }
    }

    #[test]
    fn signal_pidfd_terminates_child() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        signal_pidfd(child.id(), Signal::Term).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    fn test_app() -> App {
        use rocket::figment::providers::Format as _;
        let config: Config = rocket::figment::Figment::from(
            rocket::figment::providers::Toml::string(crate::config::DEFAULT_CONFIG),
        )
        .extract()
        .unwrap();
        App::new(config, SupervisorClient::new("http://127.0.0.1:0"))
    }

    fn test_config(netd_socket: &Path, run_path: &Path) -> Config {
        use rocket::figment::providers::Format as _;
        let mut config: Config = rocket::figment::Figment::from(
            rocket::figment::providers::Toml::string(crate::config::DEFAULT_CONFIG),
        )
        .extract()
        .unwrap();
        config.netd.socket = netd_socket.to_path_buf();
        config.cvm.instance_id = "test-instance".to_string();
        config.run_path = run_path.to_path_buf();
        config
    }

    fn app_talking_to(netd_socket: &Path) -> App {
        let run_path = netd_socket.parent().unwrap_or(Path::new("/nonexistent"));
        App::new(
            test_config(netd_socket, run_path),
            SupervisorClient::new("http://127.0.0.1:0"),
        )
    }

    /// A supervisor with no remaining process lets removal exercise the real
    /// directory and netd paths without launching a VM.
    async fn stopped_supervisor() -> (SupervisorClient, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut header = String::new();
                loop {
                    header.clear();
                    assert!(reader.read_line(&mut header).await.unwrap() > 0);
                    if header == "\r\n" {
                        break;
                    }
                }
                let body = serde_json::to_string(&supervisor_client::supervisor::Response::Data(
                    Option::<supervisor_client::supervisor::ProcessInfo>::None,
                ))
                .unwrap();
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body,
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        (SupervisorClient::new(&format!("http://{address}")), task)
    }

    /// A VM directory holding `.netd-pending`, as a launch leaves it.
    fn pending_workdir(app: &App, id: &str) -> VmWorkDir {
        let workdir = app.work_dir(id).unwrap();
        std::fs::create_dir_all(workdir.path()).unwrap();
        workdir.mark_network_cleanup_pending().unwrap();
        workdir
    }

    /// A removal keeps retrying while netd is away, keeps the VM marked as
    /// being removed so nothing can start it, and finishes on its own once netd
    /// comes back -- without a VMM restart or another request.
    #[tokio::test]
    async fn a_removal_retries_until_netd_releases_and_then_finishes() {
        let (supervisor, server) = stopped_supervisor().await;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("netd.sock");
        let app = App::new(test_config(&socket, dir.path()), supervisor);
        let workdir = pending_workdir(&app, "vm-1");
        workdir.set_removing().unwrap();

        assert!(app.lock().start_removing("vm-1"));
        let mark = RemovalMark::new(app.clone(), "vm-1");
        let removal = tokio::spawn({
            let app = app.clone();
            async move { app.finish_remove_vm(mark, true).await }
        });

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !removal.is_finished(),
            "nothing released, so nothing removed"
        );
        assert!(workdir.path().exists());
        assert!(workdir.network_cleanup_pending());
        assert!(app.refuse_if_removing("vm-1").is_err());
        // Asking again while it retries is the same removal.
        assert!(!app.lock().start_removing("vm-1"));

        let netd = netd::testing::FakeNetd::spawn_at(&socket, &["RemoveVm"]);
        tokio::time::timeout(Duration::from_secs(10), removal)
            .await
            .expect("the removal converges once netd answers")
            .unwrap()
            .unwrap();
        assert!(!workdir.path().exists());
        assert!(app.refuse_if_removing("vm-1").is_ok());
        assert!(netd.methods().iter().all(|method| method == "RemoveVm"));
        server.abort();
    }

    /// A VM that never asked netd for an interface has nothing to wait for:
    /// its removal completes with netd absent.
    #[tokio::test]
    async fn a_removal_with_nothing_pending_does_not_wait_for_netd() {
        let (supervisor, server) = stopped_supervisor().await;
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            supervisor,
        );
        let workdir = app.work_dir("user-only").unwrap();
        std::fs::create_dir_all(workdir.path()).unwrap();
        workdir.set_removing().unwrap();
        assert!(app.lock().start_removing("user-only"));
        let mark = RemovalMark::new(app.clone(), "user-only");
        tokio::time::timeout(Duration::from_secs(10), app.finish_remove_vm(mark, true))
            .await
            .unwrap()
            .unwrap();
        assert!(!workdir.path().exists());
        server.abort();
    }

    /// A supervisor that lists `ids` as running CVMs and answers everything
    /// else with nothing.
    async fn listing_supervisor(ids: &'static [&'static str]) -> SupervisorClient {
        use supervisor_client::supervisor::{
            ProcessConfig, ProcessInfo, ProcessState, ProcessStatus, Response,
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                reader.read_line(&mut request_line).await.unwrap();
                let mut header = String::new();
                loop {
                    header.clear();
                    assert!(reader.read_line(&mut header).await.unwrap() > 0);
                    if header == "\r\n" {
                        break;
                    }
                }
                let body = if request_line.contains("/list") {
                    let list: Vec<ProcessInfo> = ids
                        .iter()
                        .enumerate()
                        .map(|(i, id)| ProcessInfo {
                            config: serde_json::from_value::<ProcessConfig>(serde_json::json!({
                                "id": id, "command": "qemu", "cid": 10 + i as u32,
                            }))
                            .unwrap(),
                            state: ProcessState {
                                status: ProcessStatus::Running,
                                started: true,
                                pid: Some(1),
                                started_at: None,
                                stopped_at: None,
                            },
                        })
                        .collect();
                    serde_json::to_string(&Response::Data(list)).unwrap()
                } else {
                    serde_json::to_string(&Response::Data(Option::<ProcessInfo>::None)).unwrap()
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body,
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        SupervisorClient::new(&format!("http://{address}"))
    }

    /// A running VM that fails to load at VMM start -- its image is gone, its
    /// manifest is unreadable -- is still a VM. Only a process with no workdir
    /// at all is an orphan to clean up.
    #[tokio::test]
    async fn a_running_vm_that_fails_to_load_is_not_treated_as_an_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            listing_supervisor(&["unloadable", "orphan"]).await,
        );
        let workdir = app.work_dir("unloadable").unwrap();
        fs::create_dir_all(workdir.path()).unwrap();
        fs::write(workdir.manifest_path(), b"{\"id\":").unwrap();

        app.reload_vms().await.unwrap();
        assert!(app.lock().get("unloadable").is_none());
        assert!(
            !app.lock().is_removing("unloadable"),
            "a VM that failed to load must keep running"
        );
        assert!(app.lock().is_removing("orphan"));
    }

    #[tokio::test]
    async fn successful_sweep_clears_the_pending_marker() {
        let netd = netd::testing::FakeNetd::spawn(&["RemoveVm"]);
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(netd.socket(), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let workdir = pending_workdir(&app, "vm-1");
        assert!(app.release_vm_interfaces("vm-1").await);
        assert!(!workdir.network_cleanup_pending());
        assert!(workdir.path().exists());
    }

    /// The marker is the only thing that says netd may hold something. Without
    /// it there is nothing to release and nobody to ask, so a user-mode VM on a
    /// node with no netd never waits on one.
    #[tokio::test]
    async fn a_vm_with_nothing_pending_never_asks_netd() {
        let netd = netd::testing::FakeNetd::spawn(&["RemoveVm"]);
        let app = app_talking_to(netd.socket());
        assert!(app.release_vm_interfaces("vm-1").await);
        assert!(netd.methods().is_empty());
    }

    fn bridge_vm(app: &App, id: &str) -> (VmConfig, Vec<Networking>) {
        let mut manifest = test_manifest(2048);
        manifest.id = id.to_string();
        manifest.networks = vec![NicNetworking {
            mode: NetworkingMode::Bridge,
            bridge: "dstack-br0".to_string(),
            ..NicNetworking::default()
        }];
        let networks = app.runtime_networks(&manifest);
        let vm = VmConfig {
            manifest,
            image: test_tdx_image(true),
            cid: 3,
            gateway_enabled: false,
        };
        (vm, networks)
    }

    #[test]
    fn prepare_work_dir_stores_sealed_and_rejects_both_formats() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let mut request = VmConfiguration {
            compose_file: "{}".into(),
            sealed_env: b"sealed".to_vec(),
            ..Default::default()
        };
        let workdir = app.prepare_work_dir("vm-1", &request).unwrap();
        assert_eq!(fs::read(workdir.sealed_env_path()).unwrap(), b"sealed");
        assert!(!workdir.encrypted_env_path().exists());
        request.encrypted_env = b"legacy".to_vec();
        assert!(app.prepare_work_dir("vm-2", &request).is_err());
        assert!(!app.work_dir("vm-2").unwrap().path().exists());
    }

    // Only the socket boundary is substituted: the guest wrapper, generated RPC
    // decoder, host handler and filesystem/CAS implementation are production code.
    #[rocket::post("/UpdateSealedEnv", data = "<body>")]
    async fn sealed_env_rpc(
        body: Vec<u8>,
        state: &rocket::State<(App, u32)>,
    ) -> (rocket::http::Status, Vec<u8>) {
        use ra_rpc::{CallContext, RemoteEndpoint, RpcCall};
        let handler = crate::host_api_service::HostApiHandler::construct(
            CallContext::builder()
                .state(&state.0)
                .remote_endpoint(RemoteEndpoint::Vsock {
                    cid: state.1,
                    port: 1234,
                })
                .build(),
        )
        .unwrap();
        let (status, body) = handler
            .call("UpdateSealedEnv".into(), body, true, false)
            .await;
        (rocket::http::Status::new(status), body)
    }

    #[tokio::test]
    async fn sealed_env_rpc_keeps_injection_payloads_bound_to_the_transport_vm() {
        use crate::guest_host_api::HostApi;
        use ra_rpc::{CallContext, RemoteEndpoint, RpcCall};

        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        for (id, cid) in [("sender", 3), ("victim", 4)] {
            let (mut vm, _) = bridge_vm(&app, id);
            vm.cid = cid;
            vm.image.info.sealed_env = true;
            app.lock().vms.insert(id.into(), VmState::new(vm));
            let workdir = app.work_dir(id).unwrap();
            fs::create_dir_all(workdir.shared_dir()).unwrap();
            workdir.write_env(&[], id.as_bytes()).unwrap();
            let hash = app.sha256_of_env(id).unwrap();
            app.lock().vms.get_mut(id).unwrap().state.env_update = Some(hash);
        }
        let sender = app.work_dir("sender").unwrap();
        let victim = app.work_dir("victim").unwrap();
        let marker = dir.path().join("injected");
        let outside = dir.path().join("outside");
        fs::write(&outside, b"untouched").unwrap();
        let mut payload = format!(
            "\"}},\"cid\":4,\"id\":\"victim\",\"path\":\"{}\",\"sealed_env\":\"overwritten\"}}\n../../../outside\n{}\n$(touch {}) ; touch {} #\n`touch {}`\n\\u0022\\n\\x00\r\n",
            victim.sealed_env_path().display(), outside.display(),
            marker.display(), marker.display(), marker.display(),
        ).into_bytes();
        payload.extend(0u8..=255);

        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Mutex::new(Some(tx));
        let server = rocket::custom(
            rocket::Config::figment()
                .merge(("address", "127.0.0.1"))
                .merge(("port", 0))
                .merge(("log_level", "off"))
                .merge(("shutdown.ctrlc", false)),
        )
        .manage((app.clone(), 3u32))
        .mount("/", rocket::routes![sealed_env_rpc])
        .attach(rocket::fairing::AdHoc::on_liftoff("port", move |rocket| {
            tx.lock()
                .unwrap()
                .take()
                .unwrap()
                .send(
                    rocket
                        .endpoints()
                        .find_map(|endpoint| endpoint.port())
                        .unwrap(),
                )
                .unwrap();
            Box::pin(async {})
        }))
        .ignite()
        .await
        .unwrap();
        let shutdown = server.shutdown();
        let server = tokio::spawn(server.launch());
        // HostApi skips unsupported platforms; pin dstack so the host it runs on
        // cannot turn this regression into a passing no-op.
        let host = HostApi::new(
            Some(format!("http://127.0.0.1:{}", rx.await.unwrap())),
            None,
        )
        .on_platform(dstack_types::Platform::Dstack);
        host.update_sealed_env(payload.clone()).await.unwrap();
        assert_eq!(fs::read(sender.sealed_env_path()).unwrap(), payload);
        assert!(!sender.encrypted_env_path().exists());
        assert_eq!(fs::read(victim.sealed_env_path()).unwrap(), b"victim");
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        assert!(!marker.exists());
        assert!(app
            .lock()
            .vms
            .get("victim")
            .unwrap()
            .state
            .env_update
            .is_some());
        // A repeated call, as after a lost answer, is answered but stores nothing.
        host.update_sealed_env(b"again".to_vec()).await.unwrap();
        assert_eq!(fs::read(sender.sealed_env_path()).unwrap(), payload);

        // Even top-level forged JSON fields cannot select a VM or revive the CAS.
        let forged = serde_json::to_vec(&serde_json::json!({
            "sealed_env": hex::encode(&payload), "cid": 4, "id": "victim",
            "path": victim.sealed_env_path(), "env_update": true,
        }))
        .unwrap();
        for cid in [3, 999] {
            let handler = crate::host_api_service::HostApiHandler::construct(
                CallContext::builder()
                    .state(&app)
                    .remote_endpoint(RemoteEndpoint::Vsock { cid, port: 1234 })
                    .build(),
            )
            .unwrap();
            let (status, body) = handler
                .call("UpdateSealedEnv".into(), forged.clone(), true, false)
                .await;
            if cid == 3 {
                assert_eq!(status, 200);
            } else {
                assert_eq!(status, 400);
                assert!(String::from_utf8(body).unwrap().contains("VM not found"));
            }
        }
        assert!(crate::host_api_service::HostApiHandler::construct(
            CallContext::builder().state(&app).build()
        )
        .is_err());

        // An owner change after the boot snapshot wins over the guest payload.
        let hash = app.sha256_of_env("sender").unwrap();
        app.lock().vms.get_mut("sender").unwrap().state.env_update = Some(hash);
        sender.write_env(&[], b"owner update").unwrap();
        host.update_sealed_env(payload).await.unwrap();
        assert_eq!(fs::read(sender.sealed_env_path()).unwrap(), b"owner update");
        assert_eq!(fs::read(victim.sealed_env_path()).unwrap(), b"victim");
        assert_eq!(fs::read(outside).unwrap(), b"untouched");
        assert!(!marker.exists());
        shutdown.notify();
        server.await.unwrap().unwrap();
    }

    #[test]
    fn guest_instance_info_report_is_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let (vm, _) = bridge_vm(&app, "vm-1");
        let cid = vm.cid;
        app.lock().vms.insert("vm-1".into(), VmState::new(vm));
        let workdir = app.work_dir("vm-1").unwrap();
        fs::create_dir_all(workdir.shared_dir()).unwrap();
        let report = json!({"app_id": "44".repeat(20)}).to_string();
        app.vm_event_report(cid, "instance.info", report).unwrap();
        for field in ["snp_sealing", "tdx_sealing"] {
            let sealing = json!({ field: {"version": 1} }).to_string();
            assert!(app.vm_event_report(cid, "instance.info", sealing).is_err());
        }
        assert!(!workdir.instance_info_path().exists());
    }

    #[tokio::test]
    async fn sealed_env_cas_binds_both_files_and_serializes_owner_updates() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let (vm, _) = bridge_vm(&app, "vm-1");
        let cid = vm.cid;
        app.lock().vms.insert("vm-1".into(), VmState::new(vm));
        let workdir = app.work_dir("vm-1").unwrap();
        fs::create_dir_all(workdir.shared_dir()).unwrap();
        let boot = || {
            let hash = app.sha256_of_env("vm-1").unwrap();
            app.lock().vms.get_mut("vm-1").unwrap().state.env_update = Some(hash);
        };
        let window_open = || app.lock().vms["vm-1"].state.env_update.is_some();
        // Every answer closes the window, whether or not the env is stored.
        let update = |env: &[u8]| app.update_sealed_env(cid, env.to_vec());
        update(b"new").await.unwrap();
        assert!(!workdir.sealed_env_path().exists());
        workdir.write_env(b"legacy", &[]).unwrap();
        boot();
        update(b"sealed").await.unwrap();
        assert!(!window_open());
        assert_eq!(fs::read(workdir.encrypted_env_path()).unwrap(), b"legacy");
        assert!(!workdir.sealed_env_path().exists());
        Arc::get_mut(&mut app.lock().vms.get_mut("vm-1").unwrap().config)
            .unwrap()
            .image
            .info
            .sealed_env = true;
        boot();
        update(b"sealed").await.unwrap();
        assert!(!window_open());
        assert!(!workdir.encrypted_env_path().exists());
        assert_eq!(fs::read(workdir.sealed_env_path()).unwrap(), b"sealed");
        update(b"again").await.unwrap();
        assert_eq!(fs::read(workdir.sealed_env_path()).unwrap(), b"sealed");

        for name in [ENCRYPTED_ENV, SEALED_ENV] {
            let path = workdir.shared_dir().join(name);
            let _ = fs::remove_file(&path);
            boot();
            fs::write(&path, []).unwrap();
            update(b"stale").await.unwrap();
            assert!(!window_open());
            assert_eq!(fs::read(&path).unwrap(), b"");
        }

        boot();
        let held = app.launch_lock("vm-1").await;
        let guest = update(b"stale");
        tokio::pin!(guest);
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut guest)
            .await
            .is_err());
        workdir.write_env(b"owner", &[]).unwrap();
        drop(held);
        guest.await.unwrap();
        assert_eq!(fs::read(workdir.encrypted_env_path()).unwrap(), b"owner");
        assert!(!workdir.sealed_env_path().exists());

        // An empty update closes the window too.
        boot();
        update(b"").await.unwrap();
        assert!(!window_open());
        update(b"again").await.unwrap();
        assert_eq!(fs::read(workdir.encrypted_env_path()).unwrap(), b"owner");
        // An application-stage progress report still closes it.
        boot();
        app.vm_event_report(cid, "boot.progress", "init-script".into())
            .unwrap();
        assert!(!window_open());
        update(b"late").await.unwrap();
        assert!(!workdir.sealed_env_path().exists());
        // A VM the host does not know gets an error.
        assert!(app.update_sealed_env(cid + 1000, Vec::new()).await.is_err());
    }

    /// A guest powering itself off clears `started` so it is not restarted, but
    /// only once no launch is in flight, and not over a start that landed after
    /// the report or for a VM being removed.
    #[tokio::test]
    async fn a_guest_power_off_does_not_override_a_later_start() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let (vm, _) = bridge_vm(&app, "vm-1");
        let cid = vm.cid;
        app.lock().vms.insert("vm-1".into(), VmState::new(vm));
        let workdir = app.work_dir("vm-1").unwrap();
        fs::create_dir_all(workdir.path()).unwrap();
        let power_off = || {
            app.vm_event_report(cid, "shutdown.progress", "powering off".into())
                .unwrap()
        };
        // Queued behind the lock and run once it is free (tokio's mutex is FIFO).
        let settle = || async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(app.launch_lock("vm-1").await);
        };

        workdir.set_started(true).unwrap();
        power_off();
        settle().await;
        assert!(!workdir.started().unwrap());

        workdir.set_started(true).unwrap();
        let held = app.launch_lock("vm-1").await;
        power_off();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(workdir.started().unwrap(), "the write waits for the launch");
        app.lock().get_mut("vm-1").unwrap().state.start(true);
        drop(held);
        settle().await;
        assert!(workdir.started().unwrap(), "the later start wins");

        assert!(app.lock().start_removing("vm-1"));
        power_off();
        settle().await;
        assert!(workdir.started().unwrap());
    }

    /// A launch that never reached a netd built nothing, so it must not leave
    /// a marker that makes every later stop and removal wait for one. What
    /// an earlier boot may still hold keeps its marker.
    #[tokio::test]
    async fn a_launch_that_never_reached_netd_leaves_nothing_pending() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(&dir.path().join("absent-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let (vm, mut networks) = bridge_vm(&app, "vm-1");
        let workdir = app.work_dir("vm-1").unwrap();
        std::fs::create_dir_all(workdir.path()).unwrap();

        let error = app
            .prepare_netd_networks(&vm, &mut networks)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("run dstack-vmm netd"),
            "{error:#}"
        );
        assert!(!workdir.network_cleanup_pending());

        workdir.mark_network_cleanup_pending().unwrap();
        app.prepare_netd_networks(&vm, &mut networks)
            .await
            .unwrap_err();
        assert!(
            workdir.network_cleanup_pending(),
            "an unreleased earlier boot is still pending"
        );
    }

    /// A netd that answered, even with a refusal, may have built something:
    /// the marker stays.
    #[tokio::test]
    async fn a_launch_netd_refused_stays_pending() {
        let netd = netd::testing::FakeNetd::spawn(&[]);
        let app = app_talking_to(netd.socket());
        let (vm, mut networks) = bridge_vm(&app, "vm-1");
        let workdir = app.work_dir("vm-1").unwrap();
        std::fs::create_dir_all(workdir.path()).unwrap();
        app.prepare_netd_networks(&vm, &mut networks)
            .await
            .unwrap_err();
        assert!(workdir.network_cleanup_pending());
        assert_eq!(netd.methods(), vec!["PrepareBridge", "RemoveInterface"]);
    }

    /// Regression: an immediately rejected network preparation must surface
    /// the complete StartVm error chain in the existing boot diagnostics.
    #[tokio::test]
    async fn failed_start_reports_the_netd_error_chain_in_boot_error() {
        let dir = tempfile::tempdir().unwrap();
        let netd = netd::testing::FakeNetd::spawn(&["RemoveInterface"]);
        let (supervisor, server) = stopped_supervisor().await;
        let mut config = test_config(netd.socket(), dir.path());
        config.image.path = dir.path().join("images");
        config.cvm.qemu_version = Some("10.1.0".into());
        let image = config.image.path.join("dstack-test");
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("kernel"), b"kernel").unwrap();
        fs::write(image.join("initrd"), b"initrd").unwrap();
        fs::write(
            image.join("metadata.json"),
            serde_json::to_vec(&json!({
                "kernel": "kernel", "initrd": "initrd", "hda": null,
                "rootfs": null, "bios": null, "cmdline": null,
                "version": "0.5.7", "shared_ro": true,
            }))
            .unwrap(),
        )
        .unwrap();
        let app = App::new(config, supervisor);
        let (mut vm, _) = bridge_vm(&app, "vm-1");
        vm.manifest.no_tee = true;
        vm.manifest.networks[0].queues = Some(2);
        let workdir = app.work_dir("vm-1").unwrap();
        fs::create_dir_all(workdir.shared_dir()).unwrap();
        workdir.put_manifest(&vm.manifest).unwrap();
        fs::write(workdir.app_compose_path(), r#"{"manifest_version":2,"name":"test","runner":"docker-compose","docker_compose_file":"services: {}","gateway_enabled":false,"storage_fs":"zfs"}"#).unwrap();
        app.lock().add(VmState::new(vm));

        let error = app.start_vm("vm-1").await.unwrap_err();
        let chain = format!("{error:#}");
        assert!(
            chain.contains("failed to prepare netd-managed networking"),
            "{chain}"
        );
        assert!(chain.contains("fake netd refuses PrepareBridge"), "{chain}");
        let info = app.vm_info("vm-1").await.unwrap().unwrap();
        assert!(
            info.boot_error
                .contains("failed to prepare netd-managed networking"),
            "boot_error lost preparation context: {:?}",
            info.boot_error
        );
        assert!(
            info.boot_error.contains("fake netd refuses PrepareBridge"),
            "boot_error lost netd reason: {:?}",
            info.boot_error
        );
        assert!(
            info.boot_error.contains("netd PrepareBridge on"),
            "{}",
            info.boot_error
        );
        assert!(
            info.boot_error
                .contains(&netd.socket().display().to_string()),
            "{}",
            info.boot_error
        );
        assert!(
            !info.boot_error.contains("queue pairs"),
            "{}",
            info.boot_error
        );
        assert_eq!(info.boot_progress, "failed");
        assert_eq!(netd.methods(), ["PrepareBridge", "RemoveInterface"]);
        server.abort();
    }

    /// A netd outage must not become a fleet that cannot be stopped.
    #[tokio::test]
    async fn a_stop_survives_a_netd_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(Path::new("/nonexistent/dstack-netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let workdir = pending_workdir(&app, "vm-1");
        // Returns rather than propagating, and keeps the marker for a retry.
        assert!(!app.release_vm_interfaces("vm-1").await);
        assert!(workdir.network_cleanup_pending());
    }

    /// A removal deletes the workdir, and the workdir is the only thing left
    /// that says to retry. So the release has to say whether it landed: an
    /// answer means netd holds nothing, and anything else -- a refusal, or a
    /// netd that is not there to ask -- means it may still.
    #[tokio::test]
    async fn a_release_says_whether_netd_still_holds_anything() {
        for (handles, released) in [(&["RemoveVm"][..], true), (&[][..], false)] {
            let netd = netd::testing::FakeNetd::spawn(handles);
            let app = app_talking_to(netd.socket());
            let workdir = pending_workdir(&app, "vm-1");
            assert_eq!(app.release_vm_interfaces("vm-1").await, released);
            assert_eq!(workdir.network_cleanup_pending(), !released);
        }
    }

    /// One request, no question in front of it. A probe on the hot path is a
    /// second round trip whose failure mode is silence: a netd too slow to
    /// answer it reads as an absent one, and an absent netd's release is
    /// skipped.
    #[tokio::test]
    async fn a_release_asks_netd_to_sweep_without_a_question_first() {
        let netd = netd::testing::FakeNetd::spawn(&["RemoveVm"]);
        let app = app_talking_to(netd.socket());
        pending_workdir(&app, "vm-1");
        app.release_vm_interfaces("vm-1").await;

        assert_eq!(netd.methods(), vec!["RemoveVm"]);
        let sweep = &netd.seen()[0];
        assert_eq!(sweep["vm_id"], "vm-1");
        assert_eq!(sweep["instance_id"], "test-instance");
        // A sweep names no NIC: reaching the indices the caller can no longer
        // name is the entire point.
        assert!(sweep.get("nic_index").is_none());
    }

    /// A stop whose release failed leaves the marker with nothing scheduled to
    /// act on it. Reconciliation releases it once netd answers, and leaves a
    /// VM that is being removed to its removal.
    #[tokio::test]
    async fn reconciliation_releases_what_a_stopped_vm_still_holds() {
        let (supervisor, server) = stopped_supervisor().await;
        let netd = netd::testing::FakeNetd::spawn(&["RemoveVm"]);
        let app = App::new(
            test_config(netd.socket(), netd.socket().parent().unwrap()),
            supervisor,
        );
        let workdir = pending_workdir(&app, "vm-1");

        assert!(app.lock().start_removing("vm-1"));
        app.reconcile_vm_network_cleanup("vm-1").await;
        assert!(
            netd.methods().is_empty(),
            "a removal owns this VM's release"
        );
        drop(RemovalMark::new(app.clone(), "vm-1"));

        app.reconcile_vm_network_cleanup("vm-1").await;
        assert_eq!(netd.methods(), vec!["RemoveVm"]);
        assert!(!workdir.network_cleanup_pending());

        // Nothing pending: nothing to ask.
        app.reconcile_vm_network_cleanup("vm-1").await;
        assert_eq!(netd.methods(), vec!["RemoveVm"]);
        server.abort();
    }

    /// The orphan cleanup runs for an ID that never loaded, so a guard living
    /// in the VM entry is not there when it holds the launch lock across the
    /// whole teardown. Without the mark, `StartVm` on that ID waits the
    /// teardown out with no error and no log.
    #[tokio::test]
    async fn a_removal_with_no_vm_entry_still_turns_operations_away() {
        let app = test_app();
        assert!(app.refuse_if_removing("orphan").is_ok());
        assert!(app.lock().start_removing("orphan"));
        assert!(
            app.refuse_if_removing("orphan").is_err(),
            "an orphan being removed is still a VM being removed"
        );
        // And the same removal cannot be started twice.
        assert!(!app.lock().start_removing("orphan"));
    }

    /// An ordinary early error clears the in-memory mark so the caller can
    /// retry rather than leaving a VM permanently inaccessible.
    #[tokio::test]
    async fn a_removal_that_gives_up_early_does_not_leave_the_vm_marked() {
        let app = test_app();
        {
            let _mark = RemovalMark::new(app.clone(), "vm-1");
            assert!(app.lock().start_removing("vm-1"));
            assert!(app.refuse_if_removing("vm-1").is_err());
        }
        assert!(
            app.refuse_if_removing("vm-1").is_ok(),
            "the mark is cleared however the removal ends"
        );
    }

    /// A supervisor whose one process is running until it has been stopped and
    /// then asked about `exit_after` more times -- a killed QEMU that takes a
    /// while to go. Counts the `info` requests that still saw it running.
    async fn exiting_supervisor(
        exit_after: usize,
    ) -> (SupervisorClient, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use supervisor_client::supervisor::{
            ProcessConfig, ProcessInfo, ProcessState, ProcessStatus, Response,
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen_running = Arc::new(AtomicUsize::new(0));
        let counter = seen_running.clone();
        tokio::spawn(async move {
            let stopped = AtomicBool::new(false);
            let mut polls_after_stop = 0;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                reader.read_line(&mut request_line).await.unwrap();
                let mut header = String::new();
                loop {
                    header.clear();
                    assert!(reader.read_line(&mut header).await.unwrap() > 0);
                    if header == "\r\n" {
                        break;
                    }
                }
                let body = if request_line.contains("/stop/") {
                    stopped.store(true, Ordering::SeqCst);
                    serde_json::to_string(&Response::Data(())).unwrap()
                } else {
                    let is_stopped = stopped.load(Ordering::SeqCst);
                    if is_stopped {
                        polls_after_stop += 1;
                    }
                    let running = !is_stopped || polls_after_stop <= exit_after;
                    if running {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    let info = ProcessInfo {
                        config: serde_json::from_value::<ProcessConfig>(
                            serde_json::json!({ "id": "vm-1", "command": "qemu" }),
                        )
                        .unwrap(),
                        state: ProcessState {
                            status: if running {
                                ProcessStatus::Running
                            } else {
                                ProcessStatus::Stopped
                            },
                            started: !is_stopped,
                            pid: running.then_some(1),
                            started_at: None,
                            stopped_at: None,
                        },
                    };
                    serde_json::to_string(&Response::Data(Some(info))).unwrap()
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body,
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        (
            SupervisorClient::new(&format!("http://{address}")),
            seen_running,
        )
    }

    /// The supervisor only signals QEMU, so a stop returns while it is still
    /// up. A start landing in that window used to launch nothing and leave the
    /// VM down until the auto-restart check; it must wait for the exit and
    /// then launch.
    #[tokio::test]
    async fn a_start_waits_for_a_vm_that_is_still_stopping() {
        let dir = tempfile::tempdir().unwrap();
        let (supervisor, seen_running) = exiting_supervisor(3).await;
        let app = App::new(
            test_config(Path::new("/nonexistent/netd.sock"), dir.path()),
            supervisor.clone(),
        );
        std::fs::create_dir_all(app.work_dir("vm-1").unwrap().path()).unwrap();
        supervisor.stop("vm-1").await.unwrap();

        // The work dir holds no VM, so the launch itself fails once reached.
        let error = app.start_vm("vm-1").await.unwrap_err();
        assert!(
            format!("{error:#}").contains("manifest"),
            "the start must go on to launch: {error:#}"
        );
        assert_eq!(
            seen_running.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "the start must keep asking until QEMU is gone"
        );
    }

    /// An app whose `vm-1` has a workdir and image complete enough to load and
    /// to pass the start's config sync.
    fn loadable_vm(supervisor: SupervisorClient) -> (tempfile::TempDir, App, VmConfig) {
        let dir = tempfile::tempdir().unwrap();
        let image_dir = dir.path().join("images/dstack-test");
        fs::create_dir_all(&image_dir).unwrap();
        for file in ["kernel", "initrd", "rootfs", "ovmf.fd"] {
            fs::write(image_dir.join(file), file).unwrap();
        }
        fs::write(
            image_dir.join("metadata.json"),
            r#"{"cmdline":"","kernel":"kernel","initrd":"initrd","rootfs":"rootfs","bios":"ovmf.fd","version":"0.5.11"}"#,
        )
        .unwrap();
        let mut config = test_config(Path::new("/nonexistent/netd.sock"), &dir.path().join("run"));
        config.image.path = dir.path().join("images");
        config.cvm.qemu_version = Some("9.2.1".into());
        let app = App::new(config, supervisor);
        let (vm, _) = bridge_vm(&app, "vm-1");
        app.work_dir("vm-1")
            .unwrap()
            .put_manifest(&vm.manifest)
            .unwrap();
        let request = VmConfiguration {
            compose_file: r#"{"manifest_version":2,"name":"test","runner":"none"}"#.into(),
            ..Default::default()
        };
        app.prepare_work_dir("vm-1", &request).unwrap();
        (dir, app, vm)
    }

    /// `create_vm` accepts an image whose metadata has no version by the one in
    /// its folder name, so the launch must not refuse it.
    #[test]
    fn a_launch_takes_a_missing_image_version_from_the_folder_name() {
        let (dir, app, mut vm) = loadable_vm(SupervisorClient::new("http://127.0.0.1:0"));
        let images = dir.path().join("images");
        fs::rename(images.join("dstack-test"), images.join("dstack-0.5.11")).unwrap();
        fs::write(
            images.join("dstack-0.5.11/metadata.json"),
            r#"{"cmdline":"","kernel":"kernel","initrd":"initrd","rootfs":"rootfs","bios":"ovmf.fd"}"#,
        )
        .unwrap();
        let image = Image::load(images.join("dstack-0.5.11")).unwrap();
        image.info.ensure_accepts_new_seed().unwrap();
        vm.manifest.image = "dstack-0.5.11".into();
        let workdir = app.work_dir("vm-1").unwrap();
        workdir.put_manifest(&vm.manifest).unwrap();
        app.sync_dynamic_config("vm-1", None).unwrap();
        assert_eq!(workdir.instance_info().unwrap().instance_id_seed.len(), 20);
    }

    /// Loading reads `started` off disk and only then queues a start behind
    /// the launch lock. A stop acknowledged in between must stick, as it does
    /// for the automatic restart.
    #[tokio::test]
    async fn an_auto_start_on_load_does_not_outlive_the_stop_it_raced() {
        let (_dir, app, _) = loadable_vm(exiting_supervisor(0).await.0);
        let workdir = app.work_dir("vm-1").unwrap();
        workdir.set_started(true).unwrap();

        let held = app.launch_lock("vm-1").await;
        let load = tokio::spawn({
            let app = app.clone();
            let path = workdir.path().to_path_buf();
            async move { app.load_vm(path, &Default::default(), true).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        workdir.set_started(false).unwrap();
        drop(held);
        load.await.unwrap().unwrap();
        assert!(app.lock().get("vm-1").is_some());
        assert!(!workdir.started().unwrap(), "the stop must stick");
    }

    /// A start that finds the VM already running -- a double click, or the
    /// automatic restart racing an explicit start -- must not close the sealed
    /// env window of the boot that start just launched.
    #[tokio::test]
    async fn a_start_on_a_running_vm_keeps_its_env_window() {
        let (_dir, app, vm) = loadable_vm(exiting_supervisor(0).await.0);
        app.lock().vms.insert("vm-1".into(), VmState::new(vm));
        app.lock().vms.get_mut("vm-1").unwrap().state.env_update = Some([1; 32]);

        app.start_vm("vm-1").await.unwrap();
        assert_eq!(
            app.lock().vms["vm-1"].state.env_update,
            Some([1; 32]),
            "the running boot's window is left as it was"
        );
    }

    /// A restart decided before a stop must not outlive it. The restart task
    /// reads the started flag off disk and only then queues a launch, which
    /// waits for the lock the stop is holding; without a re-read under that
    /// lock the launch resurrects a VM the operator was told was stopped.
    #[tokio::test]
    async fn an_automatic_restart_does_not_outlive_the_stop_it_raced() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(Path::new("/nonexistent/netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let work_dir = app.work_dir("vm-1").unwrap();
        std::fs::create_dir_all(work_dir.path()).unwrap();

        work_dir.set_started(false).unwrap();
        app.start_vm_with_restart_policy("vm-1", false)
            .await
            .expect("an automatic restart of a stopped VM does nothing");

        // The flag is the whole difference: with it set, the same call goes on
        // to do the work, and fails here for want of a VM to launch.
        work_dir.set_started(true).unwrap();
        assert!(app
            .start_vm_with_restart_policy("vm-1", false)
            .await
            .is_err());

        // An explicit start sets the flag itself and has nothing to re-read,
        // so it is never turned away by one.
        work_dir.set_started(false).unwrap();
        assert!(app.start_vm("vm-1").await.is_err());
    }

    /// A stop waiting for the launch lock while a removal is marked must not
    /// go on to stop and tear down what the removal is already handling.
    #[tokio::test]
    async fn a_stop_queued_behind_a_removal_is_turned_away() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            test_config(Path::new("/nonexistent/netd.sock"), dir.path()),
            SupervisorClient::new("http://127.0.0.1:0"),
        );
        let work_dir = app.work_dir("vm-1").unwrap();
        std::fs::create_dir_all(work_dir.path()).unwrap();
        work_dir.set_started(true).unwrap();

        let held = app.launch_lock("vm-1").await;
        let stop = tokio::spawn({
            let app = app.clone();
            async move { app.stop_vm("vm-1").await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(app.lock().start_removing("vm-1"));
        drop(held);
        let error = stop.await.unwrap().unwrap_err();
        assert!(format!("{error:#}").contains("being removed"), "{error:#}");
        assert!(work_dir.started().unwrap());
    }

    /// The window a launch spends between reading "not running" and actually
    /// starting QEMU is long -- a GPU reset, a netd conversation -- and the
    /// sweep inside it deletes interfaces by deriving their names. Two entrants
    /// in that window meant the loser deleting the winner's live TAPs.
    #[tokio::test]
    async fn one_vm_launches_at_a_time_and_the_lock_map_stays_small() {
        let app = test_app();
        let held = app.launch_lock("vm-1").await;

        // A different VM is never blocked by it: a slow start must not stall
        // every other launch on the node.
        let other = tokio::time::timeout(Duration::from_millis(50), app.launch_lock("vm-2")).await;
        assert!(other.is_ok(), "an unrelated VM must not wait");

        // The same VM is.
        let same = tokio::time::timeout(Duration::from_millis(50), app.launch_lock("vm-1")).await;
        assert!(same.is_err(), "a second entrant must wait for the first");

        drop(held);
        drop(other);
        tokio::time::timeout(Duration::from_millis(50), app.launch_lock("vm-1"))
            .await
            .expect("the lock is released");

        // Nothing is in flight now, so the map holds nothing either.
        assert!(app.launch_locks.lock().unwrap().len() <= 1);
        let _ = app.launch_lock("vm-3").await;
        assert!(app.launch_locks.lock().unwrap().len() <= 2);
    }

    /// A supervisor that takes `delay` to answer a deploy and reports the VM
    /// running once one has landed. Counts the deploys it was asked for.
    async fn slow_deploy_supervisor(
        delay: Duration,
    ) -> (SupervisorClient, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use supervisor_client::supervisor::{
            ProcessConfig, ProcessInfo, ProcessState, ProcessStatus, Response,
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requested = Arc::new(AtomicUsize::new(0));
        let deployed = Arc::new(AtomicUsize::new(0));
        let counter = requested.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (requested, deployed) = (counter.clone(), deployed.clone());
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut request_line = String::new();
                    reader.read_line(&mut request_line).await.unwrap();
                    let mut length = 0;
                    let mut header = String::new();
                    loop {
                        header.clear();
                        assert!(reader.read_line(&mut header).await.unwrap() > 0);
                        if header == "\r\n" {
                            break;
                        }
                        if let Some(value) =
                            header.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).await.unwrap();
                    let body = if request_line.contains("/deploy") {
                        requested.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(delay).await;
                        deployed.fetch_add(1, Ordering::SeqCst);
                        serde_json::to_string(&Response::Data(())).unwrap()
                    } else if deployed.load(Ordering::SeqCst) > 0 {
                        let info = ProcessInfo {
                            config: serde_json::from_value::<ProcessConfig>(
                                serde_json::json!({ "id": "vm-1", "command": "qemu" }),
                            )
                            .unwrap(),
                            state: ProcessState {
                                status: ProcessStatus::Running,
                                started: true,
                                pid: Some(1),
                                started_at: None,
                                stopped_at: None,
                            },
                        };
                        serde_json::to_string(&Response::Data(Some(info))).unwrap()
                    } else {
                        serde_json::to_string(&Response::Data(Option::<ProcessInfo>::None)).unwrap()
                    };
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body,
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                });
            }
        });
        (
            SupervisorClient::new(&format!("http://{address}")),
            requested,
        )
    }

    /// A start whose caller goes away mid-deploy -- a client that gave up --
    /// still finishes its launch before anything else may enter, so a second
    /// start finds the VM running instead of deploying it again.
    #[tokio::test]
    async fn a_dropped_start_still_finishes_its_launch() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let image_dir = dir.path().join("images/dstack-test");
        fs::create_dir_all(&image_dir).unwrap();
        for file in ["kernel", "initrd", "rootfs.verity", "ovmf.fd"] {
            fs::write(image_dir.join(file), file).unwrap();
        }
        fs::write(
            image_dir.join("metadata.json"),
            r#"{"cmdline":"","kernel":"kernel","initrd":"initrd","rootfs":"rootfs.verity","bios":"ovmf.fd","version":"0.5.11"}"#,
        )
        .unwrap();
        let mut config = test_config(Path::new("/nonexistent/netd.sock"), &dir.path().join("run"));
        config.image.path = dir.path().join("images");
        config.cvm.qemu_version = Some("9.2.1".into());
        let (supervisor, deploys) = slow_deploy_supervisor(Duration::from_millis(300)).await;
        let app = App::new(config, supervisor);
        let mut manifest = test_manifest(2048);
        manifest.id = "vm-1".into();
        let workdir = app.work_dir("vm-1").unwrap();
        workdir.put_manifest(&manifest).unwrap();
        // An existing data disk, so the launch does not need qemu-img.
        fs::write(workdir.hda_path(), b"").unwrap();
        let request = VmConfiguration {
            compose_file: r#"{"manifest_version":2,"name":"test","runner":"none"}"#.into(),
            ..Default::default()
        };
        app.prepare_work_dir("vm-1", &request).unwrap();
        app.load_vm(workdir.path(), &Default::default(), false)
            .await
            .unwrap();

        let mut first = tokio::spawn({
            let app = app.clone();
            async move { app.start_vm("vm-1").await }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while deploys.load(Ordering::SeqCst) == 0 {
                tokio::select! {
                    result = &mut first => panic!("the first start ended before deploying: {result:?}"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("the first start reaches deploy");
        first.abort();

        app.start_vm("vm-1").await.unwrap();
        assert_eq!(deploys.load(Ordering::SeqCst), 1, "one QEMU, not two");
    }

    #[test]
    fn accepts_server_generated_ids() {
        validate_vm_id(&uuid::Uuid::new_v4().to_string()).unwrap();
        validate_vm_id("3f2504e0-4f89-41d3-9a0c-0305e82c3301").unwrap();
        validate_vm_id("vm_1-A").unwrap();
    }

    #[test]
    fn rejects_ids_that_would_escape_run_path() {
        for id in [
            "",
            "..",
            "../../etc",
            "/etc/passwd",
            "a/b",
            "a\\b",
            "vm id",
            ".",
            "\0",
            "café",
        ] {
            assert!(validate_vm_id(id).is_err(), "should reject {id:?}");
        }
        assert!(validate_vm_id(&"a".repeat(65)).is_err());
    }

    use crate::config::{
        load_config_figment, CvmPlatform, NetworkingMode, TdxAttestationVariantConfig,
    };
    use dstack_types::{
        TdxImageMeasurement, TdxMrtdCandidates, TdxOsImageMeasurement,
        TdxOsImageMeasurementDocument, TdxTdvfMeasurement,
    };
    use rocket::figment::Figment;
    use std::time::UNIX_EPOCH;

    fn reserve(running: &[(&str, u32)], in_memory: &[(&str, u32)]) -> Vec<(u32, String)> {
        let running: HashMap<String, u32> = running
            .iter()
            .map(|(id, cid)| (id.to_string(), *cid))
            .collect();
        cids_to_reserve(
            &running,
            in_memory.iter().map(|(id, cid)| (id.to_string(), *cid)),
        )
        .into_iter()
        .collect()
    }

    #[test]
    fn stopped_vms_keep_their_cid_reserved_across_a_reload() {
        // "running" comes from the supervisor, so a stopped VM appears only in
        // memory. Reserving just the running set would free 1001 and let the
        // next allocate() hand it to a new VM.
        let reserved = reserve(
            &[("running-vm", 1000)],
            &[("running-vm", 1000), ("stopped-vm", 1001)],
        );
        assert_eq!(
            reserved,
            vec![
                (1000, "running-vm".to_string()),
                (1001, "stopped-vm".to_string()),
            ]
        );
    }

    #[test]
    fn a_vm_both_running_and_in_memory_is_reserved_once() {
        let reserved = reserve(&[("vm-a", 1000)], &[("vm-a", 1000)]);
        assert_eq!(reserved, vec![(1000, "vm-a".to_string())]);
    }

    #[test]
    fn running_state_wins_when_memory_disagrees_about_the_owner() {
        // The supervisor knows who actually holds the CID right now.
        let reserved = reserve(&[("live-owner", 1000)], &[("stale-owner", 1000)]);
        assert_eq!(reserved, vec![(1000, "live-owner".to_string())]);
    }

    #[test]
    fn nothing_is_reserved_when_no_vm_holds_a_cid() {
        assert!(reserve(&[], &[]).is_empty());
    }

    fn hex_of(byte: u8, len: usize) -> String {
        hex::encode(vec![byte; len])
    }
    fn restart_config() -> crate::config::AutoRestartConfig {
        crate::config::AutoRestartConfig {
            enabled: true,
            interval: 1,
            max_retries: 3,
            initial_backoff: 2,
            max_backoff: 5,
            reset_window: 10,
        }
    }

    #[test]
    fn serial_log_is_rotatable_only_when_the_annotation_confirms_it() {
        // A VM launched by the current binary.
        let current = serde_json::to_string(&ProcessAnnotation {
            kind: "cvm".into(),
            live_for: None,
            serial_logappend: true,
        })
        .unwrap();
        assert!(serial_log_is_rotatable(&current));

        // A VM inherited from a VMM that predates the option: its QEMU holds
        // the log without O_APPEND, so truncating it would punch a sparse hole
        // and the file would spring straight back over the cap.
        assert!(!serial_log_is_rotatable(r#"{"kind":"cvm"}"#));
        assert!(!serial_log_is_rotatable(
            r#"{"kind":"cvm","live_for":null}"#
        ));

        // Anything we cannot read must answer conservatively.
        assert!(!serial_log_is_rotatable(""));
        assert!(!serial_log_is_rotatable("not json"));
        assert!(!serial_log_is_rotatable(r#"{"serial_logappend":"yes"}"#));
    }

    #[test]
    fn cvm_annotation_marks_the_serial_log_rotatable() {
        // The flag must survive the round trip the supervisor performs, and
        // must not disturb how existing consumers classify the process.
        let note = serde_json::to_string(&ProcessAnnotation {
            kind: "cvm".into(),
            live_for: None,
            serial_logappend: true,
        })
        .unwrap();
        let parsed: ProcessAnnotation = serde_json::from_str(&note).unwrap();
        assert!(parsed.serial_logappend);
        assert!(parsed.is_cvm());
    }

    #[test]
    fn rotatable_logs_always_include_supervisor_written_logs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let workdir = VmWorkDir::new(temp.path());

        // A VM inherited from an older VMM: QEMU holds serial.log without
        // O_APPEND, so rotating it would punch a sparse hole. stdout and stderr
        // are the supervisor's, always opened with append(true), so they stay
        // eligible and keep their cap across a VMM upgrade.
        let inherited = rotatable_logs(&workdir, false);
        assert_eq!(
            inherited,
            vec![workdir.stdout_file(), workdir.stderr_file()]
        );

        let launched = rotatable_logs(&workdir, true);
        assert_eq!(
            launched,
            vec![
                workdir.stdout_file(),
                workdir.stderr_file(),
                workdir.serial_file()
            ]
        );
        Ok(())
    }

    #[test]
    fn log_retention_defaults() -> Result<()> {
        // These come from the shipped vmm.toml, not from serde defaults, so
        // this also pins that the values there parse into what they read as.
        let config = test_tdx_config()?;
        assert_eq!(config.cvm.log.max_bytes, 4 * 1024 * 1024);
        assert_eq!(config.cvm.log.max_backups, 3);
        assert_eq!(config.cvm.log.check_interval_secs, 5);
        Ok(())
    }

    #[test]
    fn auto_restart_policy_backs_off_caps_and_exhausts_once() {
        let config = restart_config();
        let start = std::time::Instant::now();
        let mut state = AutoRestartState::default();
        assert_eq!(
            state.observe_exited(start, &config),
            AutoRestartDecision::Scheduled { delay_secs: 2 }
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(1), &config),
            AutoRestartDecision::Wait
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(2), &config),
            AutoRestartDecision::Restart {
                attempt: 1,
                next_delay_secs: 4
            }
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(6), &config),
            AutoRestartDecision::Restart {
                attempt: 2,
                next_delay_secs: 5
            }
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(11), &config),
            AutoRestartDecision::Restart {
                attempt: 3,
                next_delay_secs: 5
            }
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(12), &config),
            AutoRestartDecision::Exhausted { attempts: 3 }
        );
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(20), &config),
            AutoRestartDecision::Wait
        );
    }

    #[test]
    fn auto_restart_policy_resets_only_after_healthy_window() {
        let config = restart_config();
        let start = std::time::Instant::now();
        let mut state = AutoRestartState::default();
        state.observe_exited(start, &config);
        state.observe_exited(start + std::time::Duration::from_secs(2), &config);
        assert!(!state.observe_running(start + std::time::Duration::from_secs(3), 10));
        assert!(!state.observe_running(start + std::time::Duration::from_secs(12), 10));
        assert!(state.observe_running(start + std::time::Duration::from_secs(13), 10));
        assert_eq!(state.attempts, 0);
        assert_eq!(
            state.observe_exited(start + std::time::Duration::from_secs(14), &config),
            AutoRestartDecision::Scheduled { delay_secs: 2 }
        );
    }

    #[test]
    fn simulator_config_is_written_separately_with_measurement_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let config = dstack_types::TeeSimulatorConfig {
            platform: dstack_types::TeeVariant::DstackAmdSevSnp,
            mock_attestation_seed: Some("11".repeat(32)),
            collateral_base_url: Some("http://127.0.0.1:18088".into()),
            ..Default::default()
        };
        let mr_config = r#"{"version":3}"#;
        let vm_config = format!(
            r#"{{"image":"dev","aws_pcr_replay":{{"version":1,"events":[],"pcr4":"{zero}","pcr7":"{zero}","pcr12":"{zero}"}},"gcp_tpm_replay":{{"event_log":"AQID"}}}}"#,
            zero = "00".repeat(48)
        );
        let sys_config = serde_json::json!({
            "kms_urls": [],
            "gateway_urls": [],
            "vm_config": vm_config,
            "mr_config": mr_config,
        })
        .to_string();

        sync_tee_simulator_config(dir.path(), Some(&config), &sys_config)?;

        let written: dstack_types::TeeSimulatorConfig =
            serde_json::from_slice(&fs::read(dir.path().join(TEE_SIMULATOR_CONFIG))?)?;
        assert_eq!(written.platform, config.platform);
        assert_eq!(written.mock_attestation_seed, config.mock_attestation_seed);
        assert_eq!(written.collateral_base_url, config.collateral_base_url);
        assert_eq!(written.mr_config.as_deref(), Some(mr_config));
        assert_eq!(written.vm_config.as_deref(), Some(vm_config.as_str()));
        assert_eq!(
            written.aws_pcr_replay.as_ref().map(|replay| replay.version),
            Some(1)
        );
        assert_eq!(
            written
                .gcp_tpm_replay
                .as_ref()
                .map(|replay| replay.event_log.as_slice()),
            Some([1, 2, 3].as_slice())
        );

        sync_tee_simulator_config(dir.path(), None, &sys_config)?;
        assert!(!dir.path().join(TEE_SIMULATOR_CONFIG).exists());
        Ok(())
    }

    #[test]
    fn instance_platform_overrides_node_simulator_template() -> Result<()> {
        let mut config = test_tdx_config()?;
        config.cvm.tee_simulator = Some(dstack_types::TeeSimulatorConfig {
            platform: dstack_types::TeeVariant::DstackTdx,
            mock_attestation_seed: Some("11".repeat(32)),
            ..Default::default()
        });
        let mut manifest = test_manifest(2048);
        assert!(simulator_config_for_manifest(&config.cvm, &manifest)?.is_none());
        manifest.simulated_tee = Some(dstack_types::TeeVariant::DstackNitroEnclave);

        let resolved = simulator_config_for_manifest(&config.cvm, &manifest)?
            .context("simulator config should be enabled")?;

        assert_eq!(
            resolved.platform,
            dstack_types::TeeVariant::DstackNitroEnclave
        );
        Ok(())
    }

    #[test]
    fn gpu_config_has_gpus_only_when_resolved_gpu_list_is_non_empty() {
        assert!(!GpuConfig::default().has_gpus());
        assert!(!GpuConfig {
            attach_mode: AttachMode::All,
            ..Default::default()
        }
        .has_gpus());
        assert!(!GpuConfig {
            bridges: vec![GpuSpec {
                slot: "0000:01:00.0".into(),
            }],
            ..Default::default()
        }
        .has_gpus());
        assert!(GpuConfig {
            gpus: vec![GpuSpec {
                slot: "0000:02:00.0".into(),
            }],
            ..Default::default()
        }
        .has_gpus());
    }

    #[test]
    fn put_manifest_keeps_legacy_networking_for_rollback() -> Result<()> {
        let temp = std::env::temp_dir().join(format!(
            "dstack-vmm-manifest-test-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let workdir = VmWorkDir::new(&temp);
        let mut manifest = test_manifest(1024);
        manifest.networks = vec![NicNetworking {
            mode: NetworkingMode::Bridge,
            bridge: "dstack-br0".to_string(),
            ..NicNetworking::default()
        }];

        workdir.put_manifest(&manifest)?;
        let raw = fs::read_to_string(workdir.manifest_path())?;
        let value: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(value["networks"].as_array().map(Vec::len), Some(1));
        assert_eq!(value["networking"]["mode"], "bridge");
        fs::remove_dir_all(temp)?;
        Ok(())
    }

    #[test]
    fn manifest_deserializes_legacy_singular_networking_as_networks() {
        let manifest: Manifest = Manifest::from_json(serde_json::json!({
            "id": "vm-1",
            "name": "vm-1",
            "app_id": "app-1",
            "vcpu": 1,
            "memory": 1024,
            "disk_size": 10,
            "image": "dstack-test",
            "port_map": [],
            "created_at_ms": 0,
            "networking": { "mode": "bridge", "bridge": "dstack-br0" }
        }))
        .unwrap();

        assert_eq!(manifest.networks.len(), 1);
        assert_eq!(manifest.networks[0].mode, NetworkingMode::Bridge);
        assert_eq!(manifest.networks[0].bridge, "dstack-br0");
        // A manifest written before the option existed keeps thin disks.
        assert_eq!(manifest.disk_prealloc, DiskPrealloc::Off);
    }

    fn write_u16_le_at(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le_at(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn ovmf_footer_entry(data: &[u8], guid: &[u8; 16]) -> Vec<u8> {
        let mut entry = data.to_vec();
        entry.extend_from_slice(&((data.len() + 18) as u16).to_le_bytes());
        entry.extend_from_slice(guid);
        entry
    }

    fn synthetic_snp_ovmf() -> Vec<u8> {
        const GUID_FOOTER_TABLE: [u8; 16] = [
            0xde, 0x82, 0xb5, 0x96, 0xb2, 0x1f, 0xf7, 0x45, 0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a,
            0x08, 0x2d,
        ];
        const GUID_SEV_HASH_TABLE_RV: [u8; 16] = [
            0x1f, 0x37, 0x55, 0x72, 0x3b, 0x3a, 0x04, 0x4b, 0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8,
            0xd4, 0x54,
        ];
        const GUID_SEV_ES_RESET_BLK: [u8; 16] = [
            0xde, 0x71, 0xf7, 0x00, 0x7e, 0x1a, 0xcb, 0x4f, 0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f,
            0xb4, 0x4e,
        ];
        const GUID_SEV_META_DATA: [u8; 16] = [
            0x66, 0x65, 0x88, 0xdc, 0x4a, 0x98, 0x98, 0x47, 0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf,
            0x67, 0xcc,
        ];

        let mut ovmf = vec![0u8; 4096];
        let meta_start = 512usize;
        ovmf[meta_start..meta_start + 4].copy_from_slice(b"ASEV");
        write_u32_le_at(&mut ovmf, meta_start + 8, 1);
        write_u32_le_at(&mut ovmf, meta_start + 12, 4);
        let sections = [
            (0x1000u32, 0x1000u32, 1u32),
            (0x2000u32, 0x1000u32, 2u32),
            (0x3000u32, 0x1000u32, 3u32),
            (0x4000u32, 0x1000u32, 0x10u32),
        ];
        for (i, (gpa, size, section_type)) in sections.into_iter().enumerate() {
            let off = meta_start + 16 + i * 12;
            write_u32_le_at(&mut ovmf, off, gpa);
            write_u32_le_at(&mut ovmf, off + 4, size);
            write_u32_le_at(&mut ovmf, off + 8, section_type);
        }

        let mut table = Vec::new();
        table.extend(ovmf_footer_entry(
            &0x4000u32.to_le_bytes(),
            &GUID_SEV_HASH_TABLE_RV,
        ));
        table.extend(ovmf_footer_entry(
            &0xffff_fff0u32.to_le_bytes(),
            &GUID_SEV_ES_RESET_BLK,
        ));
        table.extend(ovmf_footer_entry(
            &((ovmf.len() - meta_start) as u32).to_le_bytes(),
            &GUID_SEV_META_DATA,
        ));

        let footer_off = ovmf.len() - 32 - 18;
        let table_start = footer_off - table.len();
        ovmf[table_start..footer_off].copy_from_slice(&table);
        write_u16_le_at(&mut ovmf, footer_off, (table.len() + 18) as u16);
        ovmf[footer_off + 2..footer_off + 18].copy_from_slice(&GUID_FOOTER_TABLE);
        ovmf
    }

    #[test]
    fn annotations_round_trip_and_stay_out_of_plain_manifests() -> Result<()> {
        let mut manifest = test_manifest(2048);
        assert!(serde_json::to_value(&manifest)?
            .get("annotations")
            .is_none());
        manifest
            .annotations
            .insert("example.com/tier-size".into(), "64G".into());
        let back = Manifest::from_json(serde_json::to_value(&manifest)?)?;
        assert_eq!(back.annotations, manifest.annotations);
        Ok(())
    }

    fn test_manifest(memory: u32) -> Manifest {
        Manifest {
            id: "tdx-test".to_string(),
            name: "tdx-test".to_string(),
            app_id: hex_of(0x11, 20),
            vcpu: 2,
            memory,
            disk_size: 1024,
            image: "dstack-test".to_string(),
            port_map: vec![],
            created_at_ms: 0,
            hugepages: false,
            pin_numa: false,
            gpus: None,
            kms_urls: vec![],
            gateway_urls: vec![],
            no_tee: false,
            simulated_tee: None,
            swtpm: false,
            networks: vec![],
            volumes: vec![],
            disk_prealloc: DiskPrealloc::Off,
            annotations: Default::default(),
            launch_ticket: None,
            app_epoch: None,
        }
    }

    #[rocket::async_test]
    async fn launch_app_epoch_pins_sev_snp_kms_launches() -> Result<()> {
        let mut config: Config = Figment::from(load_config_figment(None)).extract()?;
        config.cvm.platform = Some(CvmPlatform::AmdSevSnp);
        config.cvm.kms_urls = vec!["http://127.0.0.1:1".into()];
        let image = |capable: bool| -> ImageInfo {
            serde_json::from_value(serde_json::json!({
                "kernel": "bzImage", "initrd": "initrd", "app_epoch_pin": capable,
            }))
            .unwrap()
        };
        let compose = |key_provider: &str| -> AppCompose {
            serde_json::from_value(serde_json::json!({
                "manifest_version": 2, "name": "test", "runner": "docker-compose",
                "key_provider": key_provider,
            }))
            .unwrap()
        };
        let config = &config;
        let epoch = |app_epoch: Option<u32>, key_provider: &'static str, capable: bool| async move {
            let manifest = Manifest {
                app_epoch,
                ..test_manifest(2048)
            };
            launch_app_epoch(&manifest, config, &compose(key_provider), &image(capable)).await
        };

        // Older images get no pin, and refuse an explicit one.
        assert_eq!(epoch(None, "kms", false).await?, None);
        let err = epoch(Some(2), "kms", false).await.unwrap_err();
        assert!(err.to_string().contains("does not support"), "{err:#}");
        // Without KMS keys there is no app epoch to bind.
        assert_eq!(epoch(None, "none", true).await?, None);
        assert_eq!(epoch(Some(2), "kms", true).await?, Some(2));
        // SEV-SNP with KMS keys asks the KMS for the current epoch.
        let err = epoch(None, "kms", true).await.unwrap_err();
        assert!(err.to_string().contains("current app epoch"), "{err:#}");
        Ok(())
    }

    #[test]
    fn selects_mr_config_version_for_each_tee_mode() -> Result<()> {
        let manifest = test_manifest(2048);
        assert_eq!(
            mr_config_version(&manifest, CvmPlatform::AmdSevSnp, false, false)?,
            Some(MrConfigVersion::V3)
        );
        assert_eq!(
            mr_config_version(&manifest, CvmPlatform::Tdx, false, false)?,
            None
        );
        assert_eq!(
            mr_config_version(&manifest, CvmPlatform::Tdx, true, false)?,
            Some(MrConfigVersion::V1)
        );
        assert_eq!(
            mr_config_version(&manifest, CvmPlatform::Tdx, true, true)?,
            Some(MrConfigVersion::V3)
        );
        assert_eq!(
            mr_config_version(&manifest, CvmPlatform::Tdx, false, true)
                .err()
                .map(|error| error.to_string()),
            Some(MR_CONFIG_V3_REQUIRED.to_string())
        );
        let mut pinned = manifest.clone();
        pinned.app_epoch = Some(1);
        assert_eq!(
            mr_config_version(&pinned, CvmPlatform::Tdx, true, false)?,
            Some(MrConfigVersion::V3)
        );
        assert_eq!(
            mr_config_version(&pinned, CvmPlatform::Tdx, false, false)
                .err()
                .map(|error| error.to_string()),
            Some(MR_CONFIG_V3_REQUIRED.to_string())
        );

        let mut no_tee = manifest.clone();
        no_tee.no_tee = true;
        assert_eq!(
            mr_config_version(&no_tee, CvmPlatform::AmdSevSnp, true, true)?,
            None
        );

        no_tee.simulated_tee = Some(dstack_types::TeeVariant::DstackAmdSevSnp);
        assert_eq!(
            mr_config_version(&no_tee, CvmPlatform::Tdx, false, false)?,
            Some(MrConfigVersion::V3)
        );
        Ok(())
    }

    fn dummy_tdx_measurement_document() -> TdxOsImageMeasurementDocument {
        let measurement = TdxOsImageMeasurement {
            kernel_header_normalized: true,
            image: TdxImageMeasurement {
                base_cmdline: "console=ttyS0 dstack.rootfs_hash=10".to_string(),
                kernel_authenticode: vec![0x20; 48],
                initrd_sha384: vec![0x30; 48],
            },
            tdvf: TdxTdvfMeasurement {
                ovmf_variant: Default::default(),
                mrtd: TdxMrtdCandidates {
                    single_pass: vec![0x40; 48],
                    two_pass: vec![0x50; 48],
                },
                td_hob_witness: vec![0x60; 16],
            },
        };
        let measurement = measurement.to_cbor_vec();
        let sha256sum = format!(
            "{}  {}\n",
            hex::encode(Sha256::digest(&measurement)),
            dstack_types::TDX_MEASUREMENT_FILENAME
        )
        .into_bytes();
        TdxOsImageMeasurementDocument::new(sha256sum, measurement)
    }

    fn test_tdx_image(supports_lite: bool) -> Image {
        let tdx_measurement = supports_lite.then(dummy_tdx_measurement_document);
        Image {
            info: ImageInfo {
                sealed_env: false,
                app_epoch_pin: false,
                cmdline: None,
                kernel: "kernel".to_string(),
                initrd: "initrd".to_string(),
                hda: None,
                rootfs: None,
                bios: None,
                bios_sev: None,
                rootfs_hash: None,
                shared_ro: false,
                version: "0.6.0".to_string(),
                is_dev: false,
                ovmf_variant: None,
            },
            initrd: PathBuf::from("initrd"),
            kernel: PathBuf::from("kernel"),
            hda: None,
            rootfs: None,
            bios: None,
            bios_sev: None,
            digest: Some(hex_of(0xaa, 32)),
            tdx_measurement,
            sev_measurement: None,
            gcp_measurement: None,
            aws_measurement: None,
            aws_pcr_replay: None,
            gcp_tpm_replay: None,
        }
    }

    fn test_tdx_config() -> Result<Config> {
        let mut config: Config = Figment::from(load_config_figment(None)).extract()?;
        config.cvm.platform = Some(CvmPlatform::Tdx);
        config.cvm.tdx_attestation_variant = TdxAttestationVariantConfig::Auto;
        // No QEMU binary under test; declare the version the way a host
        // without a detectable one has to.
        config.cvm.qemu_version = Some("9.2.1".to_string());
        Ok(config)
    }

    #[test]
    fn round_up_does_not_wrap() {
        assert_eq!(round_up(u32::MAX, 2), u32::MAX);
    }

    #[test]
    fn effective_vcpu_count_clamps_zero_to_one() {
        assert_eq!(effective_vcpu_count(0, None), 1);
        assert_eq!(effective_vcpu_count(0, Some(1)), 1);
    }

    #[test]
    fn effective_vcpu_count_rounds_for_hugepage_numa_split() {
        assert_eq!(effective_vcpu_count(3, Some(2)), 4);
        assert_eq!(effective_vcpu_count(4, Some(2)), 4);
        assert_eq!(effective_vcpu_count(3, Some(0)), 3);
        assert_eq!(effective_vcpu_count(3, None), 3);
    }

    #[test]
    fn effective_memory_splits_whole_gib_across_numa_nodes() {
        assert_eq!(effective_memory_mb(3000, None), 3000);
        assert_eq!(effective_memory_mb(3072, Some(1)), 3072);
        assert_eq!(effective_memory_mb(3072, Some(2)), 4096);
    }

    #[test]
    fn pxb_ranges_hold_gpu_ports() -> Result<()> {
        let nodes = BTreeMap::from([(0, 0), (1, 4), (3, 1)]);
        assert_eq!(pxb_buses(&nodes)?, [5, 6, 11]);
        assert!(pxb_buses(&BTreeMap::from([(0, 100), (1, 100), (2, 100)])).is_err());
        Ok(())
    }

    #[test]
    fn vm_measurement_config_ignores_networking_changes() -> Result<()> {
        let config = test_tdx_config()?;
        let mut bridge_manifest = test_manifest(2048);
        bridge_manifest.networks = vec![NicNetworking {
            mode: NetworkingMode::Bridge,
            bridge: "dstack-br0".to_string(),
            ..NicNetworking::default()
        }];
        let user_manifest = test_manifest(2048);
        let image = test_tdx_image(true);
        let compose_hash = hex_of(0x22, 32);

        let bridge_config =
            make_vm_config(&config, &bridge_manifest, &image, &compose_hash, None, None)?;
        let user_config =
            make_vm_config(&config, &user_manifest, &image, &compose_hash, None, None)?;

        assert_eq!(bridge_config, user_config);
        Ok(())
    }

    #[test]
    fn vm_measurement_config_includes_verity_volume_count() -> Result<()> {
        let config = test_tdx_config()?;
        let mut manifest = test_manifest(2048);
        manifest.volumes = vec![
            VmVolume {
                source: "/volumes/a.img".into(),
            },
            VmVolume {
                source: "/volumes/b.img".into(),
            },
        ];
        let vm_config = make_vm_config(
            &config,
            &manifest,
            &test_tdx_image(true),
            &hex_of(0x22, 32),
            None,
            None,
        )?;

        assert_eq!(vm_config["num_verity_volumes"], 2);
        Ok(())
    }

    #[test]
    fn vm_measurement_config_includes_swtpm() -> Result<()> {
        let config = test_tdx_config()?;
        let mut manifest = test_manifest(2048);
        manifest.swtpm = true;

        let vm_config = make_vm_config(
            &config,
            &manifest,
            &test_tdx_image(true),
            &hex_of(0x22, 32),
            None,
            None,
        )?;

        assert_eq!(vm_config["swtpm"], true);
        Ok(())
    }

    #[test]
    fn simulated_tdx_gets_the_vm_config_of_a_tdx_guest() -> Result<()> {
        let mut config = test_tdx_config()?;
        let mut manifest = test_manifest(2048);
        manifest.no_tee = true;
        manifest.simulated_tee = Some(dstack_types::TeeVariant::DstackTdx);
        for platform in [CvmPlatform::Tdx, CvmPlatform::AmdSevSnp] {
            config.cvm.platform = Some(platform);
            let vm_config =
                make_vm_config(&config, &manifest, &test_tdx_image(true), "", None, None)?;
            assert_eq!(vm_config["tdx_attestation_variant"], "lite");
            assert!(vm_config.get("tdx_measurement").is_some());
        }

        config.cvm.platform = Some(CvmPlatform::Tdx);
        manifest.swtpm = true;
        let vm_config = make_vm_config(&config, &manifest, &test_tdx_image(true), "", None, None)?;
        assert!(vm_config.get("tdx_measurement").is_none());

        manifest.swtpm = false;
        manifest.simulated_tee = None;
        let vm_config = make_vm_config(&config, &manifest, &test_tdx_image(true), "", None, None)?;
        assert!(vm_config.get("tdx_measurement").is_none());
        Ok(())
    }

    /// 1 GiB used to fall back to legacy: it is below 3 GiB and not the 2 GiB
    /// exemption. That heuristic existed for images whose OVMF leaves the setup
    /// header for QEMU to rewrite, which the build system no longer produces.
    #[test]
    fn tdx_auto_variant_uses_lite_for_low_non_2g_memory() -> Result<()> {
        let config = test_tdx_config()?;
        let manifest = test_manifest(1024);
        let image = test_tdx_image(true);
        let vm_config = make_vm_config(&config, &manifest, &image, &hex_of(0x22, 32), None, None)?;

        assert_eq!(vm_config["tdx_attestation_variant"], "lite");
        assert!(vm_config.get("tdx_measurement").is_some());
        assert_eq!(
            vm_config["os_image_hash"]
                .as_str()
                .context("os_image_hash must be a string")?,
            hex_of(0xaa, 32)
        );
        Ok(())
    }

    #[test]
    fn tdx_auto_variant_uses_lite_for_2g_supported_image() -> Result<()> {
        let config = test_tdx_config()?;
        let manifest = test_manifest(2048);
        let image = test_tdx_image(true);
        let vm_config = make_vm_config(&config, &manifest, &image, &hex_of(0x22, 32), None, None)?;

        assert_eq!(vm_config["tdx_attestation_variant"], "lite");
        assert!(vm_config.get("tdx_measurement").is_some());
        assert_eq!(
            vm_config["os_image_hash"]
                .as_str()
                .context("os_image_hash must be a string")?,
            hex_of(0xaa, 32)
        );
        Ok(())
    }

    #[test]
    fn tdx_auto_variant_falls_back_to_legacy_when_image_lacks_lite_support() -> Result<()> {
        let config = test_tdx_config()?;
        let manifest = test_manifest(3072);
        let image = test_tdx_image(false);
        let vm_config = make_vm_config(&config, &manifest, &image, &hex_of(0x22, 32), None, None)?;

        assert!(vm_config.get("tdx_attestation_variant").is_none());
        assert!(vm_config.get("tdx_measurement").is_none());
        assert_eq!(
            vm_config["os_image_hash"]
                .as_str()
                .context("os_image_hash must be a string")?,
            hex_of(0xaa, 32)
        );
        Ok(())
    }

    fn test_app_compose(extra: serde_json::Value) -> AppCompose {
        let mut compose = json!({
            "manifest_version": 2,
            "name": "test",
            "runner": "docker-compose"
        });
        if let (Some(compose), Some(extra)) = (compose.as_object_mut(), extra.as_object()) {
            compose.extend(extra.clone());
        }
        serde_json::from_value(compose).expect("valid app compose")
    }

    #[test]
    fn tdx_requirements_measure_acpi_tables_overrides_lite_to_legacy() -> Result<()> {
        let mut config = test_tdx_config()?;
        config.cvm.tdx_attestation_variant = TdxAttestationVariantConfig::Lite;
        let manifest = test_manifest(2048);
        let image = test_tdx_image(true);
        let app_compose = test_app_compose(json!({
            "requirements": { "tdx_measure_acpi_tables": true }
        }));
        let vm_config = make_vm_config(
            &config,
            &manifest,
            &image,
            &hex_of(0x22, 32),
            None,
            Some(&app_compose),
        )?;

        assert!(vm_config.get("tdx_attestation_variant").is_none());
        // Still attached even though the requirement forced this boot to
        // legacy: a verifier can independently choose lite for it.
        assert!(vm_config.get("tdx_measurement").is_some());
        Ok(())
    }

    #[test]
    fn tdx_requirements_skip_acpi_tables_overrides_legacy_to_lite() -> Result<()> {
        let mut config = test_tdx_config()?;
        config.cvm.tdx_attestation_variant = TdxAttestationVariantConfig::Legacy;
        let manifest = test_manifest(2048);
        let image = test_tdx_image(true);
        let app_compose = test_app_compose(json!({
            "requirements": { "tdx_measure_acpi_tables": false }
        }));
        let vm_config = make_vm_config(
            &config,
            &manifest,
            &image,
            &hex_of(0x22, 32),
            None,
            Some(&app_compose),
        )?;

        assert_eq!(vm_config["tdx_attestation_variant"], "lite");
        assert!(vm_config.get("tdx_measurement").is_some());
        Ok(())
    }

    #[test]
    fn amd_sev_snp_sys_config_includes_measurement_input_and_mr_config() -> Result<()> {
        let temp = std::env::temp_dir().join(format!(
            "dstack-vmm-snp-test-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let temp = temp.as_path();
        let image_root = temp.join("images");
        let image_dir = image_root.join("dstack-test");
        fs::create_dir_all(&image_dir)?;
        fs::write(image_dir.join("kernel"), b"snp-test-kernel")?;
        fs::write(image_dir.join("initrd"), b"snp-test-initrd")?;
        fs::write(image_dir.join("rootfs"), b"snp-test-rootfs")?;
        fs::write(image_dir.join("ovmf.fd"), synthetic_snp_ovmf())?;
        fs::write(
            image_dir.join("metadata.json"),
            serde_json::json!({
                "cmdline": format!("console=ttyS0 dstack.rootfs_hash={}", hex_of(0x33, 32)),
                "kernel": "kernel",
                "initrd": "initrd",
                "rootfs": "rootfs",
                "bios": "ovmf.fd",
                "version": "0.5.11"
            })
            .to_string(),
        )?;

        let mut config: Config = Figment::from(load_config_figment(None)).extract()?;
        config.image.path = image_root;
        config.cvm.platform = Some(CvmPlatform::AmdSevSnp);
        config.cvm.qemu_version = Some("9.2.1".to_string());
        config.cvm.nvidia_attestation_proxy_url = Some("http://10.0.2.2:8090".to_string());
        let compose_hash = hex_of(0x22, 32);
        let manifest = Manifest {
            id: "snp-test".to_string(),
            name: "snp-test".to_string(),
            app_id: hex_of(0x11, 20),
            vcpu: 2,
            memory: 1024,
            disk_size: 1024,
            image: "dstack-test".to_string(),
            port_map: vec![],
            created_at_ms: 0,
            hugepages: false,
            pin_numa: false,
            gpus: None,
            kms_urls: vec![],
            gateway_urls: vec![],
            no_tee: false,
            simulated_tee: None,
            swtpm: false,
            networks: vec![],
            volumes: vec![],
            disk_prealloc: DiskPrealloc::Off,
            annotations: Default::default(),
            launch_ticket: Some("t".repeat(32)),
            app_epoch: None,
        };

        let mr_config = MrConfigV3::new(
            vec![0x11; 20],
            vec![0x22; 32],
            None,
            dstack_types::KeyProviderKind::None,
            vec![],
            vec![0x44; 20],
        )
        .to_canonical_json();

        // The image build emits split SNP measurement CBOR, includes it in
        // sha256sum.txt, and keeps digest.txt as sha256(sha256sum.txt).
        let snp_cbor = dstack_mr::sev::sev_os_image_measurement_cbor_for_image_dir(&image_dir)?;
        fs::write(
            image_dir.join(dstack_types::SNP_MEASUREMENT_FILENAME),
            &snp_cbor,
        )?;
        let mut sha256sum = String::new();
        for name in [
            "ovmf.fd",
            "kernel",
            "initrd",
            "metadata.json",
            dstack_types::SNP_MEASUREMENT_FILENAME,
        ] {
            sha256sum.push_str(&format!(
                "{}  {}\n",
                hex::encode(Sha256::digest(fs::read(image_dir.join(name))?)),
                name
            ));
        }
        fs::write(image_dir.join("sha256sum.txt"), &sha256sum)?;
        let build_hash = Sha256::digest(sha256sum.as_bytes()).to_vec();
        fs::write(image_dir.join("digest.txt"), hex::encode(&build_hash))?;

        let secure_time = test_app_compose(json!({ "secure_time": true }));
        let image = Image::load(&image_dir)?;
        let secure_time_vm_config = make_vm_config(
            &config,
            &manifest,
            &image,
            &compose_hash,
            None,
            Some(&secure_time),
        )?;
        let secure_time_measurement: dstack_mr::sev::SnpMeasurementDocument = serde_json::from_str(
            secure_time_vm_config["sev_snp_measurement"]
                .as_str()
                .context("sev_snp_measurement must be a string")?,
        )?;
        assert_eq!(secure_time_measurement.guest_features, 0x201);
        let sys_config_document =
            make_sys_config(&config, &manifest, &compose_hash, Some(mr_config), None)?;
        let sys_config: serde_json::Value = serde_json::from_str(&sys_config_document)?;
        assert!(sys_config.get("tee_simulator").is_none());
        // A host must never nominate the trust anchor that authenticates its
        // guest's key provider, in any deployment mode. Simulated guests derive
        // their own roots from the seed in `.tee-simulator.json` instead.
        for key in sys_config
            .as_object()
            .context("sys-config must be an object")?
            .keys()
        {
            assert!(
                !key.contains("root_ca") && !key.contains("trust_anchor"),
                "sys-config must not carry an attestation trust anchor: {key}"
            );
        }
        assert_eq!(sys_config["pccs_url"], config.cvm.pccs_url);
        assert_eq!(sys_config["collateral_urls"]["pccs"], config.cvm.pccs_url);
        let vm_config: serde_json::Value = serde_json::from_str(
            sys_config["vm_config"]
                .as_str()
                .context("vm_config must be a string")?,
        )?;
        // The ticket reaches the guest, but never vm_config, which attestations embed.
        assert_eq!(sys_config["launch_ticket"], "t".repeat(32));
        assert!(!sys_config["vm_config"]
            .as_str()
            .unwrap()
            .contains(&"t".repeat(32)));
        let measurement_document = vm_config["sev_snp_measurement"]
            .as_str()
            .context("sev_snp_measurement must be a string")?;
        let measurement: dstack_mr::sev::SnpMeasurementDocument =
            serde_json::from_str(measurement_document)?;
        let image_measurement =
            dstack_types::SevOsImageMeasurement::from_cbor_slice(&measurement.measurement)
                .map_err(anyhow::Error::msg)?;
        let mr_config_document = sys_config["mr_config"]
            .as_str()
            .context("mr_config must be a string")?;
        let parsed_mr_config = MrConfigV3::from_document(mr_config_document)?;

        assert_eq!(
            sys_config["nvidia_attestation_proxy_url"],
            "http://10.0.2.2:8090"
        );
        assert_eq!(parsed_mr_config.app_id, Some(vec![0x11; 20]));
        assert_eq!(parsed_mr_config.compose_hash, vec![0x22; 32]);
        assert_eq!(parsed_mr_config.gpu_policy_hash, None);
        assert_eq!(vm_config["mr_config"], sys_config["mr_config"]);
        assert_eq!(
            vm_config["os_image_hash"]
                .as_str()
                .context("os_image_hash must be a string")?,
            hex::encode(&build_hash),
            "vm_config os_image_hash must come from digest.txt"
        );
        assert_eq!(
            image_measurement.base_cmdline,
            format!("console=ttyS0 dstack.rootfs_hash={}", hex_of(0x33, 32))
        );
        assert_eq!(
            image_measurement.kernel_hash,
            Sha256::digest(b"snp-test-kernel").to_vec()
        );
        assert_eq!(
            image_measurement.initrd_hash,
            Sha256::digest(b"snp-test-initrd").to_vec()
        );
        assert_eq!(measurement.vcpus, 2);
        assert_eq!(measurement.vcpu_type.as_deref(), Some("EPYC-v4"));
        assert_eq!(measurement.guest_features, 1);
        assert_eq!(
            image_measurement.ovmf_hash.len(),
            48,
            "ovmf_hash must be 48 bytes"
        );
        assert_eq!(image_measurement.sev_hashes_table_gpa, 0x4000);
        assert_eq!(image_measurement.sev_es_reset_eip, 0xffff_fff0u32);
        assert_eq!(image_measurement.ovmf_sections.len(), 4);
        dstack_types::SevOsImageMeasurementDocument::new(
            measurement.checksum_file,
            measurement.measurement,
        )
        .verify(&build_hash)
        .map_err(anyhow::Error::msg)?;
        Ok(())
    }
}

/// CIDs that must survive a pool rebuild, mapped to the VM that owns each one.
///
/// Running processes are the authoritative source for CIDs currently on the
/// wire, but they are not the whole picture: a stopped VM still records its CID
/// in `vm.config.cid` and keeps it on restart, so it has to stay reserved too.
/// Reserving only the running set would let `allocate()` hand the same CID to a
/// new VM, and the two would collide the moment the stopped one starts.
///
/// Keyed by CID so a VM that is both running and in memory is reserved once.
fn cids_to_reserve(
    running: &HashMap<String, u32>,
    in_memory: impl Iterator<Item = (String, u32)>,
) -> BTreeMap<u32, String> {
    let mut reserved: BTreeMap<u32, String> = in_memory.map(|(id, cid)| (cid, id)).collect();
    reserved.extend(running.iter().map(|(id, cid)| (*cid, id.clone())));
    reserved
}

fn paginate<T>(items: Vec<T>, page: u32, page_size: u32) -> impl Iterator<Item = T> {
    let skip;
    let take;
    if page == 0 || page_size == 0 {
        skip = 0;
        take = items.len();
    } else {
        let page = page - 1;
        let start = page * page_size;
        skip = start as usize;
        take = page_size as usize;
    }
    items.into_iter().skip(skip).take(take)
}

#[derive(Clone)]
pub struct VmState {
    pub(crate) config: Arc<VmConfig>,
    state: VmStateMut,
}

/// Per-process retry bookkeeping; intentionally reset whenever the VMM restarts.
#[derive(Debug, Clone, Default)]
struct AutoRestartState {
    attempts: u32,
    next_retry: Option<std::time::Instant>,
    healthy_since: Option<std::time::Instant>,
    exhausted_reported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoRestartDecision {
    Wait,
    Scheduled { delay_secs: u64 },
    Restart { attempt: u32, next_delay_secs: u64 },
    Exhausted { attempts: u32 },
}

impl AutoRestartState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn observe_running(&mut self, now: std::time::Instant, reset_window: u64) -> bool {
        let healthy_since = self.healthy_since.get_or_insert(now);
        if self.attempts > 0
            && now.duration_since(*healthy_since) >= std::time::Duration::from_secs(reset_window)
        {
            self.reset();
            return true;
        }
        false
    }

    fn observe_exited(
        &mut self,
        now: std::time::Instant,
        config: &crate::config::AutoRestartConfig,
    ) -> AutoRestartDecision {
        self.healthy_since = None;
        if self.attempts >= config.max_retries {
            if self.exhausted_reported {
                return AutoRestartDecision::Wait;
            }
            self.exhausted_reported = true;
            return AutoRestartDecision::Exhausted {
                attempts: self.attempts,
            };
        }
        let Some(next_retry) = self.next_retry else {
            self.next_retry = Some(now + std::time::Duration::from_secs(config.initial_backoff));
            return AutoRestartDecision::Scheduled {
                delay_secs: config.initial_backoff,
            };
        };
        if now < next_retry {
            return AutoRestartDecision::Wait;
        }
        self.attempts += 1;
        let shift = self.attempts.min(63);
        let delay_secs = config
            .initial_backoff
            .saturating_mul(1u64 << shift)
            .min(config.max_backoff);
        self.next_retry = Some(now + std::time::Duration::from_secs(delay_secs));
        AutoRestartDecision::Restart {
            attempt: self.attempts,
            next_delay_secs: delay_secs,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct VmStateMut {
    boot_progress: String,
    boot_error: String,
    shutdown_progress: String,
    runtime_networks: Vec<Networking>,
    devices: GpuConfig,
    events: VecDeque<pb::GuestEvent>,
    auto_restart: AutoRestartState,
    /// True when the VM is being removed (cleanup in progress).
    removing: bool,
    /// SHA-256 of both env files, including presence, this boot started with, while the guest
    /// may still replace it; taken by the first update and cleared once the
    /// boot reaches application code.
    env_update: Option<[u8; 32]>,
}

impl VmStateMut {
    pub fn start(&mut self, already_running: bool) {
        self.boot_progress = if already_running {
            "running".to_string()
        } else {
            "booting".to_string()
        };
        self.boot_error.clear();
        self.shutdown_progress.clear();
    }

    pub fn reset_na(&mut self) {
        self.boot_progress = "N/A".to_string();
        self.shutdown_progress = "N/A".to_string();
        self.boot_error.clear();
    }
}

impl VmState {
    pub fn new(config: VmConfig) -> Self {
        Self {
            config: Arc::new(config),
            state: VmStateMut::default(),
        }
    }
}

pub(crate) struct AppState {
    cid_pool: IdPool<u32>,
    vms: HashMap<String, VmState>,
    /// The VMs a removal is currently working on.
    ///
    /// Separate from `VmState::removing` because the set has to outlive the
    /// entry. Orphan cleanup runs for IDs that never loaded into `vms`, and
    /// `finish_remove_vm` holds the launch lock across the whole teardown, so
    /// a guard that lives in the entry cannot turn away the operation that
    /// would otherwise wait that teardown out.
    removing: HashSet<String>,
}

impl AppState {
    pub fn add(&mut self, vm: VmState) {
        self.vms.insert(vm.config.manifest.id.clone(), vm);
    }

    pub fn get(&self, id: &str) -> Option<&VmState> {
        self.vms.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut VmState> {
        self.vms.get_mut(id)
    }

    pub fn remove(&mut self, id: &str) -> Option<VmState> {
        self.vms.remove(id)
    }

    pub fn iter_vms(&self) -> impl Iterator<Item = &VmState> {
        self.vms.values()
    }

    /// Claims `id` for a removal. False when one already has it.
    fn start_removing(&mut self, id: &str) -> bool {
        if let Some(vm) = self.vms.get_mut(id) {
            vm.state.removing = true;
        }
        self.removing.insert(id.to_string())
    }

    fn is_removing(&self, id: &str) -> bool {
        self.removing.contains(id)
    }
}

/// Clears the in-flight removal mark however the removal ends.
///
/// `finish_remove_vm` returns early on more than its happy path, and a mark
/// left behind is not a stale flag: every operation on that VM answers "being
/// removed" from then on, including the removal that would retry.
struct RemovalMark {
    app: App,
    id: String,
}

impl RemovalMark {
    fn new(app: App, id: &str) -> Self {
        Self {
            app,
            id: id.to_string(),
        }
    }
}

impl Drop for RemovalMark {
    fn drop(&mut self) {
        let mut state = self.app.lock();
        state.removing.remove(&self.id);
        if let Some(vm) = state.vms.get_mut(&self.id) {
            vm.state.removing = false;
        }
    }
}

/// Reject VM ids that would escape `run_path` once joined into a filesystem
/// path. Ids are server-generated UUIDs, so hex digits plus `-` covers every
/// legitimate value; `Path::join` replaces the base outright on an absolute
/// path, and `..` walks out of it, so neither may reach the join.
pub(crate) fn validate_vm_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid VM id");
    }
    Ok(())
}
