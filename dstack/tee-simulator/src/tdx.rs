// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use dstack_types::{TeeSimulatorConfig, VmConfig};
use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, IoctlFlags,
    LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyIoctl,
    ReplyOpen, ReplyWrite, Request, SetAttr, WriteFlags,
};
use mock_attestation::tdx::TdxGenerator;
use sha2::{Digest, Sha384};

use crate::TeeBackend;

const TDX_DEFAULT_MOUNTPOINT: &str = "/sys/kernel/config/tsm/report";
const TDX_GUEST_DEVICE: &str = "/dev/tdx_guest";
const TDX_GUEST_NAME: &str = "tdx_guest";
const PROVIDER_NAME: &str = "com.intel.dcap";
const PROVIDER_VALUE: &[u8] = b"tdx_guest\n";
const TTL: Duration = Duration::ZERO;

const ROOT_INO: u64 = 1;
const PROVIDER_DIR_INO: u64 = 2;
const PROVIDER_INO: u64 = 3;
const INBLOB_INO: u64 = 4;
const OUTBLOB_INO: u64 = 5;
const GENERATION_INO: u64 = 6;
const MEASUREMENTS_DIR_INO: u64 = 7;
const RTMR0_INO: u64 = 8;
const CCEL_INO: u64 = 12;
const TDX_GUEST_INO: u64 = 13;

const MR_CONFIG_ID_RANGE: std::ops::Range<usize> = 232..280;
const RTMR0_OFFSET: usize = 376;
const REPORT_DATA_RANGE: std::ops::Range<usize> = 568..632;
/// ATTRIBUTES through RTMR3, laid out identically in a quote and in TDINFO.
const TD_INFO_RANGE: std::ops::Range<usize> = 168..568;

/// `_IOWR('T', 1, struct tdx_report_req)`
const TDX_CMD_GET_REPORT0: u32 = 0xc440_5401;
const TDREPORT_SIZE: usize = 1024;
const TDREPORT_TYPE_TDX: u8 = 0x81;
const TDREPORT_DATA_OFFSET: usize = 128;
const TDREPORT_TD_INFO_OFFSET: usize = 512;

const CCEL_FIXTURE: &[u8] = include_bytes!("../../cc-eventlog/samples/ccel.bin");

struct SimulatorState {
    generator: Arc<TdxGenerator>,
    mrtd: [u8; 48],
    ccel: Vec<u8>,
    rtmrs: [[u8; 48]; 4],
    outblob: Vec<u8>,
    generation: i64,
}

impl SimulatorState {
    fn new(generator: Arc<TdxGenerator>, ccel: &[u8], vm_config: Option<&str>) -> Result<Self> {
        let ccel = ccel_for_config(ccel, vm_config)?;
        let (mrtd, rtmrs) = measurements_for_config(&ccel, vm_config)?;
        let mut state = Self {
            generator,
            mrtd,
            ccel,
            rtmrs,
            outblob: Vec::new(),
            generation: 0,
        };
        state.outblob = state.make_quote([0u8; 64])?;
        Ok(state)
    }

    fn make_quote(&self, report_data: [u8; 64]) -> Result<Vec<u8>> {
        let mut quote = self
            .generator
            .attest_with_measurements(report_data, self.mrtd, self.rtmrs)?
            .quote;
        quote[MR_CONFIG_ID_RANGE].fill(0);
        for (index, rtmr) in self.rtmrs.iter().enumerate() {
            let start = RTMR0_OFFSET + index * 48;
            quote[start..start + 48].copy_from_slice(rtmr);
        }
        quote[REPORT_DATA_RANGE].copy_from_slice(&report_data);
        Ok(quote)
    }

    fn make_tdreport(&self, report_data: [u8; 64]) -> Result<[u8; TDREPORT_SIZE]> {
        let quote = self.make_quote(report_data)?;
        let mut report = [0u8; TDREPORT_SIZE];
        report[0] = TDREPORT_TYPE_TDX;
        report[TDREPORT_DATA_OFFSET..][..report_data.len()].copy_from_slice(&report_data);
        report[TDREPORT_TD_INFO_OFFSET..][..TD_INFO_RANGE.len()]
            .copy_from_slice(&quote[TD_INFO_RANGE]);
        Ok(report)
    }

    fn request_quote(&mut self, report_data: &[u8]) -> Result<()> {
        let report_data: [u8; 64] = report_data
            .try_into()
            .map_err(|_| anyhow::anyhow!("inblob must be exactly 64 bytes"))?;
        let generation = self
            .generation
            .checked_add(1)
            .context("tsm generation overflow")?;
        let outblob = self.make_quote(report_data)?;
        self.outblob = outblob;
        self.generation = generation;
        Ok(())
    }

    fn extend_rtmr(&mut self, index: usize, digest: &[u8]) -> Result<()> {
        if !(2..=3).contains(&index) {
            bail!("rtmr{index} is not userspace extensible");
        }
        if digest.len() != 48 {
            bail!("rtmr digest must be exactly 48 bytes");
        }
        let mut hasher = Sha384::new();
        hasher.update(self.rtmrs[index]);
        hasher.update(digest);
        self.rtmrs[index] = hasher.finalize().into();
        Ok(())
    }

    fn content(&self, ino: u64) -> Option<Vec<u8>> {
        match ino {
            PROVIDER_INO => Some(PROVIDER_VALUE.to_vec()),
            INBLOB_INO => Some(Vec::new()),
            OUTBLOB_INO => Some(self.outblob.clone()),
            GENERATION_INO => Some(format!("{}\n", self.generation).into_bytes()),
            CCEL_INO => Some(self.ccel.clone()),
            RTMR0_INO..=11 => Some(self.rtmrs[(ino - RTMR0_INO) as usize].to_vec()),
            _ => None,
        }
    }
}

fn ccel_for_config(ccel: &[u8], vm_config: Option<&str>) -> Result<Vec<u8>> {
    let Some(vm_config) = vm_config else {
        return Ok(ccel.to_vec());
    };
    let vm_config: VmConfig = serde_json::from_str(vm_config).context("invalid TDX vm_config")?;
    let Some(document) = vm_config.tdx_measurement.as_ref() else {
        return Ok(ccel.to_vec());
    };
    let measurement = document
        .decode_measurement()
        .map_err(anyhow::Error::msg)
        .context("invalid TDX measurement document")?;
    let expected =
        dstack_mr::tdx::expected_rtmr0_acpi_hashes(&vm_config, measurement.tdvf.ovmf_variant)
            .context("failed to generate TDX simulator ACPI measurements")?;
    let events = cc_eventlog::tdx::decode_ccel(ccel).context("failed to decode CCEL fixture")?;
    let mut patched = ccel.to_vec();

    for (name, expected_digest) in [
        (cc_eventlog::tdx::TDX_ACPI_LOADER_EVENT, expected.loader),
        (cc_eventlog::tdx::TDX_ACPI_RSDP_EVENT, expected.rsdp),
        (cc_eventlog::tdx::TDX_ACPI_TABLES_EVENT, expected.tables),
    ] {
        let current = events
            .iter()
            .find(|event| event.imr == 0 && event.event == name)
            .with_context(|| format!("CCEL fixture is missing {name}"))?
            .digest();
        if current.len() != expected_digest.len() {
            bail!(
                "CCEL fixture {name} digest has length {}, expected {}",
                current.len(),
                expected_digest.len()
            );
        }
        let offsets = patched
            .windows(current.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == current).then_some(offset))
            .collect::<Vec<_>>();
        let [offset] = offsets.as_slice() else {
            bail!(
                "CCEL fixture contains {} copies of the {name} digest, expected one",
                offsets.len()
            );
        };
        patched[*offset..*offset + current.len()].copy_from_slice(&expected_digest);
    }
    Ok(patched)
}

fn measurements_for_config(
    ccel: &[u8],
    vm_config: Option<&str>,
) -> Result<([u8; 48], [[u8; 48]; 4])> {
    let mut rtmrs = replay_boot_rtmrs(ccel)?;
    let Some(vm_config) = vm_config else {
        return Ok(([0x11; 48], rtmrs));
    };
    let value: serde_json::Value = serde_json::from_str(vm_config).context("invalid vm_config")?;
    if value.get("tdx_measurement").is_none() {
        return Ok(([0x11; 48], rtmrs));
    }
    let vm_config: VmConfig = serde_json::from_value(value).context("invalid TDX vm_config")?;
    let Some(document) = vm_config.tdx_measurement.as_ref() else {
        return Ok(([0x11; 48], rtmrs));
    };
    let events = cc_eventlog::tdx::decode_ccel(ccel).context("failed to decode CCEL fixture")?;
    let digest = |name: &str| -> Result<Vec<u8>> {
        let event = events
            .iter()
            .find(|event| event.imr == 0 && event.event == name)
            .with_context(|| format!("CCEL fixture is missing {name}"))?;
        Ok(event.digest())
    };
    let acpi_hashes = dstack_mr::tdx::TdxRtmr0AcpiHashes {
        loader: digest("acpi-loader")?,
        rsdp: digest("acpi-rsdp")?,
        tables: digest("acpi-tables")?,
    };
    let measurements = dstack_mr::tdx::tdx_measurements_from_measurement_document(
        document,
        &vm_config,
        &acpi_hashes,
    )?;
    let mrtd = measurements
        .mrtd
        .as_slice()
        .try_into()
        .context("invalid MRTD")?;
    rtmrs[0] = measurements
        .rtmr0
        .as_slice()
        .try_into()
        .context("invalid RTMR0")?;
    rtmrs[1] = measurements
        .rtmr1
        .as_slice()
        .try_into()
        .context("invalid RTMR1")?;
    rtmrs[2] = measurements
        .rtmr2
        .as_slice()
        .try_into()
        .context("invalid RTMR2")?;
    Ok((mrtd, rtmrs))
}

fn replay_boot_rtmrs(ccel: &[u8]) -> Result<[[u8; 48]; 4]> {
    let events = cc_eventlog::tdx::decode_ccel(ccel).context("failed to decode CCEL fixture")?;
    let mut rtmrs = [[0u8; 48]; 4];
    for event in events {
        let index = usize::try_from(event.imr).context("invalid CCEL IMR index")?;
        let rtmr = rtmrs
            .get_mut(index)
            .with_context(|| format!("ccel event references unsupported RTMR{index}"))?;
        let digest = event.digest();
        if digest.len() != 48 {
            bail!(
                "ccel RTMR{index} digest has invalid length {}",
                digest.len()
            );
        }
        let mut hasher = Sha384::new();
        hasher.update(*rtmr);
        hasher.update(digest);
        *rtmr = hasher.finalize().into();
    }
    Ok(rtmrs)
}

pub(crate) struct TdxSimulatorFs {
    state: Mutex<SimulatorState>,
    uid: u32,
    gid: u32,
}

impl TdxSimulatorFs {
    fn new(generator: Arc<TdxGenerator>, vm_config: Option<&str>) -> Result<Self> {
        Ok(Self {
            state: Mutex::new(SimulatorState::new(generator, CCEL_FIXTURE, vm_config)?),
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        })
    }

    fn state(&self) -> MutexGuard<'_, SimulatorState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn attr(&self, ino: u64) -> Option<FileAttr> {
        let (kind, perm, size) = match ino {
            ROOT_INO | PROVIDER_DIR_INO | MEASUREMENTS_DIR_INO => (FileType::Directory, 0o755, 0),
            PROVIDER_INO | OUTBLOB_INO | GENERATION_INO | CCEL_INO => (
                FileType::RegularFile,
                0o400,
                self.state().content(ino)?.len() as u64,
            ),
            INBLOB_INO => (FileType::RegularFile, 0o200, 0),
            RTMR0_INO..=11 => (FileType::RegularFile, 0o600, 48),
            TDX_GUEST_INO => (FileType::RegularFile, 0o600, 0),
            _ => return None,
        };
        Some(FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: 0,
            atime: SystemTime::UNIX_EPOCH,
            mtime: SystemTime::UNIX_EPOCH,
            ctime: SystemTime::UNIX_EPOCH,
            crtime: SystemTime::UNIX_EPOCH,
            kind,
            perm,
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn lookup_ino(parent: u64, name: &OsStr) -> Option<u64> {
        match (parent, name.to_str()?) {
            (ROOT_INO, PROVIDER_NAME) => Some(PROVIDER_DIR_INO),
            (PROVIDER_DIR_INO, "provider") => Some(PROVIDER_INO),
            (PROVIDER_DIR_INO, "inblob") => Some(INBLOB_INO),
            (PROVIDER_DIR_INO, "outblob") => Some(OUTBLOB_INO),
            (PROVIDER_DIR_INO, "generation") => Some(GENERATION_INO),
            (PROVIDER_DIR_INO, "measurements") => Some(MEASUREMENTS_DIR_INO),
            (PROVIDER_DIR_INO, "ccel") => Some(CCEL_INO),
            (PROVIDER_DIR_INO, TDX_GUEST_NAME) => Some(TDX_GUEST_INO),
            (MEASUREMENTS_DIR_INO, "rtmr0:sha384") => Some(RTMR0_INO),
            (MEASUREMENTS_DIR_INO, "rtmr1:sha384") => Some(RTMR0_INO + 1),
            (MEASUREMENTS_DIR_INO, "rtmr2:sha384") => Some(RTMR0_INO + 2),
            (MEASUREMENTS_DIR_INO, "rtmr3:sha384") => Some(RTMR0_INO + 3),
            _ => None,
        }
    }
}

impl Filesystem for TdxSimulatorFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        match Self::lookup_ino(parent.0, name).and_then(|ino| self.attr(ino)) {
            Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.attr(ino.0) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let ino = ino.0;
        let truncatable = ino == INBLOB_INO || (RTMR0_INO..=11).contains(&ino);
        if truncatable
            && changes.size == Some(0)
            && changes.mode.is_none()
            && changes.uid.is_none()
            && changes.gid.is_none()
            && changes.flags.is_none()
        {
            match self.attr(ino) {
                Some(attr) => reply.attr(&TTL, &attr),
                None => reply.error(Errno::ENOENT),
            }
        } else {
            reply.error(Errno::EACCES);
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let entries: Vec<(u64, FileType, &str)> = match ino.0 {
            ROOT_INO => vec![
                (ROOT_INO, FileType::Directory, "."),
                (ROOT_INO, FileType::Directory, ".."),
                (PROVIDER_DIR_INO, FileType::Directory, PROVIDER_NAME),
            ],
            PROVIDER_DIR_INO => vec![
                (PROVIDER_DIR_INO, FileType::Directory, "."),
                (ROOT_INO, FileType::Directory, ".."),
                (PROVIDER_INO, FileType::RegularFile, "provider"),
                (INBLOB_INO, FileType::RegularFile, "inblob"),
                (OUTBLOB_INO, FileType::RegularFile, "outblob"),
                (GENERATION_INO, FileType::RegularFile, "generation"),
                (MEASUREMENTS_DIR_INO, FileType::Directory, "measurements"),
                (CCEL_INO, FileType::RegularFile, "ccel"),
                (TDX_GUEST_INO, FileType::RegularFile, TDX_GUEST_NAME),
            ],
            MEASUREMENTS_DIR_INO => vec![
                (MEASUREMENTS_DIR_INO, FileType::Directory, "."),
                (PROVIDER_DIR_INO, FileType::Directory, ".."),
                (RTMR0_INO, FileType::RegularFile, "rtmr0:sha384"),
                (RTMR0_INO + 1, FileType::RegularFile, "rtmr1:sha384"),
                (RTMR0_INO + 2, FileType::RegularFile, "rtmr2:sha384"),
                (RTMR0_INO + 3, FileType::RegularFile, "rtmr3:sha384"),
            ],
            _ => {
                reply.error(Errno::ENOTDIR);
                return;
            }
        };

        for (index, (entry_ino, kind, name)) in
            entries.into_iter().enumerate().skip(offset as usize)
        {
            if reply.add(INodeNo(entry_ino), (index + 1) as u64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if self.attr(ino.0).is_none() {
            reply.error(Errno::ENOENT);
        } else {
            reply.opened(FileHandle(0), FopenFlags::FOPEN_DIRECT_IO);
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(data) = self.state().content(ino.0) else {
            reply.error(Errno::EISDIR);
            return;
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= data.len() {
            reply.data(&[]);
            return;
        }
        let end = start.saturating_add(size as usize).min(data.len());
        reply.data(&data[start..end]);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if offset != 0 {
            reply.error(Errno::EINVAL);
            return;
        }
        let result = match ino.0 {
            INBLOB_INO => self.state().request_quote(data),
            ino @ RTMR0_INO..=11 => self.state().extend_rtmr((ino - RTMR0_INO) as usize, data),
            _ => {
                reply.error(Errno::EACCES);
                return;
            }
        };
        match result {
            Ok(()) => reply.written(data.len() as u32),
            Err(_) => reply.error(Errno::EINVAL),
        }
    }

    fn ioctl(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: IoctlFlags,
        cmd: u32,
        in_data: &[u8],
        _out_size: u32,
        reply: ReplyIoctl,
    ) {
        if ino.0 != TDX_GUEST_INO || cmd != TDX_CMD_GET_REPORT0 {
            reply.error(Errno::ENOTTY);
            return;
        }
        let Some(report_data) = in_data.first_chunk::<64>() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.state().make_tdreport(*report_data) {
            Ok(report) => reply.ioctl(0, &[report_data.as_slice(), &report].concat()),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }
}

pub(crate) fn ensure_configfs_mount(mountpoint: &Path) -> Result<()> {
    if mountpoint != Path::new(TDX_DEFAULT_MOUNTPOINT) {
        std::fs::create_dir_all(mountpoint)
            .with_context(|| format!("failed to create {}", mountpoint.display()))?;
        return Ok(());
    }

    if !mountpoint.is_dir() {
        let flags = nix::mount::MsFlags::MS_NOSUID
            | nix::mount::MsFlags::MS_NODEV
            | nix::mount::MsFlags::MS_NOEXEC;
        if let Err(error) = nix::mount::mount(
            Some("configfs"),
            "/sys/kernel/config",
            Some("configfs"),
            flags,
            None::<&str>,
        ) {
            if error != nix::errno::Errno::EBUSY {
                return Err(error).context("failed to mount configfs");
            }
        }
    }
    // configfs rejects arbitrary directories when no kernel TSM provider has
    // registered the `tsm` subsystem. In a no-TEE development guest the
    // simulator is that provider, so shadow the otherwise-empty configfs with
    // a private tmpfs and create the userspace ABI hierarchy there.
    if let Err(error) = std::fs::create_dir_all(mountpoint) {
        if !matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
            return Err(error)
                .with_context(|| format!("failed to create {}", mountpoint.display()));
        }
        let flags = nix::mount::MsFlags::MS_NOSUID
            | nix::mount::MsFlags::MS_NODEV
            | nix::mount::MsFlags::MS_NOEXEC;
        nix::mount::mount(
            Some("dstack-tee-simulator"),
            "/sys/kernel/config",
            Some("tmpfs"),
            flags,
            Some("mode=0755"),
        )
        .context("failed to mount simulator configfs shadow")?;
        std::fs::create_dir_all(mountpoint)
            .with_context(|| format!("failed to create {}", mountpoint.display()))?;
    }
    if !mountpoint.is_dir() {
        bail!(
            "tsm report mountpoint is unavailable: {}",
            mountpoint.display()
        );
    }
    Ok(())
}

fn mounted_provider_exists() -> bool {
    [TDX_GUEST_DEVICE, "/dev/sev-guest"]
        .iter()
        .any(|path| Path::new(path).exists())
}

/// Linux TDX/TSM ABI backend for the generic TEE simulator lifecycle.
pub(crate) struct TdxBackend;

impl TeeBackend for TdxBackend {
    type Fs = TdxSimulatorFs;

    const PLATFORM: &'static str = "tdx";
    const DEFAULT_MOUNTPOINT: &'static str = TDX_DEFAULT_MOUNTPOINT;

    fn create_filesystem(config: &TeeSimulatorConfig) -> Result<Self::Fs> {
        let seed = config
            .mock_attestation_seed
            .as_deref()
            .context("tee_simulator.mock_attestation_seed is required")?;
        let generator = Arc::new(TdxGenerator::from_seed(mock_attestation::parse_seed(
            seed,
        )?)?);
        TdxSimulatorFs::new(generator, config.vm_config.as_deref())
    }

    fn prepare_mountpoint(mountpoint: &Path) -> Result<()> {
        ensure_configfs_mount(mountpoint)
    }

    fn publish_device(mountpoint: &Path) -> Result<()> {
        let target = mountpoint.join(PROVIDER_NAME).join(TDX_GUEST_NAME);
        if fs_err::read_link(TDX_GUEST_DEVICE).is_ok_and(|link| link == target) {
            return Ok(());
        }
        fs_err::os::unix::fs::symlink(target, TDX_GUEST_DEVICE)
            .context("failed to publish the simulated TDX guest device")
    }

    fn real_tee_available() -> bool {
        mounted_provider_exists()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcap_qvl::quote::Quote;

    #[test]
    fn configured_ccel_uses_generated_acpi_digests() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../verifier/fixtures/tdx-lite-getquote.json"
        ))
        .unwrap();
        let vm_config_json = fixture["vm_config"].as_str().unwrap();
        let vm_config: VmConfig = serde_json::from_str(vm_config_json).unwrap();
        let measurement = vm_config
            .tdx_measurement
            .as_ref()
            .unwrap()
            .decode_measurement()
            .unwrap();
        let expected =
            dstack_mr::tdx::expected_rtmr0_acpi_hashes(&vm_config, measurement.tdvf.ovmf_variant)
                .unwrap();

        let patched = ccel_for_config(CCEL_FIXTURE, Some(vm_config_json)).unwrap();
        let events = cc_eventlog::tdx::decode_ccel(&patched).unwrap();
        for (name, digest) in [
            (cc_eventlog::tdx::TDX_ACPI_LOADER_EVENT, expected.loader),
            (cc_eventlog::tdx::TDX_ACPI_RSDP_EVENT, expected.rsdp),
            (cc_eventlog::tdx::TDX_ACPI_TABLES_EVENT, expected.tables),
        ] {
            let event = events
                .iter()
                .find(|event| event.imr == 0 && event.event == name)
                .unwrap();
            assert_eq!(event.digest(), digest, "{name}");
        }
    }

    #[test]
    fn quote_tracks_report_data_and_rtmr_extensions() {
        let seed = [0x6b; 32];
        let mut state = SimulatorState::new(
            Arc::new(TdxGenerator::from_seed(seed).unwrap()),
            CCEL_FIXTURE,
            None,
        )
        .unwrap();
        let original_rtmr3 = state.rtmrs[3];
        let digest = [0x42; 48];
        state.extend_rtmr(3, &digest).unwrap();
        assert_ne!(state.rtmrs[3], original_rtmr3);

        let report_data = [0x5a; 64];
        state.request_quote(&report_data).unwrap();
        assert_eq!(state.generation, 1);

        let quote = Quote::parse(&state.outblob).unwrap();
        let report = quote.report.as_td10().unwrap();
        assert_eq!(report.report_data, report_data);
        assert_eq!(report.mr_config_id, [0u8; 48]);
        assert_eq!(report.rt_mr3, state.rtmrs[3]);
        assert_eq!(report.mr_owner, [0u8; 48]);

        let host = TdxGenerator::from_seed(seed).unwrap();
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        dcap_qvl::verify::QuoteVerifier::new(host.root_ca_der())
            .verify(&state.outblob, &host.sample_collateral().unwrap(), now)
            .unwrap();
        let wrong = TdxGenerator::from_seed([0x6c; 32]).unwrap();
        assert!(dcap_qvl::verify::QuoteVerifier::new(wrong.root_ca_der())
            .verify(&state.outblob, &host.sample_collateral().unwrap(), now)
            .is_err());
    }

    #[test]
    fn only_rtmr_two_and_three_are_extensible() {
        let mut state =
            SimulatorState::new(Arc::new(TdxGenerator::new().unwrap()), CCEL_FIXTURE, None)
                .unwrap();
        assert!(state.extend_rtmr(0, &[0u8; 48]).is_err());
        assert!(state.extend_rtmr(2, &[0u8; 48]).is_ok());
        assert!(state.extend_rtmr(3, &[0u8; 48]).is_ok());
        assert!(state.extend_rtmr(4, &[0u8; 48]).is_err());
        assert!(state.extend_rtmr(3, &[0u8; 47]).is_err());
    }

    #[test]
    fn state_updates_are_failure_atomic() {
        let mut state = SimulatorState::new(
            Arc::new(TdxGenerator::from_seed([0x71; 32]).unwrap()),
            CCEL_FIXTURE,
            None,
        )
        .unwrap();
        let original_quote = state.outblob.clone();
        let original_rtmr3 = state.rtmrs[3];

        assert!(state.request_quote(&[0x11; 63]).is_err());
        assert_eq!(state.generation, 0);
        assert_eq!(state.outblob, original_quote);

        assert!(state.extend_rtmr(3, &[0x22; 47]).is_err());
        assert_eq!(state.rtmrs[3], original_rtmr3);
        assert!(state.extend_rtmr(1, &[0x22; 48]).is_err());
        assert_eq!(state.rtmrs[1], replay_boot_rtmrs(CCEL_FIXTURE).unwrap()[1]);

        state.generation = i64::MAX;
        assert!(state.request_quote(&[0x33; 64]).is_err());
        assert_eq!(state.generation, i64::MAX);
        assert_eq!(state.outblob, original_quote);
        state.generation = 0;

        state.request_quote(&[0x33; 64]).unwrap();
        assert_eq!(state.generation, 1);
        assert_ne!(state.outblob, original_quote);
        state.extend_rtmr(3, &[0x44; 48]).unwrap();
        assert_ne!(state.rtmrs[3], original_rtmr3);
    }

    #[test]
    fn boot_rtmrs_replay_the_bundled_ccel() {
        let rtmrs = replay_boot_rtmrs(CCEL_FIXTURE).unwrap();
        assert!(rtmrs[..2].iter().all(|rtmr| *rtmr != [0u8; 48]));
        assert_eq!(rtmrs[3], [0u8; 48]);
    }
}
