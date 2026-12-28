// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! LUKS2 header validation and key epoch migration.
//! Fields validation does not inspect are not modeled; serde ignores them.
//! See <https://gitlab.com/cryptsetup/LUKS2-docs/blob/main/luks2_doc_wip.pdf>.

use std::{
    collections::HashMap,
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{bail, Context, Result};
use fs_err as fs;
use safe_write::safe_write_with_mode;
use scopeguard::defer;
use serde::{de::IgnoredAny, Deserialize};
use serde_with::{serde_as, DisplayFromStr};
use sha2::{Digest, Sha256};
use tracing::info;

/// Size of the binary header that precedes each JSON area.
const BINARY_HEADER_SIZE: u64 = 4096;

struct LuksHeader {
    pub magic: [u8; 6],
    pub version: u16,
    pub hdr_size: u64,
    pub seqid: u64,
    pub label: [u8; 48],
    pub csum_alg: [u8; 32],
    pub subsystem: [u8; 48],
    pub hdr_offset: u64,
    pub csum: [u8; 64],
}

/// Where the binary header stores its checksum.
const CSUM_RANGE: Range<usize> = 448..512;

/// The SHA-256 checksum of a header copy, as stored in its `csum` field.
fn luks_header_checksum(binary: &[u8], json_area: &[u8]) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hasher.update(&binary[..CSUM_RANGE.start]);
    hasher.update([0; CSUM_RANGE.end - CSUM_RANGE.start]);
    hasher.update(&binary[CSUM_RANGE.end..]);
    hasher.update(json_area);
    let mut csum = [0; 64];
    csum[..32].copy_from_slice(&hasher.finalize());
    csum
}

impl LuksHeader {
    /// Decodes the big-endian binary header.
    pub fn parse(data: &[u8]) -> Result<Self> {
        fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
            let bytes = data
                .get(offset..offset + N)
                .context("LUKS header is truncated")?;
            Ok(bytes.try_into()?)
        }
        Ok(Self {
            magic: field(data, 0)?,
            version: u16::from_be_bytes(field(data, 6)?),
            hdr_size: u64::from_be_bytes(field(data, 8)?),
            seqid: u64::from_be_bytes(field(data, 16)?),
            label: field(data, 24)?,
            csum_alg: field(data, 72)?,
            subsystem: field(data, 208)?,
            hdr_offset: u64::from_be_bytes(field(data, 256)?),
            csum: field(data, CSUM_RANGE.start)?,
        })
    }
}

#[derive(Deserialize)]
struct LuksJson {
    pub keyslots: HashMap<u8, LuksKeyslot>,
    pub tokens: HashMap<u8, LuksToken>,
    pub segments: HashMap<u8, LuksSegment>,
    pub digests: HashMap<u8, LuksDigest>,
    pub config: LuksConfig,
}

/// Type of the only token dstack writes: the KMS key epochs of one keyslot.
const ROOT_EPOCH_TOKEN_TYPE: &str = "dstack-kms";

#[derive(Deserialize)]
struct LuksToken {
    #[serde(rename = "type")]
    pub kind: String,
    pub keyslots: Vec<String>,
    #[serde(default)]
    pub root_epoch: Option<u32>,
    #[serde(default)]
    pub app_epoch: u32,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksKeyslot {
    Luks2 {
        key_size: u16,
        area: LuksArea,
        kdf: LuksKdf,
        af: LuksAf,
        #[serde(default)]
        priority: Option<IgnoredAny>,
    },
}

#[serde_as]
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksArea {
    Raw {
        encryption: String,
        key_size: u32,
        #[serde_as(as = "DisplayFromStr")]
        offset: u64,
        #[serde_as(as = "DisplayFromStr")]
        size: u64,
    },
}

/// Salt and iterations are left unchecked on purpose: the passphrase is
/// high-entropy and KMS-derived, so attacker-chosen values buy nothing without
/// it (see security report #552).
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksKdf {
    Pbkdf2 {
        hash: String,
    },
    #[serde(other)]
    Unsupported,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksAf {
    Luks1 { hash: String, stripes: u16 },
}

#[serde_as]
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksSegment {
    Crypt {
        #[serde_as(as = "DisplayFromStr")]
        offset: u64,
        size: String,
        #[serde_as(as = "DisplayFromStr")]
        iv_tweak: u64,
        encryption: String,
        sector_size: u16,
        #[serde(default)]
        integrity: Option<IgnoredAny>,
        #[serde(default)]
        flags: Option<IgnoredAny>,
    },
}

#[serde_as]
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LuksDigest {
    Pbkdf2 {
        #[serde_as(as = "Vec<DisplayFromStr>")]
        keyslots: Vec<u8>,
        #[serde_as(as = "Vec<DisplayFromStr>")]
        segments: Vec<u8>,
        hash: String,
        salt: String,
        digest: String,
    },
}

#[serde_as]
#[derive(Deserialize)]
struct LuksConfig {
    #[serde_as(as = "DisplayFromStr")]
    pub keyslots_size: u64,
    #[serde(default)]
    pub flags: Option<IgnoredAny>,
    #[serde(default)]
    pub requirements: Option<IgnoredAny>,
}

macro_rules! const_pad {
    ($s:expr, $len:expr) => {
        const {
            assert!($s.len() <= $len, "The s is too long");
            let mut padded: [u8; $len] = [0; $len];
            let mut i = 0;
            while i < $s.len() {
                padded[i] = $s[i];
                i += 1;
            }
            padded
        }
    };
}

pub(super) const PAYLOAD_OFFSET: u64 = 16777216;

/// Encryption sector size of the payload. Unless told, cryptsetup picks 4096
/// for a disk that reports 4096-byte sectors.
const SECTOR_SIZE: u16 = 512;

fn cryptsetup(args: &[&str], device: &Path) -> Command {
    let mut command = Command::new("cryptsetup");
    command.args(args).arg(device);
    command
}

/// The command that formats `device` the way validation requires, with
/// [`LUKS_INITIALIZING_LABEL`] set. It reads the key from stdin.
pub(super) fn luks_format_command(device: &Path) -> Command {
    let offset = (PAYLOAD_OFFSET / 512).to_string();
    let sector_size = SECTOR_SIZE.to_string();
    let args = [
        "luksFormat",
        "--type",
        "luks2",
        "--offset",
        &offset,
        "--sector-size",
        &sector_size,
        "--cipher",
        "aes-xts-plain64",
        "--pbkdf",
        "pbkdf2",
        "--label",
        LUKS_INITIALIZING_LABEL,
        "-d-",
    ];
    cryptsetup(&args, device)
}

/// Run `command` with `input` on stdin and return its exit code.
fn run_with_input(mut command: Command, input: &[u8]) -> Result<Option<i32>> {
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to start cryptsetup")?;
    child
        .stdin
        .take()
        .context("cryptsetup stdin is unavailable")?
        .write_all(input)
        .context("failed to write to cryptsetup")?;
    Ok(child
        .wait()
        .context("failed to wait for cryptsetup")?
        .code())
}

/// Record in the LUKS header at `device` that keyslot `slot` holds the key of
/// `epoch` and `app_epoch`.
pub(super) fn write_luks_epochs(device: &Path, slot: u8, epoch: u32, app_epoch: u32) -> Result<()> {
    let token = serde_json::json!({
        "type": ROOT_EPOCH_TOKEN_TYPE,
        "keyslots": [slot.to_string()],
        "root_epoch": epoch,
        "app_epoch": app_epoch,
    });
    let args = ["token", "import", "--token-id", "0", "--token-replace"];
    let code = run_with_input(cryptsetup(&args, device), token.to_string().as_bytes())?;
    if code != Some(0) {
        bail!("failed to record root epoch {epoch} in the LUKS header: {code:?}");
    }
    Ok(())
}

/// Size of the area `luksFormat` writes both header copies to.
const HEADER_AREA_SIZE: usize = 2 * 16384;

/// Whether the header area is all zeros.
pub(super) fn is_luks_header_area_blank(device: &Path) -> Result<bool> {
    let mut area = [0; HEADER_AREA_SIZE];
    fs::File::open(device)?.read_exact(&mut area)?;
    Ok(area.iter().all(|byte| *byte == 0))
}

/// Zero the header area of a disk that is about to be formatted.
///
/// `luksFormat` erases the signatures of an old header about a second before it
/// stores its own. A crash in between must leave a blank header area, which
/// `setup` formats, and not a damaged header, which it refuses.
pub(super) fn clear_luks_header_area(device: &Path) -> Result<()> {
    let mut device = fs::OpenOptions::new().write(true).open(device)?;
    device.write_all(&[0; HEADER_AREA_SIZE])?;
    device.sync_all()?;
    Ok(())
}

/// Back up the LUKS header of `device` to `header` and validate the copy.
pub(super) fn load_luks_header(device: &Path, header: &Path) -> Result<LuksHeaderState> {
    if header.exists() {
        fs::remove_file(header)?;
    }
    // cryptsetup first repairs a header copy that a crash left torn or outdated.
    let status = Command::new("cryptsetup")
        .args(["luksHeaderBackup", "--header-backup-file"])
        .arg(header)
        .arg(device)
        .status()
        .context("failed to start cryptsetup luksHeaderBackup")?;
    if !status.success() {
        bail!("failed to back up the LUKS header");
    }
    // cryptsetup leaves the copy read-only; a migration updates it in place.
    fs::set_permissions(header, PermissionsExt::from_mode(0o600))?;
    validate_luks2_headers(fs::File::open(header)?).context("failed to validate the LUKS2 header")
}

/// Validate `header` after cryptsetup changed it. Re-keying must keep the
/// volume key of `before`.
fn reload_luks_header(header: &Path, before: &LuksHeaderState) -> Result<LuksHeaderState> {
    let state = validate_luks2_headers(fs::File::open(header)?)
        .context("failed to validate the updated LUKS2 header")?;
    if state.volume_key_digest != before.volume_key_digest {
        bail!("the LUKS volume key changed");
    }
    Ok(state)
}

/// The parts of a `len`-byte LUKS header in the order they are written to the
/// disk: the keyslot areas, then each header copy. A new keyslot is then
/// complete before a header names it, and a removed one stays named, to be
/// removed again after a crash, until its area is wiped.
fn store_order(hdr_size: usize, len: usize) -> [Range<usize>; 3] {
    [2 * hdr_size..len, 0..hdr_size, hdr_size..2 * hdr_size]
}

/// Write the validated `header` to `device`, flushing after each part, so that
/// a crash leaves one header copy intact as a cryptsetup metadata update does.
/// `luksHeaderRestore` writes everything at once.
fn store_luks_header(device: &Path, header: &Path) -> Result<()> {
    let data = fs::read(header)?;
    if data.len() as u64 > PAYLOAD_OFFSET {
        bail!("the LUKS header overlaps the encrypted payload");
    }
    let hdr_size = LuksHeader::parse(&data)?.hdr_size as usize;
    let mut device = fs::OpenOptions::new().write(true).open(device)?;
    for range in store_order(hdr_size, data.len()) {
        let offset = range.start as u64;
        let chunk = data.get(range).context("LUKS header is truncated")?;
        device.seek(SeekFrom::Start(offset))?;
        device.write_all(chunk)?;
        device.sync_all()?;
    }
    Ok(())
}

/// The keyslot of the validated `header` that `key` unlocks.
fn unlocked_keyslot(header: &Path, state: &LuksHeaderState, key: &str) -> Result<Option<u8>> {
    for &slot in &state.keyslots {
        if unlocks(header, slot, key)? {
            return Ok(Some(slot));
        }
    }
    Ok(None)
}

/// Whether `key` unlocks keyslot `slot` of the validated `header`.
fn unlocks(header: &Path, slot: u8, key: &str) -> Result<bool> {
    let slot_arg = slot.to_string();
    let test = cryptsetup(
        &["open", "--test-passphrase", "--key-slot", &slot_arg, "-d-"],
        header,
    );
    match run_with_input(test, key.as_bytes())? {
        Some(0) => Ok(true),
        // No key available with this passphrase.
        Some(2) => Ok(false),
        code => bail!("failed to test the LUKS passphrase: {code:?}"),
    }
}

/// Add `new_key` in keyslot `slot` of `header`, authorized by `old_key`. The
/// old key is written next to `header`, which must be in a private in-memory
/// directory.
fn add_luks_key(header: &Path, old_key: &str, new_key: &str, slot: u8) -> Result<()> {
    let old_file = header.with_file_name("old-key");
    defer! {
        fs::remove_file(&old_file).ok();
    }
    safe_write_with_mode(&old_file, old_key, 0o600)?;
    let slot = slot.to_string();
    let args = [
        "luksAddKey",
        "--batch-mode",
        "--pbkdf",
        "pbkdf2",
        "--new-key-slot",
        &slot,
    ];
    let mut command = cryptsetup(&args, header);
    command.arg("--key-file").arg(&old_file);
    if run_with_input(command, new_key.as_bytes())? != Some(0) {
        bail!("cryptsetup luksAddKey failed");
    }
    Ok(())
}

fn kill_luks_slot(header: &Path, slot: u8) -> Result<()> {
    let status = cryptsetup(&["luksKillSlot", "--batch-mode"], header)
        .arg(slot.to_string())
        .stdin(Stdio::null())
        .status()
        .context("failed to start cryptsetup luksKillSlot")?;
    if !status.success() {
        bail!("failed to remove LUKS keyslot {slot}");
    }
    Ok(())
}

/// Record on `device` that keyslot `slot` of `header` holds the key of
/// `target`, along with the keyslot itself if it was just added.
fn record_luks_epochs(
    device: &Path,
    header: &Path,
    state: &LuksHeaderState,
    slot: u8,
    target: (u32, u32),
) -> Result<LuksHeaderState> {
    info!("recording epochs {target:?} in keyslot {slot} of the data disk");
    write_luks_epochs(header, slot, target.0, target.1)?;
    let state = reload_luks_header(header, state)?;
    if state.recorded() != (Some(slot), Some(target.0), target.1) {
        bail!("the updated LUKS header does not record epochs {target:?}");
    }
    store_luks_header(device, header)
        .context("failed to store the new data disk key; the disk header may be partly written")?;
    Ok(state)
}

/// Bring the data disk to the `target` epochs, so that `key` unlocks its only
/// keyslot and the token records `target`.
///
/// The disk is written twice: first with the new key and the token recording
/// it, then without the old keyslot. The recorded keyslot thus stays usable
/// whatever a crash interrupts, and the next boot finishes from there. If
/// another rotation came first, `key` unlocks neither keyslot; the migration
/// then restarts from the recorded one. `old_key` is only called when `key`
/// unlocks no keyslot. An unrotated epoch-0 disk is never tagged, so it stays
/// readable by older OS images.
///
/// `header` holds the validated in-memory copy of `state`. Every change is
/// made to that copy, validated, and only then written to `device`, which is
/// never read again, so what is opened is what was validated.
pub(super) async fn sync_luks_epochs<F, Fut>(
    device: &Path,
    header: &Path,
    mut state: LuksHeaderState,
    key: &str,
    target: (u32, u32),
    old_key: F,
) -> Result<LuksHeaderState>
where
    F: FnOnce(u32, u32) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let stored = (state.root_epoch.unwrap_or(0), state.app_epoch);
    if stored.0 > target.0 || stored.1 > target.1 {
        bail!("the data disk epochs {stored:?} exceed current {target:?}");
    }
    let slot = match unlocked_keyslot(header, &state, key)? {
        Some(slot) => slot,
        None => {
            if stored == target {
                bail!("the data disk key does not unlock epochs {target:?}");
            }
            // The keyslot holding the recorded epochs; a disk without a token
            // is epoch 0 in slot 0.
            let old_slot = state.token_keyslot.unwrap_or(0);
            if !state.keyslots.contains(&old_slot) {
                bail!("the recorded LUKS keyslot {old_slot} does not exist");
            }
            info!("re-keying the data disk from epochs {stored:?} to {target:?}");
            let old_key = old_key(stored.0, stored.1).await?;
            if !unlocks(header, old_slot, &old_key)? {
                bail!(
                    "the key of epochs {stored:?} does not unlock the recorded keyslot {old_slot}"
                );
            }
            // A migration interrupted before a later rotation leaves a second
            // keyslot whose epochs were never recorded, or are no longer the
            // recorded ones. Drop it, now that the recorded key is confirmed,
            // to make room for the current key.
            for &stale in state.keyslots.iter().filter(|&&slot| slot != old_slot) {
                kill_luks_slot(header, stale)?;
            }
            add_luks_key(header, &old_key, key, old_slot ^ 1)?;
            state = reload_luks_header(header, &state)?;
            unlocked_keyslot(header, &state, key)?
                .context("the added LUKS keyslot does not unlock with the data disk key")?
        }
    };
    let recorded = if target == (0, 0) && state.token_keyslot.is_none() {
        if slot != 0 {
            bail!("the data disk records no epochs, but its key unlocks keyslot {slot}");
        }
        (None, None, 0)
    } else {
        (Some(slot), Some(target.0), target.1)
    };
    // Always the case after adding the key, which only happens when the disk
    // is not at `target` yet.
    if state.recorded() != recorded {
        state = record_luks_epochs(device, header, &state, slot, target)?;
    }
    if state.keyslots != [slot] {
        for &stale in state.keyslots.iter().filter(|&&stale| stale != slot) {
            info!("removing LUKS keyslot {stale} from the data disk");
            kill_luks_slot(header, stale)?;
        }
        state = reload_luks_header(header, &state)?;
        if state.keyslots != [slot] || state.recorded() != recorded {
            bail!("the updated LUKS header is not at epochs {target:?} in keyslot {slot} alone");
        }
        store_luks_header(device, header).context(
            "failed to remove the old data disk key; the disk header may be partly written",
        )?;
    }
    Ok(state)
}

/// Set by luksFormat and cleared once the filesystem exists, except on an
/// ephemeral disk. A disk still carrying it holds no data to keep: its
/// initialization was interrupted, or its random key is gone.
pub(super) const LUKS_INITIALIZING_LABEL: &str = "dstack-initializing";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LuksHeaderState {
    /// The header carries [`LUKS_INITIALIZING_LABEL`].
    pub(super) initializing: bool,
    /// Root epoch recorded in the dstack token; `None` means epoch 0.
    pub(super) root_epoch: Option<u32>,
    pub(super) app_epoch: u32,
    /// Keyslot the dstack token records the epochs of.
    pub(super) token_keyslot: Option<u8>,
    /// Sorted keyslot ids; a second one exists only mid-migration. Empty only
    /// with `initializing`, if luksFormat stopped before it added a keyslot.
    pub(super) keyslots: Vec<u8>,
    /// Salt and digest that commit to the volume key.
    pub(super) volume_key_digest: (String, String),
}

impl LuksHeaderState {
    /// The dstack token: its keyslot, root epoch and app epoch.
    fn recorded(&self) -> (Option<u8>, Option<u32>, u32) {
        (self.token_keyslot, self.root_epoch, self.app_epoch)
    }

    /// Whether the disk has to be formatted, as the initializing label says.
    /// Right after a format (`formatted`) the label is still set. A header
    /// without keyslots is then not the one `luksFormat` left.
    pub(super) fn needs_format(&self, formatted: bool) -> Result<bool> {
        if self.initializing && !formatted {
            return Ok(true);
        }
        if self.keyslots.is_empty() {
            bail!("the LUKS header was replaced after formatting the data disk");
        }
        Ok(false)
    }
}

/// Both header copies must be intact and the same, so that cryptsetup has no
/// reason to use anything but what is validated here.
pub(super) fn validate_luks2_headers(mut reader: impl std::io::Read) -> Result<LuksHeaderState> {
    let primary = validate_single_luks2_header(&mut reader, 0)?;
    let secondary = validate_single_luks2_header(&mut reader, 1)?;
    if primary != secondary {
        bail!("LUKS header copies disagree");
    }
    Ok(primary.0)
}

/// Returns the state of a header copy with its size, sequence id and JSON area.
fn validate_single_luks2_header(
    mut reader: impl std::io::Read,
    hdr_ind: u64,
) -> Result<(LuksHeaderState, u64, u64, Vec<u8>)> {
    let mut hdr_data = vec![0u8; BINARY_HEADER_SIZE as usize];
    reader
        .read_exact(&mut hdr_data)
        .context("Failed to read LUKS header")?;
    let LuksHeader {
        magic,
        version,
        hdr_size,
        seqid,
        label,
        csum_alg,
        subsystem,
        hdr_offset,
        csum,
    } = LuksHeader::parse(&hdr_data).context("Failed to decode LUKS header")?;

    let expected_magic = match hdr_ind {
        0 => [76, 85, 75, 83, 186, 190],
        1 => [83, 75, 85, 76, 186, 190],
        _ => bail!("Invalid LUKS header index: {hdr_ind}"),
    };
    if magic != expected_magic {
        bail!("Invalid LUKS magic: {magic:?}");
    }
    if version != 2 {
        bail!("Invalid LUKS version: {version}");
    }
    let initializing = label == const_pad!(LUKS_INITIALIZING_LABEL.as_bytes(), 48);
    if !initializing && label != [0; 48] {
        bail!("Invalid LUKS label: {:?}", label);
    }
    if csum_alg != const_pad!(b"sha256", 32) {
        bail!("Invalid LUKS checksum algorithm");
    }
    if subsystem != [0; 48] {
        bail!("Invalid LUKS subsystem");
    }
    if hdr_offset != hdr_ind * hdr_size {
        bail!("Invalid LUKS header offset: {hdr_offset}");
    }
    // The sizes cryptsetup accepts; it looks for the secondary copy at these.
    if !hdr_size.is_power_of_two() || !(0x4000..=0x40_0000).contains(&hdr_size) {
        bail!("Invalid LUKS header size: {hdr_size}");
    }

    // Check JSON
    let json_size = hdr_size - BINARY_HEADER_SIZE;
    let mut jsn_data = vec![0u8; json_size as usize];
    reader
        .read_exact(&mut jsn_data)
        .context("Failed to read LUKS JSON")?;
    if csum != luks_header_checksum(&hdr_data, &jsn_data) {
        bail!("Invalid LUKS header checksum");
    }
    let json_end = jsn_data
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(jsn_data.len());

    let LuksJson {
        keyslots,
        tokens,
        segments,
        digests,
        config:
            LuksConfig {
                keyslots_size,
                flags,
                requirements,
            },
    } = serde_json::from_slice(&jsn_data[..json_end]).context("Failed to decode LUKS JSON")?;

    let mut keyslot_ids: Vec<u8> = keyslots.keys().copied().collect();
    keyslot_ids.sort_unstable();
    match keyslot_ids[..] {
        [0] | [1] | [0, 1] => {}
        // luksFormat stores the header seconds before it adds the keyslot. A
        // crash in between leaves a disk without data, to be formatted again.
        [] if initializing => {}
        _ => bail!("Invalid LUKS keyslots"),
    }
    let (root_epoch, app_epoch, token_keyslot) = match tokens.len() {
        0 => (None, 0, None),
        1 => {
            let token = tokens.get(&0).context("Invalid LUKS token id")?;
            let slot = match &token.keyslots[..] {
                [slot] => slot.parse::<u8>().ok(),
                _ => None,
            };
            if token.kind != ROOT_EPOCH_TOKEN_TYPE
                || !slot.is_some_and(|s| keyslots.contains_key(&s))
            {
                bail!("Invalid LUKS token");
            }
            let root_epoch = token.root_epoch.context("LUKS token has no root epoch")?;
            (Some(root_epoch), token.app_epoch, slot)
        }
        _ => bail!("Invalid LUKS tokens"),
    };
    if segments.len() != 1 {
        bail!("Invalid LUKS segments");
    }
    if digests.len() != 1 {
        bail!("Invalid LUKS digests");
    }
    if keyslots_size % 4096 != 0 {
        bail!("Invalid LUKS keyslots size: {keyslots_size}");
    }
    if flags.is_some() {
        bail!("Invalid LUKS flags");
    }
    if requirements.is_some() {
        bail!("Invalid LUKS requirements");
    }

    for keyslot in keyslots.values() {
        let LuksKeyslot::Luks2 {
            key_size,
            area:
                LuksArea::Raw {
                    encryption,
                    key_size: area_key_size,
                    offset,
                    size,
                },
            kdf,
            af:
                LuksAf::Luks1 {
                    hash: af_hash,
                    stripes,
                },
            priority,
        } = keyslot;
        if encryption != "aes-xts-plain64" {
            bail!("Invalid LUKS keyslot encryption: {encryption}");
        }
        // Pin where the encrypted key material is read from. The binary area
        // must sit between the two header copies and the encrypted payload;
        // otherwise a host with raw disk access could redirect it elsewhere.
        let area_end = offset.checked_add(*size);
        if *offset < 2 * hdr_size || area_end.is_none_or(|end| end > PAYLOAD_OFFSET) {
            bail!("Invalid LUKS keyslot area: offset={offset} size={size}");
        }
        if *key_size != 64 {
            bail!("Invalid LUKS keyslot key size: {key_size}");
        }
        if *area_key_size != 64 {
            bail!("Invalid LUKS keyslot key size: {area_key_size}");
        }
        let LuksKdf::Pbkdf2 { hash: kdf_hash } = kdf else {
            bail!("Invalid LUKS keyslot KDF");
        };
        if kdf_hash != "sha256" {
            bail!("Invalid LUKS keyslot hash: {kdf_hash}");
        }
        if af_hash != "sha256" {
            bail!("Invalid LUKS keyslot hash: {af_hash}");
        }
        if *stripes != 4000 {
            bail!("Invalid LUKS keyslot stripes: {stripes}");
        }
        if priority.is_some() {
            bail!("Invalid LUKS keyslot priority");
        }
    }

    {
        let LuksSegment::Crypt {
            offset,
            size,
            iv_tweak,
            encryption,
            sector_size,
            integrity,
            flags,
        } = segments.get(&0).context("no LUKS segment")?;
        if *offset != PAYLOAD_OFFSET {
            bail!("Invalid LUKS segment offset");
        }
        if size != "dynamic" {
            bail!("Invalid LUKS segment size");
        }
        if *iv_tweak != 0 {
            bail!("Invalid LUKS segment IV tweak");
        }
        if encryption != "aes-xts-plain64" {
            bail!("Invalid LUKS segment encryption");
        }
        if *sector_size != SECTOR_SIZE {
            bail!("Invalid LUKS segment sector size");
        }
        if integrity.is_some() {
            bail!("Invalid LUKS segment integrity");
        }
        if flags.is_some() {
            bail!("Invalid LUKS segment flags");
        }
    }
    let volume_key_digest = {
        let LuksDigest::Pbkdf2 {
            keyslots,
            segments,
            hash,
            salt,
            digest,
        } = digests.get(&0).context("no LUKS digest")?;
        if hash != "sha256" {
            bail!("Invalid LUKS digest hash: {hash}");
        }
        let mut keyslots = keyslots.clone();
        keyslots.sort_unstable();
        if keyslots != keyslot_ids {
            bail!("Invalid LUKS digest keyslots: {keyslots:?}");
        }
        if segments != &[0] {
            bail!("Invalid LUKS digest segments: {segments:?}");
        }
        (salt.clone(), digest.clone())
    };
    let state = LuksHeaderState {
        initializing,
        root_epoch,
        app_epoch,
        token_keyslot,
        keyslots: keyslot_ids,
        volume_key_digest,
    };
    Ok((state, hdr_size, seqid, jsn_data))
}

/// Recompute the checksum of both header copies after a test changed them.
#[cfg(test)]
fn seal_luks_header(header: &mut [u8]) {
    let hdr_size = LuksHeader::parse(header).unwrap().hdr_size as usize;
    for copy in header[..2 * hdr_size].chunks_mut(hdr_size) {
        let (binary, json_area) = copy.split_at_mut(BINARY_HEADER_SIZE as usize);
        let csum = luks_header_checksum(binary, json_area);
        binary[CSUM_RANGE].copy_from_slice(&csum);
    }
}

#[test]
fn test_validate_luks2_header_rejects_copies_cryptsetup_would_not_use() {
    let good = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    let hdr_size = LuksHeader::parse(&good).unwrap().hdr_size as usize;
    for copy in [0, hdr_size] {
        let mut header = good.clone();
        header[copy + CSUM_RANGE.start] ^= 1;
        let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
        assert!(error.to_string().contains("Invalid LUKS header checksum"));

        // A newer sequence id makes cryptsetup prefer this copy.
        let mut header = good.clone();
        header[copy + 23] ^= 1;
        seal_luks_header(&mut header);
        let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
        assert!(error.to_string().contains("LUKS header copies disagree"));
    }
}

#[test]
fn test_validate_luks2_header_rejects_epochs_recorded_in_one_copy() {
    let good = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    let hdr_size = LuksHeader::parse(&good).unwrap().hdr_size as usize;
    let mut with_epochs = good.clone();
    let patched = patch_luks_json(
        &mut with_epochs,
        br#""tokens":{}"#,
        br#""tokens":{"0":{"type":"dstack-kms","keyslots":["0"],"root_epoch":2}}"#,
    );
    assert_eq!(patched, 2, "expected to patch both header copies");
    assert!(validate_luks2_headers(&mut &with_epochs[..]).is_ok());
    for copy in [0, hdr_size] {
        let mut header = good.clone();
        header[copy..copy + hdr_size].copy_from_slice(&with_epochs[copy..copy + hdr_size]);
        let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
        assert!(error.to_string().contains("LUKS header copies disagree"));
    }
}

#[test]
fn test_validate_luks2_header() {
    let mut header_data = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    let state =
        validate_luks2_headers(&mut &header_data[..]).expect("Failed to validate LUKS2 header");
    assert_eq!(
        state,
        LuksHeaderState {
            initializing: false,
            root_epoch: None,
            app_epoch: 0,
            token_keyslot: None,
            keyslots: vec![0],
            volume_key_digest: (
                "5xbj7fsRQN+vF+1s0DyGqhGc2aXDPQvaO8QpFWlpQ4Q=".into(),
                "ZWQvalN7OLG5M+cL2bF16PTltWT9nvRewPFDjru5hSM=".into(),
            ),
        }
    );
    let hdr_size = LuksHeader::parse(&header_data).unwrap().hdr_size as usize;
    for copy in [0, hdr_size] {
        header_data[copy + 24..copy + 24 + LUKS_INITIALIZING_LABEL.len()]
            .copy_from_slice(LUKS_INITIALIZING_LABEL.as_bytes());
    }
    seal_luks_header(&mut header_data);
    assert!(
        validate_luks2_headers(&mut &header_data[..])
            .expect("Failed to validate LUKS2 header")
            .initializing
    );
    let header_data = include_bytes!("../../tests/fixtures/luks_header_cipher_null").to_vec();
    let error = validate_luks2_headers(&mut &header_data[..]).unwrap_err();
    assert!(error
        .to_string()
        .contains("Invalid LUKS keyslot encryption"));
}

#[test]
fn test_validate_luks2_header_rejects_out_of_range_keyslot_area() {
    // Redirect the keyslot binary area below the header region. Same length
    // so the surrounding header stays intact; "00768" parses to 768, which is
    // inside the header copies (< 2 * hdr_size) rather than the metadata gap.
    let mut header = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    let patched = patch_luks_json(&mut header, br#""offset":"32768""#, br#""offset":"00768""#);
    assert_eq!(patched, 2, "expected to patch both header copies");
    let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
    assert!(error.to_string().contains("Invalid LUKS keyslot area"));
}

/// Replace `needle` with `replacement` inside every LUKS JSON region, keeping
/// each region the same length by giving back trailing NUL padding.
#[cfg(test)]
fn patch_luks_json(header: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    assert!(replacement.len() >= needle.len());
    let grow = replacement.len() - needle.len();
    let mut patched = 0;
    let mut i = 0;
    while i + needle.len() <= header.len() {
        if &header[i..i + needle.len()] != needle {
            i += 1;
            continue;
        }
        let tail = &mut header[i..];
        let end = tail.iter().position(|b| *b == 0).expect("NUL padding");
        assert!(end + grow < tail.len(), "not enough NUL padding");
        tail.copy_within(needle.len()..end, replacement.len());
        tail[..replacement.len()].copy_from_slice(replacement);
        patched += 1;
        i += replacement.len();
    }
    seal_luks_header(header);
    patched
}

#[cfg(test)]
struct TestDisk {
    dir: tempfile::TempDir,
    image: std::path::PathBuf,
    header: std::path::PathBuf,
}

#[cfg(test)]
impl TestDisk {
    /// A disk formatted with `key` and recording `epochs`, or `None` without
    /// cryptsetup.
    fn new(key: &str, epochs: Option<(u32, u32)>) -> Option<Self> {
        if Command::new("cryptsetup")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("cryptsetup is unavailable; skipping");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("disk.img");
        let header = dir.path().join("header");
        fs::File::create(&image)
            .unwrap()
            .set_len(2 * PAYLOAD_OFFSET)
            .unwrap();
        // As in production, but with the label cleared and a key that is fast to
        // derive.
        let mut format = luks_format_command(&image);
        format.args(["--label=", "--pbkdf-force-iterations", "1000"]);
        assert_eq!(run_with_input(format, key.as_bytes()).unwrap(), Some(0));
        if let Some((root, app)) = epochs {
            write_luks_epochs(&image, 0, root, app).unwrap();
        }
        Some(Self { dir, image, header })
    }

    fn state(&self) -> LuksHeaderState {
        load_luks_header(&self.image, &self.header).unwrap()
    }

    fn unlocks(&self, key: &str) -> bool {
        let test = cryptsetup(&["open", "--test-passphrase", "-d-"], &self.image);
        run_with_input(test, key.as_bytes()).unwrap() == Some(0)
    }

    /// Add a key that, unlike one added by a migration, is fast to derive.
    fn add_key(&self, old: &str, new: &str, slot: u8) {
        let old_file = self.dir.path().join("add-key");
        fs::write(&old_file, old).unwrap();
        let slot = slot.to_string();
        let args = [
            "luksAddKey",
            "--batch-mode",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--new-key-slot",
            &slot,
            "--key-file",
        ];
        let mut command = Command::new("cryptsetup");
        command.args(args).arg(&old_file).arg(&self.image);
        assert_eq!(run_with_input(command, new.as_bytes()).unwrap(), Some(0));
    }

    /// Sync to `target`; `old` is the only key the KMS would hand out.
    async fn sync(
        &self,
        key: &str,
        target: (u32, u32),
        old: Option<(u32, u32, &str)>,
    ) -> Result<LuksHeaderState> {
        let old_key = |root, app| {
            let key = old
                .filter(|(r, a, _)| (*r, *a) == (root, app))
                .map(|(_, _, key)| key.to_owned())
                .context("the KMS does not serve this epoch");
            std::future::ready(key)
        };
        sync_luks_epochs(
            &self.image,
            &self.header,
            self.state(),
            key,
            target,
            old_key,
        )
        .await
    }

    fn assert_synced(&self, key: &str, target: (u32, u32), slot: u8) {
        let state = self.state();
        assert_eq!(state.keyslots, [slot]);
        assert_eq!(state.token_keyslot, Some(slot));
        assert_eq!(
            (state.root_epoch, state.app_epoch),
            (Some(target.0), target.1)
        );
        assert!(self.unlocks(key));
        assert!(!self.dir.path().join("old-key").exists());
    }
}

#[test]
fn test_validate_luks2_header_accepts_a_disk_just_formatted() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    // Left to itself, cryptsetup would pick 4096-byte sectors for this image.
    let format = luks_format_command(&disk.image);
    assert_eq!(run_with_input(format, b"k0").unwrap(), Some(0));
    assert!(disk.state().initializing);
}

#[tokio::test]
async fn test_luks_epoch_migration() {
    let Some(disk) = TestDisk::new("k1", Some((1, 0))) else {
        return;
    };
    disk.sync("k2", (2, 0), Some((1, 0, "k1"))).await.unwrap();
    disk.assert_synced("k2", (2, 0), 1);
    assert!(!disk.unlocks("k1"));
    disk.sync("k3", (2, 1), Some((2, 0, "k2"))).await.unwrap();
    disk.assert_synced("k3", (2, 1), 0);
    assert!(!disk.unlocks("k2"));
    // Already current: no key is requested.
    disk.sync("k3", (2, 1), None).await.unwrap();
    disk.assert_synced("k3", (2, 1), 0);
}

#[tokio::test]
async fn test_luks_epoch_migration_does_not_read_the_device_again() {
    let (Some(disk), Some(other)) = (
        TestDisk::new("k1", Some((1, 0))),
        TestDisk::new("k1", Some((1, 0))),
    ) else {
        return;
    };
    let state = disk.state();
    // The device changes after the copy was taken.
    let old_key = |_, _| {
        fs::copy(&other.image, &disk.image).unwrap();
        std::future::ready(Ok("k1".to_owned()))
    };
    let synced = sync_luks_epochs(
        &disk.image,
        &disk.header,
        state.clone(),
        "k2",
        (2, 0),
        old_key,
    )
    .await
    .unwrap();
    assert_eq!(synced.volume_key_digest, state.volume_key_digest);
    assert_ne!(other.state().volume_key_digest, state.volume_key_digest);
    // Both the copy the disk is opened with and the disk keep the volume key.
    let copy = validate_luks2_headers(fs::File::open(&disk.header).unwrap()).unwrap();
    assert_eq!(copy, synced);
    assert_eq!(disk.state(), synced);
    disk.assert_synced("k2", (2, 0), 1);
}

#[tokio::test]
async fn test_luks_epoch_migration_resumes_after_an_interrupted_store() {
    const BLOCK: usize = BINARY_HEADER_SIZE as usize;
    let Some(disk) = TestDisk::new("k1", Some((1, 0))) else {
        return;
    };
    let old = fs::read(&disk.image).unwrap();
    // The first store alone: the disk holds both keys and records the new one.
    disk.add_key("k1", "k2", 1);
    let state = disk.state();
    fs::write(&disk.image, &old).unwrap();
    record_luks_epochs(&disk.image, &disk.header, &state, 1, (2, 0)).unwrap();
    let state = disk.state();
    assert_eq!(state.keyslots, [0, 1]);
    assert_eq!(state.recorded(), (Some(1), Some(2), 0));
    assert!(disk.unlocks("k1") && disk.unlocks("k2"));
    let added = fs::read(&disk.image).unwrap();
    disk.sync("k2", (2, 0), None).await.unwrap();
    disk.assert_synced("k2", (2, 0), 1);
    let synced = fs::read(&disk.image).unwrap();

    let hdr_size = LuksHeader::parse(&old).unwrap().hdr_size as usize;
    let payload = PAYLOAD_OFFSET as usize;
    for (before, after) in [(&old, &added), (&added, &synced)] {
        let mut image = before.clone();
        for range in store_order(hdr_size, payload) {
            // Stop after the first block that changes, then after the range.
            let changed = range.clone().find(|&i| before[i] != after[i]).unwrap();
            for end in [(changed / BLOCK + 1) * BLOCK, range.end] {
                image[range.start..end].copy_from_slice(&after[range.start..end]);
                fs::write(&disk.image, &image).unwrap();
                let state = disk.state();
                let (slot, root) = (state.token_keyslot.unwrap(), state.root_epoch.unwrap());
                let recorded = format!("k{root}");
                assert!(unlocks(&disk.header, slot, &recorded).unwrap());
                // Boot at the same epochs, or after another rotation.
                for (key, target) in [("k2", (2, 0)), ("k3", (3, 0))] {
                    fs::write(&disk.image, &image).unwrap();
                    disk.sync(key, target, Some((root, 0, &recorded)))
                        .await
                        .unwrap();
                    let slot = if key == recorded { slot } else { slot ^ 1 };
                    disk.assert_synced(key, target, slot);
                    // No area still holds an earlier key, even for a header
                    // that names them all.
                    let mut wiped = fs::read(&disk.image).unwrap();
                    assert_eq!(wiped[payload..], old[payload..]);
                    wiped[..2 * hdr_size].copy_from_slice(&added[..2 * hdr_size]);
                    fs::write(&disk.image, &wiped).unwrap();
                    for earlier in ["k1", "k2"].into_iter().filter(|&k| k != key) {
                        assert!(!disk.unlocks(earlier), "{earlier} after {key}");
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn test_luks_epoch_migration_resumes_after_each_step() {
    // Crash after luksAddKey, then after the token import as well.
    for record in [false, true] {
        let Some(disk) = TestDisk::new("k1", Some((1, 0))) else {
            return;
        };
        disk.add_key("k1", "k2", 1);
        if record {
            write_luks_epochs(&disk.image, 1, 2, 0).unwrap();
        }
        disk.sync("k2", (2, 0), None).await.unwrap();
        disk.assert_synced("k2", (2, 0), 1);
        assert!(!disk.unlocks("k1"));
    }
}

#[tokio::test]
async fn test_luks_epoch_migration_resumes_after_a_later_rotation() {
    // Interrupted while migrating to epoch 1, then rotated to epoch 2 before
    // the next boot: the current key unlocks neither keyslot.
    for record in [false, true] {
        let Some(disk) = TestDisk::new("k0", None) else {
            return;
        };
        disk.add_key("k0", "k1", 1);
        let old = if record {
            write_luks_epochs(&disk.image, 1, 1, 0).unwrap();
            (1, 0, "k1")
        } else {
            (0, 0, "k0")
        };
        disk.sync("k2", (2, 0), Some(old)).await.unwrap();
        disk.assert_synced("k2", (2, 0), if record { 0 } else { 1 });
        assert!(!disk.unlocks("k0"));
        assert!(!disk.unlocks("k1"));
    }
}

#[tokio::test]
async fn test_luks_stale_keyslot_is_kept_until_the_recorded_key_is_confirmed() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    disk.add_key("k0", "k1", 1);
    let interrupted = disk.state();
    // The KMS denies the recorded epoch, or hands out a key that does not
    // unlock its keyslot: both keyslots stay.
    assert!(disk.sync("k2", (2, 0), None).await.is_err());
    let err = disk
        .sync("k2", (2, 0), Some((0, 0, "k1")))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("does not unlock the recorded keyslot 0"),
        "{err:#}"
    );
    assert_eq!(disk.state(), interrupted);
    assert!(disk.unlocks("k0") && disk.unlocks("k1"));
}

#[tokio::test]
async fn test_luks_epoch_migration_with_disagreeing_header_copies() {
    let Some(disk) = TestDisk::new("k1", Some((1, 0))) else {
        return;
    };
    disk.add_key("k1", "k2", 1);
    let before = fs::read(&disk.image).unwrap();
    write_luks_epochs(&disk.image, 1, 2, 0).unwrap();
    let after = fs::read(&disk.image).unwrap();
    let hdr_size = LuksHeader::parse(&before).unwrap().hdr_size as usize;
    // Interrupted between writing the two header copies, in either order.
    for (primary, secondary) in [(&after, &before), (&before, &after)] {
        let mut image = primary.clone();
        image[hdr_size..2 * hdr_size].copy_from_slice(&secondary[hdr_size..2 * hdr_size]);
        fs::write(&disk.image, image).unwrap();
        disk.sync("k2", (2, 0), None).await.unwrap();
        disk.assert_synced("k2", (2, 0), 1);
    }
}

#[tokio::test]
async fn test_luks_epoch_migration_failures_keep_the_old_epochs() {
    let Some(disk) = TestDisk::new("k1", Some((1, 0))) else {
        return;
    };
    let unchanged = disk.state();
    // The KMS denies the old epoch.
    assert!(disk.sync("k2", (2, 0), None).await.is_err());
    // luksAddKey fails: the KMS answers with a key that does not unlock.
    assert!(disk.sync("k2", (2, 0), Some((1, 0, "bad"))).await.is_err());
    // The disk records a root epoch newer than the current one.
    let err = disk.sync("k0", (0, 3), None).await.unwrap_err();
    assert!(err.to_string().contains("exceed"), "{err:#}");
    assert_eq!(disk.state(), unchanged);
    assert!(disk.unlocks("k1"));

    let app_ahead = TestDisk::new("k1", Some((1, 2))).unwrap();
    let err = app_ahead.sync("k1", (1, 1), None).await.unwrap_err();
    assert!(err.to_string().contains("exceed"), "{err:#}");

    // A failed token import is an error.
    let not_luks = disk.dir.path().join("not-luks");
    fs::write(&not_luks, [0; 4096]).unwrap();
    assert!(write_luks_epochs(&not_luks, 0, 2, 0).is_err());
}

#[tokio::test]
async fn test_luks_epoch_zero_disk_is_left_untouched() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    let unchanged = disk.state();
    disk.sync("k0", (0, 0), None).await.unwrap();
    assert_eq!(disk.state(), unchanged);
    assert_eq!(unchanged.token_keyslot, None);
}

#[tokio::test]
async fn test_luks_epoch_zero_disk_keeps_only_keyslot_zero() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    let clean = disk.state();
    // An older OS image stopped between luksAddKey and the token import.
    disk.add_key("k0", "k1", 1);
    let interrupted = fs::read(&disk.image).unwrap();
    let err = disk.sync("k1", (0, 0), None).await.unwrap_err();
    assert!(err.to_string().contains("unlocks keyslot 1"), "{err:#}");
    assert!(fs::read(&disk.image).unwrap() == interrupted);

    disk.sync("k0", (0, 0), None).await.unwrap();
    assert_eq!(disk.state(), clean);
    assert!(disk.unlocks("k0") && !disk.unlocks("k1"));
    disk.sync("k1", (1, 0), Some((0, 0, "k0"))).await.unwrap();
    disk.assert_synced("k1", (1, 0), 1);

    fs::write(&disk.image, &interrupted).unwrap();
    disk.sync("k1", (1, 0), None).await.unwrap();
    disk.assert_synced("k1", (1, 0), 1);
    assert!(!disk.unlocks("k0"));
}

#[test]
fn test_luks_initializing_label_is_detected() {
    let Some(disk) = TestDisk::new("random", None) else {
        return;
    };
    assert!(!disk.state().initializing);
    let status = cryptsetup(&["config", "--label", LUKS_INITIALIZING_LABEL], &disk.image)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(disk.state().initializing);
}

#[test]
fn test_validate_luks2_header_root_epoch_token() {
    let with_token = |token: &str| {
        let mut header = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
        let replacement = format!(r#""tokens":{{"0":{token}}}"#);
        let patched = patch_luks_json(&mut header, br#""tokens":{}"#, replacement.as_bytes());
        assert_eq!(patched, 2, "expected to patch both header copies");
        validate_luks2_headers(&mut &header[..])
    };
    let state = with_token(r#"{"type":"dstack-kms","keyslots":["0"],"root_epoch":2}"#).unwrap();
    assert_eq!(state.root_epoch, Some(2));
    for token in [
        r#"{"type":"luks2-keyring","keyslots":["0"],"root_epoch":2}"#,
        r#"{"type":"dstack-kms","keyslots":["1"],"root_epoch":2}"#,
        r#"{"type":"dstack-kms","keyslots":["0"]}"#,
    ] {
        assert!(with_token(token).is_err(), "{token}");
    }
}

#[test]
fn test_validate_luks2_header_rejects_keyslot_area_that_overflows() {
    let mut header = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    // 2**64 - 32768 + 1000: added to the accepted offset 32768 it wraps to
    // 1000, which is below PAYLOAD_OFFSET.
    let patched = patch_luks_json(
        &mut header,
        br#""size":"258048""#,
        br#""size":"18446744073709519848""#,
    );
    assert_eq!(patched, 2, "expected to patch both header copies");
    let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
    assert!(
        error.to_string().contains("Invalid LUKS keyslot area"),
        "{error:#}"
    );
}

#[test]
fn test_validate_luks2_header_without_keyslots_needs_initializing_label() {
    // luksFormat stores such a header before it adds the keyslot.
    let mut header = include_bytes!("../../tests/fixtures/luks_header_good").to_vec();
    let keyslot = concat!(
        r#""0":{"type":"luks2","key_size":64,"#,
        r#""af":{"type":"luks1","stripes":4000,"hash":"sha256"},"#,
        r#""area":{"type":"raw","offset":"32768","size":"258048","#,
        r#""encryption":"aes-xts-plain64","key_size":64},"#,
        r#""kdf":{"type":"pbkdf2","hash":"sha256","iterations":3241346,"#,
        r#""salt":"e2z2iZRzqW0YWFvGhkHg9WOqo0syMosi/iEHiweTO98="}}"#,
    );
    let spaces = " ".repeat(keyslot.len());
    for (needle, replacement) in [
        (keyslot, spaces.as_str()),
        (r#""keyslots":["0"]"#, r#""keyslots":[   ]"#),
    ] {
        let patched = patch_luks_json(&mut header, needle.as_bytes(), replacement.as_bytes());
        assert_eq!(patched, 2, "expected to patch both header copies");
    }
    let error = validate_luks2_headers(&mut &header[..]).unwrap_err();
    assert!(
        error.to_string().contains("Invalid LUKS keyslots"),
        "{error:#}"
    );

    let hdr_size = LuksHeader::parse(&header).unwrap().hdr_size as usize;
    for copy in [0, hdr_size] {
        header[copy + 24..copy + 24 + LUKS_INITIALIZING_LABEL.len()]
            .copy_from_slice(LUKS_INITIALIZING_LABEL.as_bytes());
    }
    seal_luks_header(&mut header);
    let state = validate_luks2_headers(&mut &header[..]).unwrap();
    assert!(state.initializing);
    assert!(state.keyslots.is_empty());
}

#[test]
fn test_interrupted_luks_format_can_be_formatted_again() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    let blank = fs::File::create(&disk.image).unwrap();
    blank.set_len(2 * PAYLOAD_OFFSET).unwrap();
    // As in luks_setup on a disk with 512-byte sectors, apart from the time
    // spent on the keyslot.
    let offset = (PAYLOAD_OFFSET / 512).to_string();
    let format = |pbkdf: [&str; 2]| {
        let mut command = Command::new("cryptsetup");
        command
            .args(["luksFormat", "--type", "luks2", "--offset", &offset])
            .args(["--cipher", "aes-xts-plain64", "--sector-size", "512"])
            .args(["--label", LUKS_INITIALIZING_LABEL, "--pbkdf", "pbkdf2"])
            .args(pbkdf)
            .arg("-d-")
            .arg(&disk.image);
        command
    };

    // luksFormat stores its header and then derives the key of the keyslot,
    // here for 30 seconds.
    let start_format = || {
        let mut child = format(["--iter-time", "30000"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"k1").unwrap();
        child
    };

    // Stop the first one once its header is there.
    let mut child = start_format();
    while run_with_input(cryptsetup(&["isLuks"], &disk.image), b"").unwrap() != Some(0) {
        assert!(child.try_wait().unwrap().is_none(), "luksFormat exited");
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let state = disk.state();
    assert!(state.initializing);
    assert!(state.keyslots.is_empty());
    assert!(state.needs_format(false).unwrap());
    assert!(state.needs_format(true).is_err());

    // Stop the next one before it stores its header, about a second in.
    clear_luks_header_area(&disk.image).unwrap();
    let mut child = start_format();
    std::thread::sleep(std::time::Duration::from_millis(200));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(is_luks_header_area_blank(&disk.image).unwrap());

    let again = format(["--pbkdf-force-iterations", "1000"]);
    assert_eq!(run_with_input(again, b"k1").unwrap(), Some(0));
    let state = disk.state();
    assert!(state.initializing);
    assert_eq!(state.keyslots, [0]);
    assert!(state.needs_format(false).unwrap());
    assert!(!state.needs_format(true).unwrap());
    assert!(disk.unlocks("k1"));
}

#[test]
fn test_damaged_luks_headers_are_not_blank() {
    let Some(disk) = TestDisk::new("k0", None) else {
        return;
    };
    let is_luks = || run_with_input(cryptsetup(&["isLuks"], &disk.image), b"").unwrap();
    let mut image = fs::read(&disk.image).unwrap();
    image[5000] ^= 1;
    fs::write(&disk.image, &image).unwrap();
    assert_eq!(is_luks(), Some(0));

    image[16384 + 5000] ^= 1;
    fs::write(&disk.image, &image).unwrap();
    assert_eq!(is_luks(), Some(1));
    assert!(!is_luks_header_area_blank(&disk.image).unwrap());

    image[..2 * 16384].fill(0);
    fs::write(&disk.image, &image).unwrap();
    assert_eq!(is_luks(), Some(1));
    assert!(is_luks_header_area_blank(&disk.image).unwrap());
}
