// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0 command implementations
//!
//! This module provides high-level TPM operations.

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::io::{Read, Write};
use tracing::debug;

use super::constants::*;
use super::device::*;
use super::marshal::*;
use super::session::*;
use super::types::*;

/// Pure Rust TPM context
pub struct TpmContext {
    device: TpmDevice,
}

impl TpmContext {
    /// Create a new TPM context with the given device path
    pub fn new(tcti_path: Option<&str>) -> Result<Self> {
        let device = match tcti_path {
            Some(path) => TpmDevice::open(path)?,
            None => TpmDevice::detect()?,
        };

        Ok(Self { device })
    }

    /// Create a TPM context over an already connected byte stream.
    pub fn from_stream(stream: impl Read + Write + 'static, name: impl Into<String>) -> Self {
        Self {
            device: TpmDevice::from_stream(stream, name),
        }
    }

    /// Get the device path
    pub fn device_path(&self) -> &str {
        self.device.path()
    }

    /// Execute a raw TPM command.
    pub fn execute_raw(&mut self, command: &[u8]) -> Result<TpmResponse> {
        self.device.execute(command)
    }

    // ==================== NV Operations ====================

    /// Check if an NV index exists
    pub fn nv_exists(&mut self, index: u32) -> Result<bool> {
        Ok(self.nv_read_public_if_exists(index)?.is_some())
    }

    /// Read NV public area to get size
    pub fn nv_read_public(&mut self, index: u32) -> Result<TpmsNvPublic> {
        self.nv_read_public_with_name(index)
            .map(|(nv_public, _name)| nv_public)
    }

    /// Read NV public area and its TPM name.
    pub fn nv_read_public_with_name(&mut self, index: u32) -> Result<(TpmsNvPublic, Vec<u8>)> {
        self.nv_read_public_if_exists(index)?
            .with_context(|| format!("NV index 0x{index:08x} is not defined"))
    }

    /// Read NV public area and its TPM name, or `None` if the index is not
    /// defined.
    ///
    /// Only the TPM's own answer counts as undefined. Any other failure is an
    /// error, because callers write new data to an index they find missing.
    fn nv_read_public_if_exists(&mut self, index: u32) -> Result<Option<(TpmsNvPublic, Vec<u8>)>> {
        let mut cmd = TpmCommand::new(TpmCc::NvReadPublic);
        cmd.add_handle(index);

        let response = self.device.execute(&cmd.finalize())?;
        if matches!(response.response_code, TPM_RC_HANDLE | TPM_RC_HANDLE_1) {
            return Ok(None);
        }
        response
            .ensure_success()
            .with_context(|| format!("NV_ReadPublic failed for index 0x{index:08x}"))?;

        let mut buf = response.data_buffer();
        let nv_public = Tpm2bNvPublic::unmarshal(&mut buf)?;
        let name = buf.get_tpm2b()?;

        Ok(Some((nv_public.nv_public, name)))
    }

    /// Read data from an NV index, or `None` if the index is not defined or
    /// was never written.
    pub fn nv_read(&mut self, index: u32) -> Result<Option<Vec<u8>>> {
        // First get the NV public to know the size
        let Some((nv_public, _)) = self.nv_read_public_if_exists(index)? else {
            return Ok(None);
        };

        let total_size = nv_public.data_size as usize;
        let mut result = Vec::with_capacity(total_size);
        let mut offset = 0u16;

        // Read in chunks (max ~1024 bytes per read)
        const MAX_READ_SIZE: u16 = 1024;

        while (offset as usize) < total_size {
            let remaining = total_size - offset as usize;
            let read_size = (remaining as u16).min(MAX_READ_SIZE);

            let mut cmd = TpmCommand::with_sessions(TpmCc::NvRead);
            // authHandle (owner for owner-readable NV)
            cmd.add_handle(tpm_rh::OWNER);
            // nvIndex
            cmd.add_handle(index);
            // Authorization area (null auth)
            cmd.add_null_auth_area();
            // size
            cmd.add_u16(read_size);
            // offset
            cmd.add_u16(offset);

            let response = self.device.execute(&cmd.finalize())?;
            // An interrupted first write leaves an index that holds nothing.
            if response.response_code == TPM_RC_NV_UNINITIALIZED {
                return Ok(None);
            }
            if !response.is_success() {
                // Try with NV index as auth handle instead
                let owner_error = response.error_description();
                let mut cmd = TpmCommand::with_sessions(TpmCc::NvRead);
                cmd.add_handle(index);
                cmd.add_handle(index);
                cmd.add_null_auth_area();
                cmd.add_u16(read_size);
                cmd.add_u16(offset);

                let response = self.device.execute(&cmd.finalize())?;
                if !response.is_success() {
                    anyhow::bail!(
                        "NV_Read failed for index 0x{index:08x} at offset {offset}: \
                         {owner_error} (owner auth), {} (index auth)",
                        response.error_description()
                    );
                }

                let mut buf = response.skip_parameter_size()?;
                let data = buf.get_tpm2b()?;
                result.extend_from_slice(&data);
            } else {
                let mut buf = response.skip_parameter_size()?;
                let data = buf.get_tpm2b()?;
                result.extend_from_slice(&data);
            }

            let read = result.len() - offset as usize;
            if read != read_size as usize {
                anyhow::bail!(
                    "NV_Read returned {read} bytes instead of {read_size} \
                     for index 0x{index:08x} at offset {offset}"
                );
            }

            offset += read_size;
        }

        Ok(Some(result))
    }

    /// Read data from an auth-readable NV index.
    pub fn nv_read_with_auth(&mut self, index: u32, auth: &[u8]) -> Result<Vec<u8>> {
        let nv_public = self.nv_read_public(index)?;
        let total_size = nv_public.data_size as usize;
        let mut result = Vec::with_capacity(total_size);
        let mut offset = 0u16;

        const MAX_READ_SIZE: u16 = 1024;

        while (offset as usize) < total_size {
            let remaining = total_size - offset as usize;
            let read_size = (remaining as u16).min(MAX_READ_SIZE);

            let mut cmd = TpmCommand::with_sessions(TpmCc::NvRead);
            // authHandle (NV index for auth-readable NV)
            cmd.add_handle(index);
            // nvIndex
            cmd.add_handle(index);
            // Authorization area
            cmd.add_password_auth_area(auth);
            // size
            cmd.add_u16(read_size);
            // offset
            cmd.add_u16(offset);

            let response = self.device.execute(&cmd.finalize())?;
            response
                .ensure_success()
                .with_context(|| format!("NV_Read failed at offset {}", offset))?;

            let mut buf = response.skip_parameter_size()?;
            let data = buf.get_tpm2b()?;
            result.extend_from_slice(&data);

            offset += read_size;
        }

        result.truncate(total_size);
        Ok(result)
    }

    /// Write data to an NV index
    pub fn nv_write(&mut self, index: u32, data: &[u8]) -> Result<bool> {
        const MAX_WRITE_SIZE: usize = 1024;
        let mut offset = 0u16;

        while (offset as usize) < data.len() {
            let remaining = data.len() - offset as usize;
            let write_size = remaining.min(MAX_WRITE_SIZE);
            let chunk = &data[offset as usize..offset as usize + write_size];

            let mut cmd = TpmCommand::with_sessions(TpmCc::NvWrite);
            // authHandle
            cmd.add_handle(tpm_rh::OWNER);
            // nvIndex
            cmd.add_handle(index);
            // Authorization area
            cmd.add_null_auth_area();
            // data
            cmd.add_tpm2b(chunk);
            // offset
            cmd.add_u16(offset);

            let response = self.device.execute(&cmd.finalize())?;
            response
                .ensure_success()
                .with_context(|| format!("NV_Write failed at offset {}", offset))?;

            offset += write_size as u16;
        }

        debug!("wrote {} bytes to NV index 0x{:08x}", data.len(), index);
        Ok(true)
    }

    /// Write data to an auth-writable NV index.
    pub fn nv_write_with_auth(&mut self, index: u32, auth: &[u8], data: &[u8]) -> Result<bool> {
        const MAX_WRITE_SIZE: usize = 1024;
        let mut offset = 0u16;

        while (offset as usize) < data.len() {
            let remaining = data.len() - offset as usize;
            let write_size = remaining.min(MAX_WRITE_SIZE);
            let chunk = &data[offset as usize..offset as usize + write_size];

            let mut cmd = TpmCommand::with_sessions(TpmCc::NvWrite);
            // authHandle (NV index for auth-writable NV)
            cmd.add_handle(index);
            // nvIndex
            cmd.add_handle(index);
            // Authorization area
            cmd.add_password_auth_area(auth);
            // data
            cmd.add_tpm2b(chunk);
            // offset
            cmd.add_u16(offset);

            let response = self.device.execute(&cmd.finalize())?;
            response
                .ensure_success()
                .with_context(|| format!("NV_Write failed at offset {}", offset))?;

            offset += write_size as u16;
        }

        debug!("wrote {} bytes to NV index 0x{:08x}", data.len(), index);
        Ok(true)
    }

    /// Define a new NV index
    pub fn nv_define(&mut self, index: u32, size: usize, owner_read_write: bool) -> Result<bool> {
        let mut attributes = TpmaNv::new();
        if owner_read_write {
            attributes = attributes.with_owner_write().with_owner_read();
        }

        let nv_public = TpmsNvPublic::new(index, size as u16, attributes);

        let mut cmd = TpmCommand::with_sessions(TpmCc::NvDefineSpace);
        // authHandle (owner)
        cmd.add_handle(tpm_rh::OWNER);
        // Authorization area
        cmd.add_null_auth_area();
        // auth (empty)
        cmd.add_tpm2b_empty();
        // publicInfo
        cmd.add(&Tpm2bNvPublic { nv_public });

        let response = self.device.execute(&cmd.finalize())?;

        if response.is_success() {
            debug!("defined NV index 0x{:08x} with size {}", index, size);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Define a new NV index with an explicit auth value, name algorithm, and attributes.
    pub fn nv_define_with_auth(
        &mut self,
        index: u32,
        size: usize,
        auth: &[u8],
        name_alg: TpmAlgId,
        attributes: TpmaNv,
    ) -> Result<bool> {
        let nv_public = TpmsNvPublic::new_with_name_alg(index, size as u16, attributes, name_alg);

        let mut cmd = TpmCommand::with_sessions(TpmCc::NvDefineSpace);
        // authHandle (owner)
        cmd.add_handle(tpm_rh::OWNER);
        // Authorization area
        cmd.add_null_auth_area();
        // auth
        cmd.add_tpm2b(auth);
        // publicInfo
        cmd.add(&Tpm2bNvPublic { nv_public });

        let response = self.device.execute(&cmd.finalize())?;

        if response.is_success() {
            debug!("defined NV index 0x{:08x} with size {}", index, size);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Undefine (delete) an NV index
    pub fn nv_undefine(&mut self, index: u32) -> Result<bool> {
        let mut cmd = TpmCommand::with_sessions(TpmCc::NvUndefineSpace);
        // authHandle (owner)
        cmd.add_handle(tpm_rh::OWNER);
        // nvIndex
        cmd.add_handle(index);
        // Authorization area
        cmd.add_null_auth_area();

        let response = self.device.execute(&cmd.finalize())?;

        if response.is_success() {
            debug!("undefined NV index 0x{:08x}", index);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    // ==================== PCR Operations ====================

    /// Read PCR values for the given selection
    pub fn pcr_read(&mut self, pcr_selection: &TpmlPcrSelection) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut cmd = TpmCommand::new(TpmCc::PcrRead);
        cmd.add(pcr_selection);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("PCR_Read failed")?;

        let mut buf = response.data_buffer();
        let _update_counter = buf.get_u32()?;
        let pcr_selection_out = TpmlPcrSelection::unmarshal(&mut buf)?;
        let digest_list = TpmlDigest::unmarshal(&mut buf)?;

        // Map digests to PCR indices
        let mut result = Vec::new();
        let mut digest_idx = 0;

        for sel in &pcr_selection_out.pcr_selections {
            for (byte_idx, &byte) in sel.pcr_select.iter().enumerate() {
                for bit in 0..8 {
                    if byte & (1 << bit) != 0 {
                        let pcr_idx = (byte_idx * 8 + bit) as u32;
                        if digest_idx < digest_list.digests.len() {
                            result.push((pcr_idx, digest_list.digests[digest_idx].buffer.clone()));
                            digest_idx += 1;
                        }
                    }
                }
            }
        }

        Ok(result)
    }

    /// Read a single PCR value
    pub fn pcr_read_single(&mut self, pcr_idx: u32, hash_alg: TpmAlgId) -> Result<Vec<u8>> {
        let selection = TpmlPcrSelection::single(hash_alg, &[pcr_idx]);
        let values = self.pcr_read(&selection)?;

        values
            .into_iter()
            .find(|(idx, _)| *idx == pcr_idx)
            .map(|(_, v)| v)
            .ok_or_else(|| anyhow::anyhow!("PCR {} not found in response", pcr_idx))
    }

    /// Extend a PCR with a hash value
    pub fn pcr_extend(&mut self, pcr: u32, hash: &[u8], hash_alg: TpmAlgId) -> Result<()> {
        let digest_values = TpmlDigestValues::single(TpmtHa {
            hash_alg,
            digest: hash.to_vec(),
        });

        let mut cmd = TpmCommand::with_sessions(TpmCc::PcrExtend);
        // pcrHandle
        cmd.add_handle(pcr);
        // Authorization area
        cmd.add_null_auth_area();
        // digests
        cmd.add(&digest_values);

        let response = self.device.execute(&cmd.finalize())?;
        response
            .ensure_success()
            .with_context(|| format!("PCR_Extend failed for PCR {}", pcr))?;

        debug!("extended PCR {}", pcr);
        Ok(())
    }

    // ==================== Random Number Generation ====================

    /// Generate random bytes using the TPM's hardware RNG
    pub fn get_random(&mut self, num_bytes: usize) -> Result<Vec<u8>> {
        let mut result = Vec::with_capacity(num_bytes);

        // TPM may return fewer bytes than requested, so loop
        while result.len() < num_bytes {
            let remaining = num_bytes - result.len();
            let request_size = remaining.min(48) as u16; // TPM typically limits to 48-64 bytes

            let mut cmd = TpmCommand::new(TpmCc::GetRandom);
            cmd.add_u16(request_size);

            let response = self.device.execute(&cmd.finalize())?;
            response.ensure_success().context("GetRandom failed")?;

            let mut buf = response.data_buffer();
            let random_bytes = buf.get_tpm2b()?;
            if random_bytes.is_empty() {
                anyhow::bail!("TPM returned no random bytes");
            }
            result.extend_from_slice(&random_bytes);
        }

        result.truncate(num_bytes);
        Ok(result)
    }

    /// Generate random bytes into a fixed-size array
    pub fn get_random_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.get_random(N)?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("unexpected random bytes length"))
    }

    // ==================== Capability Operations ====================

    /// List handles in the given inclusive range.
    fn get_handles(&mut self, first: u32, last: u32) -> Result<Vec<u32>> {
        let mut property = first;
        let mut handles = Vec::new();

        while property <= last {
            let remaining = last - property + 1;
            let count = remaining.min(1024);

            let mut cmd = TpmCommand::new(TpmCc::GetCapability);
            cmd.add_u32(TpmCap::Handles as u32);
            cmd.add_u32(property);
            cmd.add_u32(count);

            let response = self.device.execute(&cmd.finalize())?;
            response.ensure_success().context("GetCapability failed")?;

            let mut buf = response.data_buffer();
            let more_data = buf.get_u8()? != 0;
            let capability = buf.get_u32()?;
            if capability != TpmCap::Handles as u32 {
                anyhow::bail!("GetCapability returned unexpected capability 0x{capability:08x}");
            }

            let handle_count = buf.get_u32()? as usize;
            if handle_count == 0 {
                break;
            }

            let mut last_seen = property;
            for _ in 0..handle_count {
                let handle = buf.get_u32()?;
                if handle >= first && handle <= last {
                    handles.push(handle);
                }
                last_seen = handle;
            }

            if !more_data || last_seen >= last {
                break;
            }
            // Resuming below `property` would ask for the same range forever.
            if last_seen < property {
                anyhow::bail!("TPM returned handle 0x{last_seen:08x} below 0x{property:08x}");
            }
            property = last_seen.saturating_add(1);
        }

        Ok(handles)
    }

    /// Find the first unused handle in the given inclusive range.
    pub fn find_free_handle(&mut self, first: u32, last: u32) -> Result<Option<u32>> {
        let handles = self
            .get_handles(first, last)?
            .into_iter()
            .collect::<HashSet<_>>();
        Ok((first..=last).find(|handle| !handles.contains(handle)))
    }

    // ==================== Primary Key Operations ====================

    /// Check if a persistent handle exists
    pub fn handle_exists(&mut self, handle: u32) -> Result<bool> {
        let mut cmd = TpmCommand::new(TpmCc::ReadPublic);
        cmd.add_handle(handle);

        let response = self.device.execute(&cmd.finalize())?;
        Ok(response.is_success())
    }

    /// Create a primary key in the specified hierarchy
    pub fn create_primary(
        &mut self,
        hierarchy: u32,
        template: &TpmtPublic,
    ) -> Result<(u32, Vec<u8>)> {
        let public = Tpm2bPublic::from_template(template);

        let mut cmd = TpmCommand::with_sessions(TpmCc::CreatePrimary);
        // primaryHandle (hierarchy)
        cmd.add_handle(hierarchy);
        // Authorization area
        cmd.add_null_auth_area();
        // inSensitive (empty)
        cmd.add(&Tpm2bSensitiveCreate::empty());
        // inPublic
        cmd.add(&public);
        // outsideInfo (empty)
        cmd.add_tpm2b_empty();
        // creationPCR (empty)
        cmd.add(&TpmlPcrSelection::default());

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("CreatePrimary failed")?;

        // For commands with sessions, the response format is:
        // - Handle (4 bytes) - BEFORE parameter size
        // - Parameter size (4 bytes)
        // - Parameters...
        let mut buf = response.data_buffer();
        let handle = buf.get_u32()?;

        // Skip parameter size
        let _param_size = buf.get_u32()?;

        let out_public = Tpm2bPublic::unmarshal(&mut buf)?;

        debug!("created primary key with handle 0x{:08x}", handle);
        Ok((handle, out_public.public_area))
    }

    /// Create a primary key from raw public template bytes (for GCP AK)
    pub fn create_primary_from_template(
        &mut self,
        hierarchy: u32,
        template_bytes: &[u8],
    ) -> Result<(u32, Vec<u8>)> {
        let mut cmd = TpmCommand::with_sessions(TpmCc::CreatePrimary);
        // primaryHandle (hierarchy)
        cmd.add_handle(hierarchy);
        // Authorization area
        cmd.add_null_auth_area();
        // inSensitive (empty)
        cmd.add(&Tpm2bSensitiveCreate::empty());
        // inPublic (raw template with size prefix)
        cmd.add_tpm2b(template_bytes);
        // outsideInfo (empty)
        cmd.add_tpm2b_empty();
        // creationPCR (empty)
        cmd.add(&TpmlPcrSelection::default());

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("CreatePrimary failed")?;

        // For commands with sessions, the response format is:
        // - Handle (4 bytes) - BEFORE parameter size
        // - Parameter size (4 bytes)
        // - Parameters...
        let mut buf = response.data_buffer();
        let handle = buf.get_u32()?;

        // Skip parameter size
        let _param_size = buf.get_u32()?;

        let out_public = Tpm2bPublic::unmarshal(&mut buf)?;

        debug!("created primary key with handle 0x{:08x}", handle);
        Ok((handle, out_public.public_area))
    }

    /// Make a key persistent at a given handle
    pub fn evict_control(&mut self, object_handle: u32, persistent_handle: u32) -> Result<bool> {
        let mut cmd = TpmCommand::with_sessions(TpmCc::EvictControl);
        // auth (owner)
        cmd.add_handle(tpm_rh::OWNER);
        // objectHandle
        cmd.add_handle(object_handle);
        // Authorization area
        cmd.add_null_auth_area();
        // persistentHandle
        cmd.add_handle(persistent_handle);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("EvictControl failed")?;

        debug!("made key persistent at 0x{:08x}", persistent_handle);
        Ok(true)
    }

    /// Ensure a persistent primary key exists at the given handle
    pub fn ensure_primary_key(&mut self, handle: u32) -> Result<bool> {
        if self.handle_exists(handle)? {
            return Ok(true);
        }

        debug!("creating TPM primary key at 0x{:08x}...", handle);
        let template = TpmtPublic::rsa_storage_key();
        let (transient, _) = self.create_primary(tpm_rh::OWNER, &template)?;
        self.evict_control(transient, handle)?;

        // Flush the transient handle
        self.flush_context(transient)?;

        Ok(true)
    }

    /// Flush a context (handle)
    pub fn flush_context(&mut self, handle: u32) -> Result<()> {
        let mut cmd = TpmCommand::new(TpmCc::FlushContext);
        cmd.add_handle(handle);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("FlushContext failed")?;

        Ok(())
    }

    /// Start a salted HMAC authorization session with null symmetric encryption.
    pub fn start_hmac_auth_session_salted(
        &mut self,
        salt_key_handle: u32,
        encrypted_salt: &[u8],
        nonce_caller: &[u8],
        hash_alg: TpmAlgId,
    ) -> Result<(u32, Vec<u8>)> {
        if nonce_caller.len() < 16 {
            anyhow::bail!("TPM nonceCaller is too short");
        }

        let mut cmd = TpmCommand::new(TpmCc::StartAuthSession);
        // tpmKey
        cmd.add_handle(salt_key_handle);
        // bind
        cmd.add_handle(tpm_rh::NULL);
        // nonceCaller
        cmd.add_tpm2b(nonce_caller);
        // encryptedSalt
        cmd.add_tpm2b(encrypted_salt);
        // sessionType
        cmd.add_u8(TpmSe::Hmac as u8);
        // symmetric
        cmd.add(&TpmtSymDef::null());
        // authHash
        cmd.add_u16(hash_alg.to_u16());

        let response = self.device.execute(&cmd.finalize())?;
        response
            .ensure_success()
            .context("StartAuthSession failed")?;

        let mut buf = response.data_buffer();
        let handle = buf.get_u32()?;
        let nonce_tpm = buf.get_tpm2b()?;

        Ok((handle, nonce_tpm))
    }

    // ==================== Seal/Unseal Operations ====================

    /// Seal data to TPM with PCR policy
    pub fn seal(
        &mut self,
        data: &[u8],
        parent_handle: u32,
        pcr_selection: &TpmlPcrSelection,
        hash_alg: TpmAlgId,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        // Compute policy digest if PCR selection is not empty
        let policy_digest = if pcr_selection.pcr_selections.is_empty() {
            // No PCR policy - use empty authPolicy (zero length, not zero-filled)
            vec![]
        } else {
            // First, compute the policy digest using a trial session
            let trial_session = AuthSession::start_trial(&mut self.device, hash_alg)?;

            // Compute PCR digest
            let pcr_digest = compute_pcr_digest(&mut self.device, pcr_selection, hash_alg)?;

            // Apply PCR policy to trial session
            trial_session.policy_pcr(&mut self.device, &pcr_digest, pcr_selection)?;

            // Get the policy digest
            let digest = trial_session.get_digest(&mut self.device)?;

            // Flush trial session
            trial_session.flush(&mut self.device)?;

            digest
        };

        // Create sealed object template
        let template = TpmtPublic::sealed_object(Tpm2bDigest::new(policy_digest), hash_alg);
        let public = Tpm2bPublic::from_template(&template);

        // Create the sealed object
        let mut cmd = TpmCommand::with_sessions(TpmCc::Create);
        // parentHandle
        cmd.add_handle(parent_handle);
        // Authorization area
        cmd.add_null_auth_area();
        // inSensitive (contains the data to seal)
        cmd.add(&Tpm2bSensitiveCreate::with_data(data.to_vec()));
        // inPublic
        cmd.add(&public);
        // outsideInfo (empty)
        cmd.add_tpm2b_empty();
        // creationPCR (empty)
        cmd.add(&TpmlPcrSelection::default());

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("Create (seal) failed")?;

        let mut buf = response.skip_parameter_size()?;
        let out_private = Tpm2bPrivate::unmarshal(&mut buf)?;
        let out_public = Tpm2bPublic::unmarshal(&mut buf)?;

        debug!("sealed {} bytes to TPM with PCR policy", data.len());

        Ok((out_public.public_area, out_private.buffer))
    }

    /// Unseal data from TPM with PCR policy
    pub fn unseal(
        &mut self,
        pub_bytes: &[u8],
        priv_bytes: &[u8],
        parent_handle: u32,
        pcr_selection: &TpmlPcrSelection,
        hash_alg: TpmAlgId,
    ) -> Result<Vec<u8>> {
        // Load the sealed object
        let mut cmd = TpmCommand::with_sessions(TpmCc::Load);
        // parentHandle
        cmd.add_handle(parent_handle);
        // Authorization area
        cmd.add_null_auth_area();
        // inPrivate
        cmd.add_tpm2b(priv_bytes);
        // inPublic
        cmd.add_tpm2b(pub_bytes);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("Load failed")?;

        // For commands with sessions, handle comes BEFORE parameter size
        let mut buf = response.data_buffer();
        let object_handle = buf.get_u32()?;
        let _param_size = buf.get_u32()?; // Skip parameter size

        debug!("loaded sealed object with handle 0x{:08x}", object_handle);

        // Unseal - use policy session if PCR selection is not empty
        let response = if pcr_selection.pcr_selections.is_empty() {
            // No PCR policy - use null auth
            let mut cmd = TpmCommand::with_sessions(TpmCc::Unseal);
            cmd.add_handle(object_handle);
            cmd.add_null_auth_area();
            self.device.execute(&cmd.finalize())?
        } else {
            // Start a policy session
            let policy_session = AuthSession::start_policy(&mut self.device, hash_alg)?;

            // Compute and apply PCR policy
            let pcr_digest = compute_pcr_digest(&mut self.device, pcr_selection, hash_alg)?;
            policy_session.policy_pcr(&mut self.device, &pcr_digest, pcr_selection)?;

            // Unseal with policy session
            let mut cmd = TpmCommand::with_sessions(TpmCc::Unseal);
            cmd.add_handle(object_handle);
            cmd.add_policy_auth(policy_session.handle);

            let response = self.device.execute(&cmd.finalize())?;
            let _ = policy_session.flush(&mut self.device);
            response
        };

        // Clean up object handle
        let _ = self.flush_context(object_handle);

        if !response.is_success() {
            anyhow::bail!(
                "Unseal failed with TPM error: 0x{:08x}",
                response.response_code
            );
        }

        let mut buf = response.skip_parameter_size()?;
        let data = buf.get_tpm2b()?;

        debug!("unsealed {} bytes from TPM", data.len());
        Ok(data)
    }

    // ==================== Quote Operations ====================

    /// Generate a TPM quote
    pub fn quote(
        &mut self,
        sign_handle: u32,
        qualifying_data: &[u8],
        pcr_selection: &TpmlPcrSelection,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut cmd = TpmCommand::with_sessions(TpmCc::Quote);
        // signHandle
        cmd.add_handle(sign_handle);
        // Authorization area
        cmd.add_null_auth_area();
        // qualifyingData
        cmd.add_tpm2b(qualifying_data);
        // inScheme (NULL - use key's default scheme)
        cmd.add(&TpmtSigScheme::null());
        // PCRselect
        cmd.add(pcr_selection);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("Quote failed")?;

        let mut buf = response.skip_parameter_size()?;
        let quoted = buf.get_tpm2b()?; // TPM2B_ATTEST
        let signature = buf.get_remaining(); // TPMT_SIGNATURE

        debug!("generated TPM quote");
        Ok((quoted, signature))
    }

    /// Read public area of a key
    pub fn read_public(&mut self, handle: u32) -> Result<Vec<u8>> {
        let mut cmd = TpmCommand::new(TpmCc::ReadPublic);
        cmd.add_handle(handle);

        let response = self.device.execute(&cmd.finalize())?;
        response.ensure_success().context("ReadPublic failed")?;

        let mut buf = response.data_buffer();
        let out_public = Tpm2bPublic::unmarshal(&mut buf)?;

        Ok(out_public.public_area)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NV_INDEX: u32 = 0x0180_1101;

    /// A TPM that gives `answers` in order, whatever it is asked, then hangs up.
    fn scripted_tpm(answers: &[TpmResponse]) -> TpmContext {
        struct Script(std::io::Cursor<Vec<u8>>);
        impl Read for Script {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Write for Script {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let answers = answers.iter().flat_map(|answer| answer.to_bytes());
        let script = Script(std::io::Cursor::new(answers.collect()));
        TpmContext::from_stream(script, "scripted TPM")
    }

    fn error(response_code: u32) -> TpmResponse {
        TpmResponse {
            tag: TpmSt::NoSessions,
            response_code,
            data: vec![],
        }
    }

    /// The NV_ReadPublic answer for an index of `size` bytes.
    fn nv_public(size: u16, attributes: u32) -> TpmResponse {
        let nv_public = TpmsNvPublic::new(NV_INDEX, size, TpmaNv(attributes));
        let mut data = CommandBuffer::new();
        Tpm2bNvPublic { nv_public }.marshal(&mut data);
        data.put_tpm2b(&[0x00, 0x0b]);
        TpmResponse {
            tag: TpmSt::NoSessions,
            response_code: 0,
            data: data.into_vec(),
        }
    }

    /// The NV_Read answer carrying `chunk`.
    fn nv_chunk(chunk: &[u8]) -> TpmResponse {
        let mut data = CommandBuffer::new();
        data.put_u32(2 + chunk.len() as u32);
        data.put_tpm2b(chunk);
        TpmResponse {
            tag: TpmSt::Sessions,
            response_code: 0,
            data: data.into_vec(),
        }
    }

    #[test]
    fn get_handles_stops_when_the_tpm_goes_backwards() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (client, mut server) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = 0;
            let mut header = [0u8; 10];
            while server.read_exact(&mut header).is_ok() {
                let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
                let mut body = vec![0; size - 10];
                server.read_exact(&mut body).unwrap();
                requests += 1;
                if requests > 3 {
                    break;
                }
                // more_data, TPM_CAP_HANDLES, one handle just below the range.
                let mut data = vec![1];
                data.extend_from_slice(&(TpmCap::Handles as u32).to_be_bytes());
                data.extend_from_slice(&1u32.to_be_bytes());
                data.extend_from_slice(&0x80ff_ffffu32.to_be_bytes());
                let response = TpmResponse {
                    tag: TpmSt::NoSessions,
                    response_code: 0,
                    data,
                };
                server.write_all(&response.to_bytes()).unwrap();
            }
            requests
        });

        let mut ctx = TpmContext {
            device: TpmDevice::from_stream(client, "test stream"),
        };
        assert!(ctx.get_handles(0x8100_0000, 0x81ff_ffff).is_err());
        drop(ctx);
        assert_eq!(server.join().unwrap(), 1);
    }

    #[test]
    fn nv_read_returns_the_whole_index() {
        let content = (0..1500).map(|i| i as u8).collect::<Vec<_>>();
        let mut tpm = scripted_tpm(&[
            nv_public(1500, TpmaNv::WRITTEN),
            nv_chunk(&content[..1024]),
            nv_chunk(&content[1024..]),
        ]);
        assert_eq!(tpm.nv_read(NV_INDEX).unwrap(), Some(content));

        // The owner is refused, the index authorizes its own read.
        let public = nv_public(3, TpmaNv::WRITTEN);
        let mut tpm = scripted_tpm(&[public, error(0x149), nv_chunk(&[1, 2, 3])]);
        assert_eq!(tpm.nv_read(NV_INDEX).unwrap(), Some(vec![1, 2, 3]));
    }

    #[test]
    fn nv_read_returns_data_not_marked_as_written() {
        let mut tpm = scripted_tpm(&[nv_public(3, 0), nv_chunk(&[1, 2, 3])]);
        assert_eq!(tpm.nv_read(NV_INDEX).unwrap(), Some(vec![1, 2, 3]));
    }

    #[test]
    fn an_undefined_nv_index_is_missing() {
        // TPM_RC_HANDLE, with and without the number of the handle.
        for code in [0x18b, 0x8b] {
            let undefined = || scripted_tpm(&[error(code)]);
            assert!(!undefined().nv_exists(NV_INDEX).unwrap(), "0x{code:x}");
            assert_eq!(undefined().nv_read(NV_INDEX).unwrap(), None);
            assert!(undefined().nv_read_public(NV_INDEX).is_err());
        }
    }

    #[test]
    fn an_nv_index_that_was_never_written_reads_as_missing() {
        // Left behind by a `seal` that was interrupted after NV_DefineSpace.
        let unwritten = || scripted_tpm(&[nv_public(64, 0), error(0x14a)]);
        assert!(unwritten().nv_exists(NV_INDEX).unwrap());
        assert_eq!(unwritten().nv_read(NV_INDEX).unwrap(), None);
    }

    #[test]
    fn a_failing_tpm_does_not_make_an_nv_index_missing() {
        // TPM_RC_FAILURE, TPM_RC_VALUE for handle 1, TPM_RC_RETRY
        for code in [0x101, 0x184, 0x922] {
            let failing = || scripted_tpm(&[error(code)]);
            assert!(failing().nv_exists(NV_INDEX).is_err(), "0x{code:x}");
            let err = failing().nv_read(NV_INDEX).unwrap_err();
            assert!(format!("{err:#}").contains(&format!("{code:x}")), "{err:#}");
        }
        assert!(scripted_tpm(&[]).nv_exists(NV_INDEX).is_err());
        assert!(scripted_tpm(&[]).nv_read(NV_INDEX).is_err());

        // The index is there, but the TPM refuses to read it.
        let public = nv_public(3, TpmaNv::WRITTEN);
        let mut tpm = scripted_tpm(&[public, error(0x922), error(0x12f)]);
        let err = format!("{:#}", tpm.nv_read(NV_INDEX).unwrap_err());
        assert!(err.contains("922") && err.contains("12f"), "{err}");
    }

    #[test]
    fn test_pcr_selection() {
        let sel = TpmsPcrSelection::sha256(&[0, 1, 2, 7]);
        assert_eq!(sel.hash, TpmAlgId::Sha256);
        // PCR 0, 1, 2, 7 = bits 0, 1, 2, 7 = 0b10000111 = 0x87
        assert_eq!(sel.pcr_select[0], 0x87);
    }

    #[test]
    fn nv_read_rejects_a_chunk_of_another_length() {
        for chunk in [&[1, 2][..], &[1, 2, 3, 4]] {
            let public = || nv_public(3, TpmaNv::WRITTEN);
            let mut tpm = scripted_tpm(&[public(), nv_chunk(chunk)]);
            assert!(tpm.nv_read(NV_INDEX).is_err());
            let mut tpm = scripted_tpm(&[public(), error(0x149), nv_chunk(chunk)]);
            assert!(tpm.nv_read(NV_INDEX).is_err());
        }
    }
}
