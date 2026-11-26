// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! Confidential-computing state behind the boot-time GPU attestation gate.
//!
//! This only reads and sets the state. Whether a GPU may become ready is
//! decided by `dstack-util setup`.

use anyhow::{bail, Context, Result};
use dstack_types::{GpuDeviceState, GpuState};
use nvml_wrapper::Nvml;

fn init_nvml(expected_devices: u32) -> Result<Nvml> {
    let nvml = Nvml::init().context("failed to initialize NVML")?;
    let devices = nvml
        .device_count()
        .context("failed to get NVML GPU count")?;
    if devices != expected_devices {
        bail!("nvml GPU count mismatch: expected {expected_devices}, got {devices}");
    }
    Ok(nvml)
}

/// Read the PPCIe mode, and the CC and DevTools state of every expected GPU,
/// through NVML.
/// NVML exposes these settings as system values through Device methods;
/// call them for every handle so every expected device must be enumerable.
pub(crate) fn query(expected_devices: u32) -> Result<GpuState> {
    let nvml = init_nvml(expected_devices)?;
    let ppcie = nvml
        .device_by_index(0)
        .context("failed to get first NVML GPU")?
        .is_multi_gpu_protected_pcie_enabled()
        .context("failed to query Protected PCIe mode")?;
    let mut devices = Vec::with_capacity(expected_devices as usize);
    for index in 0..expected_devices {
        let device = nvml
            .device_by_index(index)
            .with_context(|| format!("failed to get NVML GPU at index {index}"))?;
        let cc_enabled = device
            .is_cc_enabled()
            .with_context(|| format!("failed to query CC mode for GPU at index {index}"))?;
        let devtools = device
            .is_cc_dev_mode_enabled()
            .with_context(|| format!("failed to query DevTools mode for GPU at index {index}"))?;
        devices.push(GpuDeviceState {
            cc_enabled,
            devtools,
        });
    }
    Ok(GpuState { ppcie, devices })
}

pub(crate) fn set_ready(expected_devices: u32) -> Result<()> {
    let nvml = init_nvml(expected_devices)?;
    // nvml-wrapper exposes nvmlSystemSetConfComputeGpusReadyState through
    // Device, but the transition applies to all CC GPUs in the system.
    nvml.device_by_index(0)
        .context("failed to get first NVML GPU")?
        .set_confidential_compute_state(true)
        .context("failed to set GPU ready state")
}
