// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

// Linux x86_64 with glibc or musl
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::*;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;

// Fallback for non-Linux/non-x86_64 platforms (dummy implementation)
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub use dummy::*;
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod dummy;

pub use cc_eventlog as eventlog;

pub mod sealing;

pub type Result<T> = std::result::Result<T, TdxAttestError>;

pub type TdxReportData = [u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxReport(pub [u8; 1024]);

/// MRTD and RTMR0-3 of the running TD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxMeasurements {
    pub mrtd: [u8; 48],
    pub rtmrs: [[u8; 48]; 4],
}
