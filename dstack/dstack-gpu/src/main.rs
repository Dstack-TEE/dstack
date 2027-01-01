// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! NVML access for the guest.
//!
//! NVML is only available as a shared library loaded at runtime, which a
//! static binary cannot do. Everything that needs it lives here so that
//! `dstack-util` can be linked statically.
//!
//! Results go to stdout as JSON and logs go to stderr.

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

mod cc;
mod info;

#[derive(Parser)]
#[command(author, version, about = "dstack guest GPU helper")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sample GPU telemetry
    Info,
    /// Print the PPCIe mode and the confidential-computing state of every GPU
    State {
        /// Fail unless NVML reports exactly this many GPUs
        #[arg(long)]
        expected_devices: u32,
    },
    /// Set the system-wide GPU ready state so the GPUs accept work
    SetReady {
        /// Fail unless NVML reports exactly this many GPUs
        #[arg(long)]
        expected_devices: u32,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Command::Info => println!("{}", serde_json::to_string(&info::collect())?),
        Command::State { expected_devices } => {
            println!("{}", serde_json::to_string(&cc::query(expected_devices)?)?)
        }
        Command::SetReady { expected_devices } => cc::set_ready(expected_devices)?,
    }
    Ok(())
}
