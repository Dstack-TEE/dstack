// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

//! `DSTACK_HOST_SHARED_DIR` belongs to a whole process, so each test runs the command as a child.

use fs_err as fs;
use std::{
    path::Path,
    process::{Command, Output},
};

fn dstack_util(host_shared: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dstack-util"))
        .args(args)
        .env("DSTACK_HOST_SHARED_DIR", host_shared)
        .output()
        .unwrap()
}

#[test]
fn notify_host_honors_the_host_shared_dir_override() {
    let dir = tempfile::tempdir().unwrap();
    // Without a host API there is nobody to notify, so the command only reads this file.
    fs::write(dir.path().join(".sys-config.json"), r#"{"vm_config":""}"#).unwrap();
    let output = dstack_util(dir.path(), &["notify-host", "-e", "test", "-d", ""]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn quote_report_honors_the_host_shared_dir_override() {
    let output = dstack_util(Path::new("/work/host-shared"), &["quote-report", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("[default: /work/host-shared/.sys-config.json]"),
        "{help}"
    );
}
