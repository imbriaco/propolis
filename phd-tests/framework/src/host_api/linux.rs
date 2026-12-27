// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use anyhow::{Context, Result};

/// Verifies that the host Linux KVM device is accessible.
///
/// Unlike illumos/bhyve, Linux KVM does not require patching kernel globals
/// via `libkvm` before running PHD tests, so this returns an empty guard list
/// once `/dev/kvm` availability is confirmed.
pub fn set_vmm_globals() -> Result<Vec<Box<dyn std::any::Any>>> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .context("opening /dev/kvm read/write")?;

    Ok(Vec::new())
}
