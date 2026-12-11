//! The functions the USB port offers, which init sets up as
//! `sys.usb.config` asks: adb while the recovery waits, with files over MTP
//! beside it while file transfer is on.

use crate::{prop, set_prop, wait_prop};
use anyhow::{ensure, Context, Result};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static MTP: AtomicBool = AtomicBool::new(false);

/// What the port offers while nothing else has it.
pub fn resting() -> &'static str {
    if MTP.load(Ordering::Relaxed) {
        "mtp,adb"
    } else {
        "adb"
    }
}

/// Whether MTP goes beside adb while the port rests: from when its function
/// has its descriptors until it goes.
pub fn set_mtp(on: bool) {
    MTP.store(on, Ordering::Relaxed);
}

/// Ask init for `config` and wait until it is in place. Going to "none"
/// also waits for adbd to be gone, so its function is free.
pub fn set(config: &str, timeout: Duration) -> Result<()> {
    set_prop("sys.usb.config", config)?;
    wait_prop("sys.usb.state", config, timeout)?;
    if config == "none" {
        let start = Instant::now();
        while !matches!(prop("init.svc.adbd").as_deref(), None | Some("stopped")) {
            ensure!(start.elapsed() < timeout, "adbd still runs {} ms after the port went to none", timeout.as_millis());
            thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}

/// Hand the port to `config` through "none", which stops the programs
/// serving it and takes every function off; init then sets the port up
/// once the programs behind the new configuration are ready.
pub fn switch(config: &str, timeout: Duration) -> Result<()> {
    set("none", timeout)?;
    set(config, timeout)
}

/// Keep the port's controller, and the glue device above it, from
/// suspending themselves.
///
/// The kernel gives a controller its own runtime power management, and by
/// default suspends it about as soon as it stops being busy - a host that
/// is waiting for nothing but a command counts as not busy. Suspended, the
/// port stops answering, and the controller then reports `not attached`,
/// which reads as the cable having been pulled: the screen stays off, the
/// phone is taken as having nothing to keep it awake, and it stops a port
/// that was never unplugged.
///
/// Nothing else in a recovery tells the controller to stay up, as the
/// system's own USB service does. So it is told here, once, before any
/// sleep: with `on`, the kernel leaves it running and only suspends it for
/// a system sleep, which is the phone's own decision and not the
/// controller's.
pub fn keep_awake() -> Result<()> {
    let controller = prop("sys.usb.controller").context("init names no USB controller")?;
    // The port's device controller sits under the glue device that holds
    // its registers, and the kernel suspends either one on its own.
    let udc = Path::new("/sys/class/udc").join(&controller);
    let device = fs::canonicalize(udc.join("device"))
        .with_context(|| format!("follow {}", udc.join("device").display()))?;
    let mut held = Vec::new();
    // The controller, then the glue device above it.
    for dir in [Some(device.clone()), device.parent().map(Path::to_path_buf)].into_iter().flatten() {
        let control = dir.join("power").join("control");
        if control.is_file() {
            fs::write(&control, "on").with_context(|| format!("write on to {}", control.display()))?;
            held.push(control);
        }
    }
    anyhow::ensure!(!held.is_empty(), "no power control under {}", device.display());
    Ok(())
}
