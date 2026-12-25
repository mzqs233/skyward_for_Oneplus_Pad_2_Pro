//! Runtime wrappers for Android DSU management over `/metadata/gsi/dsu`.
//!
//! Keeps `/metadata` read-only outside individual write operations, mirroring
//! [`crate::settings`].

use anyhow::Result;
use skyward_block::mount;
use skyward_dsu::{self, DsuBootMode, DsuOverview, DEFAULT_DATA_ROOT, DEFAULT_META_ENC_ROOT, DSU_METADATA_DIR};
use skyward_sys::worker::Worker;
use std::os::fd::RawFd;
use std::path::Path;

const METADATA: &str = "/metadata";

/// Progress and completion events sent by [`ResizeWorker`].
pub enum ResizeEvent {
    Progress { done: u64, total: u64 },
    Ended {
        overview: Result<DsuOverview, String>,
        outcome: Result<(), String>,
    },
}

/// Background worker that reallocates `userdata_gsi` and updates `lp_metadata`.
pub struct ResizeWorker {
    worker: Worker<ResizeEvent>,
}

impl ResizeWorker {
    pub fn start(slot: String, bytes: u64) -> Result<Self> {
        let worker = Worker::start("dsu-resize", move |tell| {
            let meta = Path::new(DSU_METADATA_DIR);
            let data = Path::new(DEFAULT_DATA_ROOT);
            let enc = Path::new(DEFAULT_META_ENC_ROOT);
            let outcome = with_metadata_rw(|| {
                skyward_dsu::resize_userdata(meta, data, enc, &slot, bytes, &mut |done, total| {
                    tell.tell(ResizeEvent::Progress { done, total });
                })
            })
            .map_err(|e| format!("{e:#}"));
            let overview = read().map_err(|e| format!("{e:#}"));
            tell.tell(ResizeEvent::Ended { overview, outcome });
        })?;
        Ok(Self { worker })
    }

    pub fn fd(&self) -> RawFd {
        self.worker.fd()
    }

    pub fn events(&self) -> Vec<ResizeEvent> {
        self.worker.events()
    }
}

fn with_metadata_ro<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    let at = Path::new(METADATA);
    if mount::is_mount_point(at)? {
        return work();
    }
    mount::mount_ro(&Path::new(skyward_block::BY_NAME).join("metadata"), at)?;
    let done = work();
    let umount = mount::umount(at);
    let out = done?;
    umount?;
    Ok(out)
}

fn with_metadata_rw<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    with_metadata_ro(|| {
        skyward_vab::metadata_writable(true)?;
        let done = work();
        let back = skyward_vab::metadata_writable(false);
        let out = done?;
        back?;
        Ok(out)
    })
}

/// Read installed DSU slots and boot mode from `/metadata/gsi/dsu`.
pub fn read() -> Result<DsuOverview> {
    with_metadata_ro(|| skyward_dsu::read_overview(Path::new(DSU_METADATA_DIR)))
}

/// Update next-boot mode for `slot` and return the refreshed overview.
pub fn apply_mode(slot: &str, mode: DsuBootMode) -> Result<DsuOverview> {
    let meta = Path::new(DSU_METADATA_DIR);
    with_metadata_rw(|| {
        match mode {
            DsuBootMode::Stock => skyward_dsu::disable(meta)?,
            DsuBootMode::OneShot => skyward_dsu::enable_slot(meta, slot, true)?,
            DsuBootMode::Sticky => skyward_dsu::enable_slot(meta, slot, false)?,
        }
        skyward_dsu::read_overview(meta)
    })
}

/// Mark `slot` to be wiped by `gsid` on the next boot into the stock system.
pub fn mark_wipe(slot: &str) -> Result<DsuOverview> {
    let meta = Path::new(DSU_METADATA_DIR);
    with_metadata_rw(|| {
        skyward_dsu::mark_wipe(meta, slot)?;
        skyward_dsu::read_overview(meta)
    })
}

/// Delete `slot`'s backing files, metadata-encryption keys, and metadata immediately.
pub fn delete_slot(slot: &str) -> Result<DsuOverview> {
    let meta = Path::new(DSU_METADATA_DIR);
    let data = Path::new(DEFAULT_DATA_ROOT);
    let enc = Path::new(DEFAULT_META_ENC_ROOT);
    with_metadata_rw(|| {
        skyward_dsu::delete_slot(meta, data, enc, slot)?;
        skyward_dsu::read_overview(meta)
    })
}

/// Zero the head of `slot`'s `userdata_gsi` backing image in place and remove
/// its `metadata_encryption_dir` so Android `vold` creates a fresh key.
pub fn wipe_userdata(slot: &str) -> Result<DsuOverview> {
    let meta = Path::new(DSU_METADATA_DIR);
    let data = Path::new(DEFAULT_DATA_ROOT);
    let enc = Path::new(DEFAULT_META_ENC_ROOT);
    with_metadata_rw(|| {
        skyward_dsu::wipe_userdata(meta, data, enc, slot)?;
        skyward_dsu::read_overview(meta)
    })
}
