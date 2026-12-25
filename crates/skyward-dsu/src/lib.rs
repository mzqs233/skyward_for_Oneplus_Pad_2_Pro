//! Android Dynamic System Updates (DSU) metadata inspection and control.
//!
//! Reads and updates the control files maintained by `gsid` / `libgsi` under
//! `/metadata/gsi/dsu`, allowing Recovery to inspect installed DSU slots,
//! switch between the stock system, one-shot DSU boot, and sticky DSU boot,
//! mark a slot for cleanup or remove it immediately when `/data` is open,
//! and wipe a DSU slot's `userdata_gsi` backing image in place without
//! disturbing `fiemap` extents.

use anyhow::{bail, ensure, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// Standard AOSP DSU metadata directory on `/metadata`.
pub const DSU_METADATA_DIR: &str = "/metadata/gsi/dsu";
/// Standard AOSP root directory for DSU backing images on `/data`.
pub const DEFAULT_DATA_ROOT: &str = "/data/gsi";
/// Standard AOSP root directory for DSU metadata-encryption keys on `/metadata`.
pub const DEFAULT_META_ENC_ROOT: &str = "/metadata/vold/metadata_encryption/dsu";

pub const ACTIVE_FILE: &str = "active";
pub const BOOTED_FILE: &str = "booted";
pub const LP_NAMES_FILE: &str = "lp_names";
pub const INSTALL_STATUS_FILE: &str = "install_status";
pub const ONE_SHOT_BOOT_FILE: &str = "one_shot_boot";
pub const INSTALL_DIR_FILE: &str = "install_dir";
pub const LP_METADATA_FILE: &str = "lp_metadata";
pub const METADATA_ENCRYPTION_DIR_FILE: &str = "metadata_encryption_dir";

pub const STATUS_OK: &str = "ok";
pub const STATUS_DISABLED: &str = "disabled";
pub const STATUS_WIPE: &str = "wipe";

/// Bytes zeroed at the start of `userdata_gsi` when wiping DSU userdata so
/// filesystem superblocks and journals are cleared without unlinking or
/// truncating the `fiemap`-backed image files.
const WIPE_HEAD_BYTES: u64 = 16 * 1024 * 1024;
const WIPE_CHUNK_BYTES: usize = 64 * 1024;

/// Preset target sizes offered when resizing `userdata_gsi`.
pub const RESIZE_PRESETS: [u64; 7] = [
    4 << 30,
    8 << 30,
    16 << 30,
    32 << 30,
    64 << 30,
    128 << 30,
    256 << 30,
];
/// Minimum free space kept on `/data` when resizing `userdata_gsi`.
pub const RESIZE_HEADROOM_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(unix)]
const DEFAULT_GSI_META_SELINUX_LABEL: &[u8] = b"u:object_r:gsi_metadata_file:s0\0";
#[cfg(unix)]
const DEFAULT_GSI_PUBLIC_META_SELINUX_LABEL: &[u8] = b"u:object_r:gsi_public_metadata_file:s0\0";
#[cfg(target_os = "android")]
const DEFAULT_GSI_DATA_SELINUX_LABEL: &[u8] = b"u:object_r:gsi_data_file:s0\0";

/// Overview of all DSU installations under a metadata root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsuOverview {
    pub active_slot: Option<String>,
    pub slots: Vec<DsuSlot>,
}

/// One installed DSU slot discovered under `<meta_root>/<slot>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsuSlot {
    pub name: String,
    pub active: bool,
    pub status: DsuStatus,
    pub install_dir: Option<String>,
    pub partitions: Vec<DsuPartition>,
    pub total_bytes: u64,
    pub userdata_bytes: u64,
    pub data_free_bytes: Option<u64>,
    pub has_userdata: bool,
    pub data_accessible: bool,
}

/// Logical partition size reported by a DSU slot's `lp_metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsuPartition {
    pub name: String,
    pub bytes: u64,
}

/// Effective boot status for a DSU slot as interpreted by `libgsi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsuStatus {
    EnabledSticky,
    EnabledOneShot,
    Disabled,
    PendingWipe,
    BootAttempts { count: u32, one_shot: bool },
    Unknown(String),
}

/// Target next-boot mode selectable in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsuBootMode {
    Stock,
    OneShot,
    Sticky,
}

/// Validate a DSU slot name so it cannot escape `meta_root`.
fn validate_slot_name(slot: &str) -> Result<()> {
    ensure!(!slot.is_empty(), "DSU slot name is empty");
    ensure!(
        !slot.contains('/') && !slot.contains('\\') && slot != "." && slot != "..",
        "invalid DSU slot name {slot:?}"
    );
    Ok(())
}

fn slot_dir(meta_root: &Path, slot: &str) -> Result<PathBuf> {
    validate_slot_name(slot)?;
    let dir = meta_root.join(slot);
    ensure!(dir.is_dir(), "DSU slot {slot:?} does not exist in {}", meta_root.display());
    Ok(dir)
}

fn read_trimmed(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

#[cfg(unix)]
fn get_selinux_xattr(path: &Path) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = c"security.selinux";
    let len = unsafe { libc::lgetxattr(c_path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if len <= 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let got = unsafe { libc::lgetxattr(c_path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if got <= 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

#[cfg(unix)]
fn set_selinux_xattr_best_effort(path: &Path, label: &[u8]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else { return };
    let name = c"security.selinux";
    let rc = unsafe { libc::lsetxattr(c_path.as_ptr(), name.as_ptr(), label.as_ptr().cast(), label.len(), 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error();
        if code != Some(libc::EOPNOTSUPP) && code != Some(libc::ENOTSUP) && code != Some(libc::EPERM) {
            let _ = err;
        }
    }
}

fn atomic_write_metadata_bytes(dir: &Path, file_name: &str, content: &[u8]) -> Result<()> {
    let target = dir.join(file_name);
    let tmp = dir.join(format!("{file_name}.new"));

    #[cfg(unix)]
    let (label, mode) = {
        use std::os::unix::fs::PermissionsExt;
        let default_label = if file_name == ACTIVE_FILE {
            DEFAULT_GSI_PUBLIC_META_SELINUX_LABEL
        } else {
            DEFAULT_GSI_META_SELINUX_LABEL
        };
        let label = get_selinux_xattr(&target)
            .or_else(|| {
                if file_name == ACTIVE_FILE {
                    None
                } else {
                    get_selinux_xattr(dir)
                }
            })
            .unwrap_or_else(|| default_label.to_vec());
        let default_mode = match file_name {
            LP_METADATA_FILE => 0o600,
            ACTIVE_FILE => 0o664,
            _ => 0o644,
        };
        let mode = fs::metadata(&target)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(default_mode);
        (label, mode)
    };

    let mut file = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    file.write_all(content).with_context(|| format!("write {}", tmp.display()))?;
    file.sync_all().with_context(|| format!("sync {}", tmp.display()))?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        set_selinux_xattr_best_effort(&tmp, &label);
    }

    fs::rename(&tmp, &target).with_context(|| format!("rename {} over {}", tmp.display(), target.display()))?;
    if let Ok(folder) = File::open(dir) {
        let _ = folder.sync_all();
    }
    Ok(())
}

fn atomic_write_metadata(dir: &Path, file_name: &str, content: &str) -> Result<()> {
    atomic_write_metadata_bytes(dir, file_name, content.as_bytes())
}

fn parse_status(raw: Option<&str>, one_shot: bool) -> DsuStatus {
    match raw {
        Some(STATUS_DISABLED) => DsuStatus::Disabled,
        Some(STATUS_WIPE) => DsuStatus::PendingWipe,
        Some(STATUS_OK) | Some("0") => {
            if one_shot {
                DsuStatus::EnabledOneShot
            } else {
                DsuStatus::EnabledSticky
            }
        }
        Some(other) => {
            if let Ok(count) = other.parse::<u32>()
                && count >= 1
            {
                return DsuStatus::BootAttempts { count, one_shot };
            }
            DsuStatus::Unknown(other.to_string())
        }
        None => DsuStatus::Unknown(String::new()),
    }
}

fn is_userdata_chunk_name(name: &str) -> bool {
    if let Some(suffix) = name.strip_prefix("userdata_gsi.img.") {
        return !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(suffix) = name.strip_prefix("userdata_gsi.") {
        return !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit());
    }
    false
}

#[cfg(unix)]
fn free_bytes_at(dir: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 { stat.f_frsize as u64 } else { stat.f_bsize as u64 };
    Some((stat.f_bavail as u64).saturating_mul(frsize))
}

#[cfg(not(unix))]
fn free_bytes_at(_dir: &Path) -> Option<u64> {
    None
}

fn parse_install_dir_stats(dir: &Path) -> (bool, bool, u64, u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (false, false, 0, 0);
    };
    let mut accessible = false;
    let mut total_bytes = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                if name.starts_with("userdata_gsi") || name.starts_with("system_gsi") {
                    accessible = true;
                }
            } else {
                accessible = true;
            }
        }
    }
    let userdata_files = find_userdata_files(dir).unwrap_or_default();
    let has_userdata = !userdata_files.is_empty();
    let userdata_bytes: u64 = userdata_files
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    // An existing readable directory with no errors is treated as accessible
    // even when only empty/placeholder metadata exists.
    if !accessible && fs::read_dir(dir).is_ok() {
        accessible = true;
    }
    (accessible, has_userdata, total_bytes, userdata_bytes)
}

/// Inspect all DSU slots under `meta_root`. Returns an empty overview when
/// `meta_root` does not exist.
pub fn read_overview(meta_root: &Path) -> Result<DsuOverview> {
    if !meta_root.exists() {
        return Ok(DsuOverview {
            active_slot: None,
            slots: Vec::new(),
        });
    }

    let active_slot = read_trimmed(&meta_root.join(ACTIVE_FILE))?;
    let global_status = read_trimmed(&meta_root.join(INSTALL_STATUS_FILE))?;
    let one_shot = meta_root.join(ONE_SHOT_BOOT_FILE).exists();

    let mut slot_dirs = Vec::new();
    for entry in fs::read_dir(meta_root).with_context(|| format!("read {}", meta_root.display()))? {
        let entry = entry.with_context(|| format!("read entry in {}", meta_root.display()))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let has_lp = path.join(LP_METADATA_FILE).exists();
        let has_dir = path.join(INSTALL_DIR_FILE).exists();
        if has_lp || has_dir {
            slot_dirs.push((name, path));
        }
    }

    let slot_count = slot_dirs.len();
    let mut slots = Vec::with_capacity(slot_count);
    for (name, path) in slot_dirs {
        let is_active = match &active_slot {
            Some(active) => active == &name,
            None => slot_count == 1 && global_status.is_some(),
        };

        let install_dir = read_trimmed(&path.join(INSTALL_DIR_FILE))?;
        let (data_accessible, dir_has_userdata, dir_bytes, dir_userdata_bytes) = match &install_dir {
            Some(dir) => parse_install_dir_stats(Path::new(dir)),
            None => (false, false, 0, 0),
        };
        let data_free_bytes = if data_accessible {
            install_dir.as_deref().and_then(|dir| free_bytes_at(Path::new(dir)))
        } else {
            None
        };

        let lp_path = path.join(LP_METADATA_FILE);
        let mut partitions = Vec::new();
        let mut total_bytes = 0u64;
        let mut lp_userdata_bytes = 0u64;
        let mut lp_has_userdata = false;
        if lp_path.exists()
            && let Ok(md) = skyward_lp::read_image(&lp_path)
        {
            for p in md.partitions {
                let bytes = p.bytes();
                total_bytes = total_bytes.saturating_add(bytes);
                if p.name == "userdata_gsi" || p.name.starts_with("userdata_gsi") {
                    lp_has_userdata = true;
                    lp_userdata_bytes = lp_userdata_bytes.saturating_add(bytes);
                }
                partitions.push(DsuPartition { name: p.name, bytes });
            }
        }
        if total_bytes == 0 && dir_bytes > 0 {
            total_bytes = dir_bytes;
        }
        let userdata_bytes = if lp_userdata_bytes > 0 {
            lp_userdata_bytes
        } else {
            dir_userdata_bytes
        };

        let status = if is_active {
            parse_status(global_status.as_deref(), one_shot)
        } else {
            DsuStatus::Disabled
        };

        slots.push(DsuSlot {
            name,
            active: is_active,
            status,
            install_dir,
            partitions,
            total_bytes,
            userdata_bytes,
            data_free_bytes,
            has_userdata: lp_has_userdata || dir_has_userdata,
            data_accessible,
        });
    }

    slots.sort_by(|a, b| b.active.cmp(&a.active).then_with(|| a.name.cmp(&b.name)));
    Ok(DsuOverview { active_slot, slots })
}

/// Enable `slot` for either a single one-shot boot or persistent sticky boot.
pub fn enable_slot(meta_root: &Path, slot: &str, one_shot: bool) -> Result<()> {
    let _ = slot_dir(meta_root, slot)?;
    atomic_write_metadata(meta_root, ACTIVE_FILE, slot)?;
    if one_shot {
        atomic_write_metadata(meta_root, ONE_SHOT_BOOT_FILE, "1")?;
    } else {
        remove_if_exists(&meta_root.join(ONE_SHOT_BOOT_FILE))?;
    }
    atomic_write_metadata(meta_root, INSTALL_STATUS_FILE, STATUS_OK)?;
    Ok(())
}

/// Disable DSU boot so the next reboot starts the stock system.
pub fn disable(meta_root: &Path) -> Result<()> {
    fs::create_dir_all(meta_root).with_context(|| format!("create {}", meta_root.display()))?;
    remove_if_exists(&meta_root.join(ONE_SHOT_BOOT_FILE))?;
    atomic_write_metadata(meta_root, INSTALL_STATUS_FILE, STATUS_DISABLED)?;
    Ok(())
}

/// Mark `slot` to be wiped by `gsid` on the next boot into the stock system.
pub fn mark_wipe(meta_root: &Path, slot: &str) -> Result<()> {
    let _ = slot_dir(meta_root, slot)?;
    atomic_write_metadata(meta_root, ACTIVE_FILE, slot)?;
    remove_if_exists(&meta_root.join(ONE_SHOT_BOOT_FILE))?;
    atomic_write_metadata(meta_root, INSTALL_STATUS_FILE, STATUS_WIPE)?;
    Ok(())
}

/// Verify that `candidate` is strictly inside `allowed_root` without parent
/// directory traversal components.
fn validated_data_dir(allowed_root: &Path, raw: &str) -> Result<PathBuf> {
    let candidate = Path::new(raw);
    ensure!(candidate.is_absolute(), "DSU install_dir {raw:?} is not absolute");
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            bail!("DSU install_dir {raw:?} contains '..'");
        }
    }
    let root_canon = fs::canonicalize(allowed_root).unwrap_or_else(|_| allowed_root.to_path_buf());
    let cand_check = if candidate.exists() {
        fs::canonicalize(candidate).with_context(|| format!("canonicalize {}", candidate.display()))?
    } else {
        candidate.to_path_buf()
    };
    ensure!(
        cand_check != root_canon && cand_check.starts_with(&root_canon),
        "DSU install_dir {raw:?} is outside {}",
        allowed_root.display()
    );
    Ok(cand_check)
}

fn remove_metadata_encryption_dir(slot_dir: &Path, allowed_meta_enc_root: &Path) -> Result<()> {
    if let Some(raw_enc_dir) = read_trimmed(&slot_dir.join(METADATA_ENCRYPTION_DIR_FILE))? {
        let enc_dir = validated_data_dir(allowed_meta_enc_root, &raw_enc_dir)?;
        if enc_dir.exists() {
            fs::remove_dir_all(&enc_dir)
                .with_context(|| format!("remove DSU metadata encryption dir {}", enc_dir.display()))?;
        }
    }
    Ok(())
}

/// Delete a DSU slot's backing data directory (validated under
/// `allowed_data_root`), its metadata-encryption key directory (validated under
/// `allowed_meta_enc_root`), and its metadata directory immediately.
pub fn delete_slot(
    meta_root: &Path,
    allowed_data_root: &Path,
    allowed_meta_enc_root: &Path,
    slot: &str,
) -> Result<()> {
    let dir = slot_dir(meta_root, slot)?;
    if let Some(raw_install_dir) = read_trimmed(&dir.join(INSTALL_DIR_FILE))? {
        let data_dir = validated_data_dir(allowed_data_root, &raw_install_dir)?;
        if data_dir.exists() {
            fs::remove_dir_all(&data_dir)
                .with_context(|| format!("remove DSU data {}", data_dir.display()))?;
        }
    }
    remove_metadata_encryption_dir(&dir, allowed_meta_enc_root)?;
    fs::remove_dir_all(&dir).with_context(|| format!("remove DSU metadata {}", dir.display()))?;

    let active_slot = read_trimmed(&meta_root.join(ACTIVE_FILE))?;
    if active_slot.as_deref() == Some(slot) || active_slot.is_none() {
        let mut remaining: Vec<String> = Vec::new();
        for entry in fs::read_dir(meta_root).with_context(|| format!("read {}", meta_root.display()))? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() && (path.join(LP_METADATA_FILE).exists() || path.join(INSTALL_DIR_FILE).exists()) {
                remaining.push(entry.file_name().to_string_lossy().to_string());
            }
        }
        remaining.sort();
        remove_if_exists(&meta_root.join(ONE_SHOT_BOOT_FILE))?;
        if let Some(next) = remaining.first() {
            atomic_write_metadata(meta_root, ACTIVE_FILE, next)?;
            atomic_write_metadata(meta_root, INSTALL_STATUS_FILE, STATUS_DISABLED)?;
        } else {
            remove_if_exists(&meta_root.join(ACTIVE_FILE))?;
            remove_if_exists(&meta_root.join(INSTALL_STATUS_FILE))?;
            remove_if_exists(&meta_root.join(BOOTED_FILE))?;
            remove_if_exists(&meta_root.join(LP_NAMES_FILE))?;
        }
    }
    Ok(())
}

/// Locate the actual `userdata_gsi` backing image files.
///
/// Android 17 `libfiemap` writes a tiny text manifest file named
/// `userdata_gsi.img` (e.g. `"userdata_gsi.img.0000\n"`) alongside the real
/// numbered backing file(s). Prefer numbered chunks whenever present, and only
/// fall back to `userdata_gsi.img` when it is larger than 4 KiB.
fn find_userdata_files(data_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut parts = Vec::new();
    for entry in fs::read_dir(data_dir).with_context(|| format!("read {}", data_dir.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_userdata_chunk_name(&name) && entry.path().is_file() {
            parts.push((name, entry.path()));
        }
    }
    if !parts.is_empty() {
        parts.sort_by(|a, b| a.0.cmp(&b.0));
        return Ok(parts.into_iter().map(|(_, p)| p).collect());
    }
    let single = data_dir.join("userdata_gsi.img");
    if single.is_file() && fs::metadata(&single).map(|m| m.len() > 4096).unwrap_or(false) {
        return Ok(vec![single]);
    }
    Ok(Vec::new())
}

/// Replace the extents of `userdata_gsi` in `md` with the physical byte ranges
/// in `extents_bytes`, validating alignment and bounds against the target block
/// device and bumping the partition group's `maximum_size` if needed.
pub fn replace_userdata_extents(
    md: &mut skyward_lp::Metadata,
    extents_bytes: &[(u64, u64)],
) -> Result<()> {
    ensure!(!extents_bytes.is_empty(), "new userdata_gsi extent list is empty");
    let idx = md
        .partitions
        .iter()
        .position(|p| p.name == "userdata_gsi")
        .context("lp_metadata does not contain userdata_gsi")?;
    let device = md.partitions[idx]
        .extents
        .iter()
        .find_map(|e| match *e {
            skyward_lp::Extent::Linear { device, .. } => Some(device),
            skyward_lp::Extent::Zero { .. } => None,
        })
        .unwrap_or(0);
    let dev_size = md
        .block_devices
        .get(device)
        .with_context(|| format!("userdata_gsi references missing block device {device}"))?
        .size;
    let sector_size = skyward_lp::SECTOR_SIZE;
    let mut new_extents = Vec::with_capacity(extents_bytes.len());
    for &(offset, len) in extents_bytes {
        ensure!(len > 0, "userdata_gsi extent length is zero");
        ensure!(
            offset.is_multiple_of(sector_size) && len.is_multiple_of(sector_size),
            "userdata_gsi extent ({offset}, {len}) is not aligned to {sector_size}-byte sectors"
        );
        let end = offset
            .checked_add(len)
            .context("userdata_gsi extent overflows u64")?;
        ensure!(
            end <= dev_size,
            "userdata_gsi extent {offset}..{end} exceeds block device size {dev_size}"
        );
        new_extents.push(skyward_lp::Extent::Linear {
            sectors: len / sector_size,
            device,
            sector: offset / sector_size,
        });
    }
    let group_idx = md.partitions[idx].group;
    md.partitions[idx].extents = new_extents;
    if group_idx < md.groups.len() && md.groups[group_idx].maximum_size != 0 {
        let total: u64 = md
            .partitions
            .iter()
            .filter(|p| p.group == group_idx)
            .map(skyward_lp::Partition::bytes)
            .sum();
        if total > md.groups[group_idx].maximum_size {
            md.groups[group_idx].maximum_size = total;
        }
    }
    Ok(())
}

#[cfg(target_os = "android")]
mod resize_sys {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const F2FS_MAGIC: i64 = 0xF2F5_2010;
    const EXT4_MAGIC: i64 = 0xEF53;
    const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
    const FS_IOC_FIEMAP: u32 = 0xC020_660B;
    const F2FS_IOC_SET_PIN_FILE: u32 = 0x4004_F50D;
    const F2FS_IOC_GET_PIN_FILE: u32 = 0x8004_F50E;
    const FS_NOCOW_FL: libc::c_int = 0x0080_0000;
    const FIEMAP_FLAG_SYNC: u32 = 0x1;
    const FIEMAP_EXTENT_LAST: u32 = 0x1;
    /// Disallow unknown, delalloc, encoded, encrypted (0x80), inline/tail, or shared extents.
    const UNFIT: u32 = 0x2 | 0x4 | 0x8 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x2000;
    const MAX_EXTENTS: usize = 50_000;
    const FIEMAP_LEN: usize = 32;
    const EXTENT_LEN: usize = 56;
    const MAX_CHUNK_BYTES: u64 = 128 << 30;

    fn ioctl(f: &File, request: u32, arg: *mut libc::c_void) -> std::io::Result<()> {
        if unsafe { libc::ioctl(f.as_raw_fd(), request as libc::c_int, arg) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn filesystem(path: &Path) -> Result<(i64, u64)> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).context("path contains NUL")?;
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("statfs {}", path.display()));
        }
        Ok((s.f_type as i64, s.f_bsize as u64))
    }

    fn block_name(dev: (u32, u32)) -> Result<String> {
        let link = format!("/sys/dev/block/{}:{}", dev.0, dev.1);
        let target = fs::read_link(&link).with_context(|| format!("read {link}"))?;
        Ok(target.file_name().context("block device link has no name")?.to_string_lossy().into_owned())
    }

    fn pins_first(f: &File) -> Result<bool> {
        let dev = f.metadata()?.dev() as libc::dev_t;
        let name = block_name((libc::major(dev) as u32, libc::minor(dev) as u32))?;
        let features = fs::read_to_string(format!("/sys/fs/f2fs/{name}/features"))
            .with_context(|| format!("read f2fs features for {name}"))?;
        Ok(features.trim().split(", ").any(|feat| feat == "pin_file"))
    }

    fn pin(f: &File) -> Result<()> {
        let mut on: u32 = 1;
        ioctl(f, F2FS_IOC_SET_PIN_FILE, &mut on as *mut _ as *mut libc::c_void)
            .context("F2FS_IOC_SET_PIN_FILE")
    }

    fn pinned(f: &File) -> Result<bool> {
        let mut flags: libc::c_int = 0;
        ioctl(f, FS_IOC_GETFLAGS, &mut flags as *mut _ as *mut libc::c_void)
            .context("FS_IOC_GETFLAGS")?;
        if flags & FS_NOCOW_FL == 0 {
            return Ok(false);
        }
        let mut moved: u32 = 0;
        ioctl(f, F2FS_IOC_GET_PIN_FILE, &mut moved as *mut _ as *mut libc::c_void)
            .context("F2FS_IOC_GET_PIN_FILE")?;
        Ok(moved == 0)
    }

    fn extents(f: &File) -> Result<Vec<(u64, u64)>> {
        let mut buf = vec![0u8; FIEMAP_LEN + MAX_EXTENTS * EXTENT_LEN];
        buf[8..16].copy_from_slice(&u64::MAX.to_ne_bytes());
        buf[16..20].copy_from_slice(&FIEMAP_FLAG_SYNC.to_ne_bytes());
        buf[24..28].copy_from_slice(&(MAX_EXTENTS as u32).to_ne_bytes());
        ioctl(f, FS_IOC_FIEMAP, buf.as_mut_ptr() as *mut libc::c_void).context("FS_IOC_FIEMAP")?;
        let u64_at = |at: usize| u64::from_ne_bytes(buf[at..at + 8].try_into().expect("8 bytes"));
        let u32_at = |at: usize| u32::from_ne_bytes(buf[at..at + 4].try_into().expect("4 bytes"));
        let count = u32_at(20) as usize;
        ensure!(count > 0, "allocated file returned zero extents");
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut next_logical = 0u64;
        for k in 0..count {
            let at = FIEMAP_LEN + k * EXTENT_LEN;
            let (logical, physical, length, flags) = (u64_at(at), u64_at(at + 8), u64_at(at + 16), u32_at(at + 40));
            ensure!(flags & UNFIT == 0, "extent at {logical} has unfit flags {flags:#x}");
            ensure!((k + 1 == count) == (flags & FIEMAP_EXTENT_LAST != 0), "extents out of order");
            ensure!(logical == next_logical, "extent hole at {next_logical}");
            next_logical = logical + length;
            match out.last_mut() {
                Some((offset, len)) if *offset + *len == physical => *len += length,
                _ => out.push((physical, length)),
            }
        }
        Ok(out)
    }

    fn zero_head(f: &mut File, limit: u64) -> Result<()> {
        let zeros = vec![0u8; WIPE_CHUNK_BYTES];
        f.seek(SeekFrom::Start(0))?;
        let mut done = 0u64;
        while done < limit {
            let n = ((limit - done) as usize).min(zeros.len());
            f.write_all(&zeros[..n])?;
            done += n as u64;
        }
        Ok(())
    }

    /// Reallocate `userdata_gsi` backing files to `target_bytes`, update
    /// `<slot>/lp_metadata` atomically with the new physical extents, and
    /// remove `metadata_encryption_dir` so Android `vold` formats fresh
    /// userdata with a new key on the next DSU boot.
    pub fn resize_userdata(
        meta_root: &Path,
        allowed_data_root: &Path,
        allowed_meta_enc_root: &Path,
        slot: &str,
        target_bytes: u64,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<()> {
        let dir = slot_dir(meta_root, slot)?;
        let lp_path = dir.join(LP_METADATA_FILE);
        let mut md = skyward_lp::read_image(&lp_path)
            .with_context(|| format!("read {}", lp_path.display()))?;
        ensure!(
            md.partitions.iter().any(|p| p.name == "userdata_gsi"),
            "DSU slot {slot:?} has no userdata_gsi partition"
        );
        let raw_install_dir = read_trimmed(&dir.join(INSTALL_DIR_FILE))?
            .with_context(|| format!("DSU slot {slot:?} has no {INSTALL_DIR_FILE}"))?;
        let data_dir = validated_data_dir(allowed_data_root, &raw_install_dir)?;

        let (kind, block) = filesystem(&data_dir)?;
        ensure!(
            kind == F2FS_MAGIC || kind == EXT4_MAGIC,
            "{} uses unsupported filesystem {kind:#x}",
            data_dir.display()
        );
        ensure!(block > 0, "invalid filesystem block size");
        let target_bytes = target_bytes.div_ceil(block) * block;
        ensure!(target_bytes >= (1 << 30), "target size must be at least 1 GiB");

        let old_files = find_userdata_files(&data_dir)?;
        let old_userdata_bytes: u64 = old_files
            .iter()
            .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
            .sum();
        let free_bytes = free_bytes_at(&data_dir).context("read free space on /data")?;
        ensure!(
            free_bytes.saturating_add(old_userdata_bytes) >= target_bytes.saturating_add(RESIZE_HEADROOM_BYTES),
            "not enough free space on /data for {} bytes",
            target_bytes
        );

        let selinux_label = old_files
            .first()
            .and_then(|p| get_selinux_xattr(p))
            .or_else(|| get_selinux_xattr(&data_dir))
            .unwrap_or_else(|| DEFAULT_GSI_DATA_SELINUX_LABEL.to_vec());

        // Remove existing userdata_gsi backing files, manifest, and any stale temp files.
        for path in &old_files {
            fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
        }
        remove_if_exists(&data_dir.join("userdata_gsi.img"))?;
        if let Ok(entries) = fs::read_dir(&data_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("userdata_gsi.img.") && name.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let manifest_path = data_dir.join("userdata_gsi.img");
        let mut created: Vec<PathBuf> = Vec::new();
        let mut chunk_names: Vec<String> = Vec::new();
        let mut all_extents: Vec<(u64, u64)> = Vec::new();
        let mut allocated = 0u64;
        let mut chunk_idx = 0usize;

        let alloc_result = (|| -> Result<()> {
            while allocated < target_bytes {
                let chunk_size = (target_bytes - allocated).min(MAX_CHUNK_BYTES);
                let chunk_name = format!("userdata_gsi.img.{chunk_idx:04}");
                let chunk_path = data_dir.join(&chunk_name);
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&chunk_path)
                    .with_context(|| format!("create {}", chunk_path.display()))?;
                created.push(chunk_path.clone());
                chunk_names.push(chunk_name);

                let first = kind == F2FS_MAGIC && pins_first(&f)?;
                if first {
                    pin(&f)?;
                }

                let mut got = 0u64;
                loop {
                    if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, chunk_size as libc::off_t) } == 0 {
                        break;
                    }
                    let e = std::io::Error::last_os_error();
                    ensure!(
                        e.raw_os_error() == Some(libc::EAGAIN),
                        "allocate {chunk_size} bytes for {}: {e}",
                        chunk_path.display()
                    );
                    let now = f.metadata()?.len();
                    ensure!(
                        now > got,
                        "out of space allocating {}: got {now} of {chunk_size}",
                        chunk_path.display()
                    );
                    got = now;
                    progress(allocated + got, target_bytes);
                }

                if first {
                    if chunk_idx == 0 {
                        zero_head(&mut f, WIPE_HEAD_BYTES.min(chunk_size))?;
                    }
                } else {
                    let zeros = vec![0u8; 1 << 20];
                    f.seek(SeekFrom::Start(0))?;
                    let mut written = 0u64;
                    while written < chunk_size {
                        let n = ((chunk_size - written) as usize).min(zeros.len());
                        f.write_all(&zeros[..n])?;
                        written += n as u64;
                        progress(allocated + written, target_bytes);
                    }
                    if kind == F2FS_MAGIC {
                        pin(&f)?;
                    }
                }

                f.sync_all().with_context(|| format!("sync {}", chunk_path.display()))?;
                ensure!(kind != F2FS_MAGIC || pinned(&f)?, "f2fs did not pin {}", chunk_path.display());

                let chunk_extents = extents(&f)?;
                for (offset, len) in chunk_extents {
                    match all_extents.last_mut() {
                        Some((prev_off, prev_len)) if *prev_off + *prev_len == offset => *prev_len += len,
                        _ => all_extents.push((offset, len)),
                    }
                }
                set_selinux_xattr_best_effort(&chunk_path, &selinux_label);

                allocated += chunk_size;
                chunk_idx += 1;
                progress(allocated, target_bytes);
            }
            // Write Android 17 libfiemap text manifest listing each chunk filename.
            let manifest_text = chunk_names.iter().map(|n| format!("{n}\n")).collect::<String>();
            let mut mf = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o640)
                .open(&manifest_path)
                .with_context(|| format!("create {}", manifest_path.display()))?;
            created.push(manifest_path.clone());
            mf.write_all(manifest_text.as_bytes())
                .with_context(|| format!("write {}", manifest_path.display()))?;
            mf.sync_all().with_context(|| format!("sync {}", manifest_path.display()))?;
            drop(mf);
            set_selinux_xattr_best_effort(&manifest_path, &selinux_label);
            if let Ok(folder) = File::open(&data_dir) {
                let _ = folder.sync_all();
            }
            Ok(())
        })();

        if let Err(e) = alloc_result {
            for path in created {
                let _ = fs::remove_file(path);
            }
            return Err(e);
        }

        replace_userdata_extents(&mut md, &all_extents)?;
        let blob = skyward_lp::serialize_image(&md)?;
        atomic_write_metadata_bytes(&dir, LP_METADATA_FILE, &blob)?;
        remove_metadata_encryption_dir(&dir, allowed_meta_enc_root)?;
        Ok(())
    }
}

#[cfg(target_os = "android")]
pub use resize_sys::resize_userdata;

/// Zero up to 16 MiB at the beginning of a DSU slot's `userdata_gsi` backing
/// file(s) **in place** (no truncate or unlink) so `fiemap` extents stay valid,
/// and remove any configured `metadata_encryption_dir` so Android `vold`
/// regenerates a fresh key on next boot.
pub fn wipe_userdata(
    meta_root: &Path,
    allowed_data_root: &Path,
    allowed_meta_enc_root: &Path,
    slot: &str,
) -> Result<()> {
    let dir = slot_dir(meta_root, slot)?;
    let raw_install_dir = read_trimmed(&dir.join(INSTALL_DIR_FILE))?
        .with_context(|| format!("DSU slot {slot:?} has no {INSTALL_DIR_FILE}"))?;
    let data_dir = validated_data_dir(allowed_data_root, &raw_install_dir)?;
    let files = find_userdata_files(&data_dir)?;
    ensure!(!files.is_empty(), "no userdata_gsi backing image found in {}", data_dir.display());

    let zeros = vec![0u8; WIPE_CHUNK_BYTES];
    let mut remaining = WIPE_HEAD_BYTES;
    for path in files {
        if remaining == 0 {
            break;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        let file_len = file.seek(SeekFrom::End(0)).with_context(|| format!("size {}", path.display()))?;
        let to_zero = remaining.min(file_len);
        file.seek(SeekFrom::Start(0)).with_context(|| format!("seek {}", path.display()))?;
        let mut written = 0u64;
        while written < to_zero {
            let chunk = ((to_zero - written) as usize).min(zeros.len());
            file.write_all(&zeros[..chunk]).with_context(|| format!("zero {}", path.display()))?;
            written += chunk as u64;
        }
        file.sync_all().with_context(|| format!("sync {}", path.display()))?;
        remaining -= to_zero;
    }
    remove_metadata_encryption_dir(&dir, allowed_meta_enc_root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use zerocopy::byteorder::little_endian::{U16, U32, U64};
    use zerocopy::{FromZeros, Immutable, IntoBytes, KnownLayout};

    #[derive(FromZeros, IntoBytes, KnownLayout, Immutable, Clone)]
    #[repr(C)]
    struct TestGeometry {
        magic: U32,
        struct_size: U32,
        checksum: [u8; 32],
        metadata_max_size: U32,
        metadata_slot_count: U32,
        logical_block_size: U32,
    }

    #[derive(FromZeros, IntoBytes, KnownLayout, Immutable, Clone)]
    #[repr(C)]
    struct TestTable {
        offset: U32,
        num_entries: U32,
        entry_size: U32,
    }

    #[derive(FromZeros, IntoBytes, KnownLayout, Immutable, Clone)]
    #[repr(C)]
    struct TestHeader {
        magic: U32,
        major_version: U16,
        minor_version: U16,
        header_size: U32,
        header_checksum: [u8; 32],
        tables_size: U32,
        tables_checksum: [u8; 32],
        partitions: TestTable,
        extents: TestTable,
        groups: TestTable,
        block_devices: TestTable,
        flags: U32,
        reserved: [u8; 124],
    }

    #[derive(IntoBytes, KnownLayout, Immutable)]
    #[repr(C)]
    struct TestPartition {
        name: [u8; 36],
        attributes: U32,
        first_extent_index: U32,
        num_extents: U32,
        group_index: U32,
    }

    #[derive(IntoBytes, KnownLayout, Immutable)]
    #[repr(C)]
    struct TestExtent {
        num_sectors: U64,
        target_type: U32,
        target_data: U64,
        target_source: U32,
    }

    #[derive(IntoBytes, KnownLayout, Immutable)]
    #[repr(C)]
    struct TestGroup {
        name: [u8; 36],
        flags: U32,
        maximum_size: U64,
    }

    #[derive(IntoBytes, KnownLayout, Immutable)]
    #[repr(C)]
    struct TestBlockDevice {
        first_logical_sector: U64,
        alignment: U32,
        alignment_offset: U32,
        size: U64,
        partition_name: [u8; 36],
        flags: U32,
    }

    fn fixed_name(s: &str) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..s.len()].copy_from_slice(s.as_bytes());
        out
    }

    fn build_lp_image(parts: &[(&str, u64)]) -> Vec<u8> {
        let mut geom = TestGeometry::new_zeroed();
        geom.magic = U32::new(0x616c_4467);
        geom.struct_size = U32::new(std::mem::size_of::<TestGeometry>() as u32);
        geom.metadata_max_size = U32::new(65536);
        geom.metadata_slot_count = U32::new(1);
        geom.logical_block_size = U32::new(4096);
        let geom_sum: [u8; 32] = Sha256::digest(geom.as_bytes()).into();
        geom.checksum = geom_sum;

        let mut partitions = Vec::new();
        let mut extents = Vec::new();
        let mut next_sector = 0u64;
        for (idx, &(name, sectors)) in parts.iter().enumerate() {
            partitions.extend_from_slice(
                TestPartition {
                    name: fixed_name(name),
                    attributes: U32::new(0),
                    first_extent_index: U32::new(idx as u32),
                    num_extents: U32::new(1),
                    group_index: U32::new(0),
                }
                .as_bytes(),
            );
            extents.extend_from_slice(
                TestExtent {
                    num_sectors: U64::new(sectors),
                    target_type: U32::new(0),
                    target_data: U64::new(next_sector),
                    target_source: U32::new(0),
                }
                .as_bytes(),
            );
            next_sector += sectors;
        }
        let groups = TestGroup {
            name: fixed_name("default"),
            flags: U32::new(0),
            maximum_size: U64::new(0),
        };
        let bdev = TestBlockDevice {
            // Standalone libfiemap lp_metadata commonly sets first_logical_sector = 0.
            first_logical_sector: U64::new(0),
            alignment: U32::new(4096),
            alignment_offset: U32::new(0),
            size: U64::new(next_sector * 512),
            partition_name: fixed_name("super"),
            flags: U32::new(0),
        };
        let tables = [partitions, extents, groups.as_bytes().to_vec(), bdev.as_bytes().to_vec()].concat();
        let ext_at = parts.len() * std::mem::size_of::<TestPartition>();
        let grp_at = ext_at + parts.len() * std::mem::size_of::<TestExtent>();
        let bdev_at = grp_at + std::mem::size_of::<TestGroup>();

        let mut hdr = TestHeader::new_zeroed();
        hdr.magic = U32::new(0x414c_5030);
        hdr.major_version = U16::new(10);
        hdr.minor_version = U16::new(0);
        hdr.header_size = U32::new(128);
        hdr.tables_size = U32::new(tables.len() as u32);
        hdr.tables_checksum = Sha256::digest(&tables).into();
        hdr.partitions = TestTable {
            offset: U32::new(0),
            num_entries: U32::new(parts.len() as u32),
            entry_size: U32::new(std::mem::size_of::<TestPartition>() as u32),
        };
        hdr.extents = TestTable {
            offset: U32::new(ext_at as u32),
            num_entries: U32::new(parts.len() as u32),
            entry_size: U32::new(std::mem::size_of::<TestExtent>() as u32),
        };
        hdr.groups = TestTable {
            offset: U32::new(grp_at as u32),
            num_entries: U32::new(1),
            entry_size: U32::new(std::mem::size_of::<TestGroup>() as u32),
        };
        hdr.block_devices = TestTable {
            offset: U32::new(bdev_at as u32),
            num_entries: U32::new(1),
            entry_size: U32::new(std::mem::size_of::<TestBlockDevice>() as u32),
        };
        let hdr_sum: [u8; 32] = Sha256::digest(&hdr.as_bytes()[..128]).into();
        hdr.header_checksum = hdr_sum;

        let mut out = vec![0u8; 4096];
        out[..std::mem::size_of::<TestGeometry>()].copy_from_slice(geom.as_bytes());
        out.extend_from_slice(&hdr.as_bytes()[..128]);
        out.extend_from_slice(&tables);
        out
    }

    fn setup_slot(meta: &Path, data_root: &Path, slot: &str, parts: &[(&str, u64)]) -> PathBuf {
        let sdir = meta.join(slot);
        let ddir = data_root.join(slot);
        fs::create_dir_all(&sdir).unwrap();
        fs::create_dir_all(&ddir).unwrap();
        fs::write(sdir.join(INSTALL_DIR_FILE), ddir.to_string_lossy().as_bytes()).unwrap();
        fs::write(sdir.join(LP_METADATA_FILE), build_lp_image(parts)).unwrap();
        ddir
    }

    #[test]
    fn missing_meta_root_returns_empty_overview() {
        let tmp = tempfile::tempdir().unwrap();
        let ov = read_overview(&tmp.path().join("nonexistent")).unwrap();
        assert_eq!(ov.active_slot, None);
        assert!(ov.slots.is_empty());
    }

    #[test]
    fn reads_multi_slot_and_lp_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        setup_slot(&meta, &data, "dsu", &[("system_gsi", 4096), ("userdata_gsi", 8192)]);
        setup_slot(&meta, &data, "test2", &[("system_gsi", 2048)]);

        enable_slot(&meta, "test2", true).unwrap();
        let ov = read_overview(&meta).unwrap();
        assert_eq!(ov.active_slot.as_deref(), Some("test2"));
        assert_eq!(ov.slots.len(), 2);
        assert_eq!(ov.slots[0].name, "test2");
        assert!(ov.slots[0].active);
        assert_eq!(ov.slots[0].status, DsuStatus::EnabledOneShot);
        assert!(!ov.slots[0].has_userdata);
        assert_eq!(ov.slots[0].total_bytes, 2048 * 512);

        assert_eq!(ov.slots[1].name, "dsu");
        assert!(!ov.slots[1].active);
        assert_eq!(ov.slots[1].status, DsuStatus::Disabled);
        assert!(ov.slots[1].has_userdata);
        assert_eq!(ov.slots[1].total_bytes, (4096 + 8192) * 512);
    }

    #[test]
    fn toggles_sticky_oneshot_disable_and_mark_wipe() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        setup_slot(&meta, &data, "dsu", &[("system_gsi", 1024)]);

        enable_slot(&meta, "dsu", false).unwrap();
        assert!(!meta.join(ONE_SHOT_BOOT_FILE).exists());
        assert_eq!(read_overview(&meta).unwrap().slots[0].status, DsuStatus::EnabledSticky);

        enable_slot(&meta, "dsu", true).unwrap();
        assert!(meta.join(ONE_SHOT_BOOT_FILE).exists());
        assert_eq!(read_overview(&meta).unwrap().slots[0].status, DsuStatus::EnabledOneShot);

        disable(&meta).unwrap();
        assert!(!meta.join(ONE_SHOT_BOOT_FILE).exists());
        assert_eq!(read_overview(&meta).unwrap().slots[0].status, DsuStatus::Disabled);

        mark_wipe(&meta, "dsu").unwrap();
        assert_eq!(read_overview(&meta).unwrap().slots[0].status, DsuStatus::PendingWipe);
    }

    #[test]
    fn delete_slot_falls_back_then_cleans_all() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        let enc_root = tmp.path().join("meta_enc");
        let d1 = setup_slot(&meta, &data, "a_slot", &[("system_gsi", 100)]);
        let d2 = setup_slot(&meta, &data, "b_slot", &[("system_gsi", 200)]);
        let e1 = enc_root.join("a_slot");
        fs::create_dir_all(e1.join("key")).unwrap();
        fs::write(meta.join("a_slot").join(METADATA_ENCRYPTION_DIR_FILE), e1.to_string_lossy().as_bytes()).unwrap();
        fs::write(meta.join(BOOTED_FILE), "1").unwrap();
        fs::write(meta.join(LP_NAMES_FILE), "system_gsi").unwrap();

        enable_slot(&meta, "a_slot", true).unwrap();
        delete_slot(&meta, &data, &enc_root, "a_slot").unwrap();
        assert!(!d1.exists());
        assert!(!e1.exists());
        assert!(!meta.join("a_slot").exists());
        assert!(!meta.join(ONE_SHOT_BOOT_FILE).exists());
        assert!(meta.join(BOOTED_FILE).exists());
        let ov = read_overview(&meta).unwrap();
        assert_eq!(ov.active_slot.as_deref(), Some("b_slot"));
        assert_eq!(ov.slots[0].status, DsuStatus::Disabled);

        delete_slot(&meta, &data, &enc_root, "b_slot").unwrap();
        assert!(!d2.exists());
        assert!(!meta.join(ACTIVE_FILE).exists());
        assert!(!meta.join(INSTALL_STATUS_FILE).exists());
        assert!(!meta.join(BOOTED_FILE).exists());
        assert!(!meta.join(LP_NAMES_FILE).exists());
        assert!(read_overview(&meta).unwrap().slots.is_empty());
    }

    #[test]
    fn delete_slot_rejects_install_dir_outside_allowed_root() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        let enc_root = tmp.path().join("meta_enc");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(meta.join("evil")).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&enc_root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(meta.join("evil").join(INSTALL_DIR_FILE), outside.to_string_lossy().as_bytes()).unwrap();

        assert!(delete_slot(&meta, &data, &enc_root, "evil").is_err());
        assert!(outside.exists());
    }

    #[test]
    fn wipe_userdata_zeroes_head_in_place_for_single_and_split_files() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        let enc_root = tmp.path().join("meta_enc");

        // Single image > 16 MiB with metadata_encryption_dir
        let d1 = setup_slot(&meta, &data, "single", &[("userdata_gsi", 64)]);
        let e1 = enc_root.join("single");
        fs::create_dir_all(e1.join("key")).unwrap();
        fs::write(meta.join("single").join(METADATA_ENCRYPTION_DIR_FILE), e1.to_string_lossy().as_bytes()).unwrap();
        let img = d1.join("userdata_gsi.img");
        let total = (WIPE_HEAD_BYTES + 4096) as usize;
        fs::write(&img, vec![0xAAu8; total]).unwrap();
        wipe_userdata(&meta, &data, &enc_root, "single").unwrap();
        assert!(!e1.exists());
        let got = fs::read(&img).unwrap();
        assert_eq!(got.len(), total);
        assert!(got[..WIPE_HEAD_BYTES as usize].iter().all(|&b| b == 0));
        assert!(got[WIPE_HEAD_BYTES as usize..].iter().all(|&b| b == 0xAA));

        // Split images spanning 16 MiB boundary
        let d2 = setup_slot(&meta, &data, "split", &[("userdata_gsi", 64)]);
        let p0 = d2.join("userdata_gsi.img.0000");
        let p1 = d2.join("userdata_gsi.img.0001");
        let s0 = (10 * 1024 * 1024) as usize;
        let s1 = (10 * 1024 * 1024) as usize;
        fs::write(&p0, vec![0xBBu8; s0]).unwrap();
        fs::write(&p1, vec![0xCCu8; s1]).unwrap();
        wipe_userdata(&meta, &data, &enc_root, "split").unwrap();
        let g0 = fs::read(&p0).unwrap();
        let g1 = fs::read(&p1).unwrap();
        assert_eq!(g0.len(), s0);
        assert_eq!(g1.len(), s1);
        assert!(g0.iter().all(|&b| b == 0));
        let rem = (WIPE_HEAD_BYTES as usize) - s0;
        assert!(g1[..rem].iter().all(|&b| b == 0));
        assert!(g1[rem..].iter().all(|&b| b == 0xCC));
    }

    #[test]
    fn replace_userdata_extents_updates_metadata_and_validates_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        setup_slot(&meta, &data, "dsu", &[("system_gsi", 4096), ("userdata_gsi", 2048)]);
        let lp_path = meta.join("dsu").join(LP_METADATA_FILE);
        let mut md = skyward_lp::read_image(&lp_path).unwrap();
        md.block_devices[0].size = 100_000 * 512;
        md.groups[0].maximum_size = 6144 * 512;

        // Unaligned extent rejected.
        assert!(replace_userdata_extents(&mut md, &[(100, 4096)]).is_err());
        // Out-of-bounds extent rejected.
        assert!(replace_userdata_extents(&mut md, &[(0, 100_001 * 512)]).is_err());

        // Growing userdata_gsi bumps group maximum_size and round-trips cleanly.
        let new_len = 8192 * 512;
        replace_userdata_extents(&mut md, &[(4096 * 512, new_len)]).unwrap();
        assert_eq!(md.groups[0].maximum_size, (4096 + 8192) * 512);
        let blob = skyward_lp::serialize_image(&md).unwrap();
        fs::write(&lp_path, &blob).unwrap();
        let back = skyward_lp::read_image(&lp_path).unwrap();
        assert_eq!(back.partition("userdata_gsi").unwrap().bytes(), new_len);
        assert_eq!(back.partition("system_gsi").unwrap().bytes(), 4096 * 512);

        // Shrinking userdata_gsi keeps group maximum_size and updates bytes.
        let small = 1024 * 512;
        replace_userdata_extents(&mut md, &[(8192 * 512, small)]).unwrap();
        assert_eq!(md.partition("userdata_gsi").unwrap().bytes(), small);
        assert_eq!(md.groups[0].maximum_size, (4096 + 8192) * 512);
    }

    #[test]
    fn wipe_userdata_skips_manifest_and_zeroes_numbered_chunk() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("meta");
        let data = tmp.path().join("data");
        let enc_root = tmp.path().join("meta_enc");
        let ddir = setup_slot(&meta, &data, "dsu", &[("userdata_gsi", 64)]);
        let manifest = ddir.join("userdata_gsi.img");
        let chunk = ddir.join("userdata_gsi.img.0000");
        fs::write(&manifest, b"userdata_gsi.img.0000\n").unwrap();
        let chunk_len = (WIPE_HEAD_BYTES + 4096) as usize;
        fs::write(&chunk, vec![0xDDu8; chunk_len]).unwrap();

        let ov = read_overview(&meta).unwrap();
        assert!(ov.slots[0].has_userdata);
        assert_eq!(ov.slots[0].userdata_bytes, 64 * 512);

        wipe_userdata(&meta, &data, &enc_root, "dsu").unwrap();
        assert_eq!(fs::read(&manifest).unwrap(), b"userdata_gsi.img.0000\n");
        let got = fs::read(&chunk).unwrap();
        assert_eq!(got.len(), chunk_len);
        assert!(got[..WIPE_HEAD_BYTES as usize].iter().all(|&b| b == 0));
        assert!(got[WIPE_HEAD_BYTES as usize..].iter().all(|&b| b == 0xDD));
    }
}
