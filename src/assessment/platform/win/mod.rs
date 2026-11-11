// Low-level Windows helpers shared by collectors: registry reads (HKLM) and a
// no-window process runner. Keeping these here means collectors don't repeat the
// brittle bits and can be unit-tested via fixtures of their parsed output.

use std::os::windows::process::CommandExt;

use winreg::enums::*;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

fn hkcu() -> RegKey {
    RegKey::predef(HKEY_CURRENT_USER)
}

/// Read a REG_SZ value under HKLM\{path}. None if missing/unreadable.
pub fn reg_string(path: &str, name: &str) -> Option<String> {
    hklm().open_subkey(path).ok()?.get_value::<String, _>(name).ok()
}

/// Read a REG_DWORD value under HKLM\{path}. None if missing/unreadable.
pub fn reg_u32(path: &str, name: &str) -> Option<u32> {
    hklm().open_subkey(path).ok()?.get_value::<u32, _>(name).ok()
}

/// True if HKLM\{path} exists (used for presence flags, e.g. RebootRequired).
pub fn reg_key_exists(path: &str) -> bool {
    hklm().open_subkey(path).is_ok()
}

/// Enumerate (name, value-as-string) pairs under a key. `hive` selects the root.
/// REG_SZ/REG_EXPAND_SZ values come back as their string; others are skipped.
/// Empty vec if the key is missing/unreadable.
pub fn reg_enum_values(hive: Hive, path: &str) -> Vec<(String, String)> {
    let root = match hive {
        Hive::Hklm => hklm(),
        Hive::Hkcu => hkcu(),
    };
    let Ok(key) = root.open_subkey(path) else {
        return Vec::new();
    };
    key.enum_values()
        .filter_map(|r| r.ok())
        .filter_map(|(name, val)| {
            let s = val.to_string();
            if s.is_empty() {
                None
            } else {
                Some((name, s))
            }
        })
        .collect()
}

/// Enumerate the immediate subkey names under a key. Empty vec if missing/unreadable.
pub fn reg_subkeys(hive: Hive, path: &str) -> Vec<String> {
    let root = match hive {
        Hive::Hklm => hklm(),
        Hive::Hkcu => hkcu(),
    };
    let Ok(key) = root.open_subkey(path) else {
        return Vec::new();
    };
    key.enum_keys().filter_map(|r| r.ok()).collect()
}

/// Read a REG_SZ value under `hive`\{path}\{name}. None if missing/unreadable.
pub fn reg_string_in(hive: Hive, path: &str, name: &str) -> Option<String> {
    let root = match hive {
        Hive::Hklm => hklm(),
        Hive::Hkcu => hkcu(),
    };
    root.open_subkey(path).ok()?.get_value::<String, _>(name).ok()
}

/// Read a REG_DWORD value under `hive`\{path}\{name}. None if missing/unreadable.
pub fn reg_u32_in(hive: Hive, path: &str, name: &str) -> Option<u32> {
    let root = match hive {
        Hive::Hklm => hklm(),
        Hive::Hkcu => hkcu(),
    };
    root.open_subkey(path).ok()?.get_value::<u32, _>(name).ok()
}

/// Which registry root a helper should read from.
#[derive(Debug, Clone, Copy)]
pub enum Hive {
    Hklm,
    Hkcu,
}

/// Fixed-disk volumes with total/free bytes and filesystem label. Uses
/// `GetLogicalDriveStringsW` + `GetDiskFreeSpaceExW` + `GetVolumeInformationW`;
/// only `DRIVE_FIXED` volumes are returned. Empty vec on API failure.
pub fn fixed_volumes() -> Vec<super::super::facts::VolumeInfo> {
    use super::super::facts::VolumeInfo;
    use std::os::windows::ffi::OsStringExt;
    use winapi::um::fileapi::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    };
    use winapi::um::winbase::DRIVE_FIXED;

    let mut out = Vec::new();

    // Buffer of NUL-separated "C:\\\0D:\\\0\0" root paths.
    let mut buf = [0u16; 256];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
    if len == 0 {
        return out;
    }
    for root in buf[..len as usize].split(|&c| c == 0).filter(|s| !s.is_empty()) {
        // root is e.g. "C:\\" (UTF-16, no trailing NUL); make a NUL-terminated copy.
        let mut root_z: Vec<u16> = root.to_vec();
        root_z.push(0);

        if unsafe { GetDriveTypeW(root_z.as_ptr()) } != DRIVE_FIXED {
            continue;
        }

        let (mut free_avail, mut total, mut total_free) = (0u64, 0u64, 0u64);
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                root_z.as_ptr(),
                &mut free_avail as *mut u64 as *mut _,
                &mut total as *mut u64 as *mut _,
                &mut total_free as *mut u64 as *mut _,
            )
        };
        if ok == 0 || total == 0 {
            continue;
        }

        // Filesystem name (e.g. "NTFS").
        let mut fs_buf = [0u16; 32];
        let fs_ok = unsafe {
            GetVolumeInformationW(
                root_z.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        let filesystem = if fs_ok != 0 {
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            let s = std::ffi::OsString::from_wide(&fs_buf[..end])
                .to_string_lossy()
                .to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        };

        // "C:\\" -> "C:"
        let letter = std::ffi::OsString::from_wide(root)
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_string();
        let percent_free = ((total_free as f64 / total as f64) * 100.0).round() as u8;

        out.push(VolumeInfo {
            letter,
            filesystem,
            total_bytes: total,
            free_bytes: total_free,
            percent_free,
        });
    }
    out
}

/// Run a console tool with no visible window; returns stdout (lossy UTF-8) or
/// None on spawn failure. Used sparingly (e.g. manage-bde) where no API fits.
pub fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}
