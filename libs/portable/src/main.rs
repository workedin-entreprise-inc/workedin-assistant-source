#![windows_subsystem = "windows"]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use bin_reader::BinaryReader;

pub mod bin_reader;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
const APP_METADATA: &[u8] = include_bytes!("../app_metadata.toml");
#[cfg(not(windows))]
const APP_METADATA: &[u8] = &[];
const APP_METADATA_CONFIG: &str = "meta.toml";
const META_LINE_PREFIX_TIMESTAMP: &str = "timestamp = ";
// The folder under the local app data dir (%LOCALAPPDATA% on Windows) the app
// unpacks to; the same name as its config folder.
const APP_PREFIX: &str = "workedin-assistant";
// WP-329: the folder versions before the rebrand unpacked to. A real RustDesk
// portable unpacks there too, so it is removed only when it is ours.
const LEGACY_APP_PREFIX: &str = "rustdesk";
// Executables that mean the legacy folder belongs to RustDesk itself.
const UPSTREAM_EXES: [&str; 2] = ["rustdesk.exe", "rustdesk"];
const APPNAME_RUNTIME_ENV_KEY: &str = "RUSTDESK_APPNAME";
#[cfg(windows)]
const SET_FOREGROUND_WINDOW_ENV_KEY: &str = "SET_FOREGROUND_WINDOW";

fn is_timestamp_matches(dir: &Path, ts: &mut u64) -> bool {
    let Ok(app_metadata) = std::str::from_utf8(APP_METADATA) else {
        return true;
    };
    for line in app_metadata.lines() {
        if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
            if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                *ts = stored_ts;
                break;
            }
        }
    }
    if *ts == 0 {
        return true;
    }

    if let Ok(content) = std::fs::read_to_string(dir.join(APP_METADATA_CONFIG)) {
        for line in content.lines() {
            if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
                if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                    return *ts == stored_ts;
                }
            }
        }
    }
    false
}

fn write_meta(dir: &Path, ts: u64) {
    let meta_file = dir.join(APP_METADATA_CONFIG);
    if ts != 0 {
        let content = format!("{}{}", META_LINE_PREFIX_TIMESTAMP, ts);
        // Ignore is ok here
        let _ = std::fs::write(meta_file, content);
    }
}

fn setup(
    reader: BinaryReader,
    dir: Option<PathBuf>,
    clear: bool,
    _args: &Vec<String>,
    _ui: &mut bool,
) -> Option<PathBuf> {
    let dir = if let Some(dir) = dir {
        dir
    } else {
        // home dir
        if let Some(dir) = dirs::data_local_dir() {
            remove_legacy_dir(&dir, &reader.exe);
            dir.join(APP_PREFIX)
        } else {
            eprintln!("not found data local dir");
            return None;
        }
    };

    let mut ts = 0;
    if clear || !is_timestamp_matches(&dir, &mut ts) {
        #[cfg(windows)]
        if _args.is_empty() {
            *_ui = true;
            ui::setup();
        }
        std::fs::remove_dir_all(&dir).ok();
    }
    for file in reader.files.iter() {
        file.write_to_file(&dir);
    }
    write_meta(&dir, ts);
    #[cfg(windows)]
    win::copy_runtime_broker(&dir);
    #[cfg(linux)]
    reader.configure_permission(&dir);
    Some(dir.join(&reader.exe))
}

/// Removes `<base>/rustdesk`, where versions before the rebrand unpacked, if it
/// is ours (WP-329).
fn remove_legacy_dir(base: &Path, exe: &str) {
    let trash_prefix = format!("{}.old-", APP_PREFIX);
    let legacy = base.join(LEGACY_APP_PREFIX);
    if is_our_legacy_dir(&legacy, exe) {
        // Move it aside first: the rename fails while an old copy still runs
        // from it, so it is never left half deleted. Retried at the next start.
        let trash = base.join(format!("{}{}", trash_prefix, std::process::id()));
        std::fs::rename(&legacy, &trash).ok();
    }
    // Delete what was moved aside, now or by an earlier start whose delete
    // was interrupted (a file briefly locked by an antivirus, say).
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(&trash_prefix)
        {
            std::fs::remove_dir_all(entry.path()).ok();
        }
    }
}

/// Ours: it holds our executable and no RustDesk one. Never touch a real
/// RustDesk user's folder.
fn is_our_legacy_dir(dir: &Path, exe: &str) -> bool {
    !exe.is_empty()
        && !UPSTREAM_EXES.iter().any(|u| exe.eq_ignore_ascii_case(u))
        && dir.join(exe).is_file()
        && !UPSTREAM_EXES.iter().any(|u| dir.join(u).exists())
}

fn use_null_stdio() -> bool {
    #[cfg(windows)]
    {
        // When running in CMD on Windows 7, using Stdio::inherit() with spawn returns an "invalid handle" error.
        // Since using Stdio::null() didn’t cause any issues, and determining whether the program is launched from CMD or by double-clicking would require calling more APIs during startup, we also use Stdio::null() when launched by double-clicking on Windows 7.
        let is_windows_7 = is_windows_7();
        println!("is windows7: {}", is_windows_7);
        return is_windows_7;
    }
    #[cfg(not(windows))]
    false
}

#[cfg(windows)]
fn is_windows_7() -> bool {
    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    unsafe {
        let mut version_info = OSVERSIONINFOW::default();
        version_info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;

        if RtlGetVersion(&mut version_info).is_ok() {
            // Windows 7 is version 6.1
            println!(
                "Windows version: {}.{}",
                version_info.dwMajorVersion, version_info.dwMinorVersion
            );
            return version_info.dwMajorVersion == 6 && version_info.dwMinorVersion == 1;
        }
    }
    false
}

fn execute(path: PathBuf, args: Vec<String>, _ui: bool) {
    println!("executing {}", path.display());
    // setup env
    let exe = std::env::current_exe().unwrap_or_default();
    let exe_name = exe.file_name().unwrap_or_default();
    // run executable
    let mut cmd = Command::new(path);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(winapi::um::winbase::CREATE_NO_WINDOW);
        if _ui {
            cmd.env(SET_FOREGROUND_WINDOW_ENV_KEY, "1");
        }
    }

    cmd.env(APPNAME_RUNTIME_ENV_KEY, exe_name);
    if use_null_stdio() {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }
    let _child = cmd.spawn();

    #[cfg(windows)]
    if _ui {
        match _child {
            Ok(child) => unsafe {
                winapi::um::winuser::AllowSetForegroundWindow(child.id() as u32);
            },
            Err(e) => {
                eprintln!("{:?}", e);
            }
        }
    }
}

fn main() {
    let mut args = Vec::new();
    let mut arg_exe = Default::default();
    let mut i = 0;
    for arg in std::env::args() {
        if i == 0 {
            arg_exe = arg.clone();
        } else {
            args.push(arg);
        }
        i += 1;
    }
    let click_setup = args.is_empty() && arg_exe.to_lowercase().ends_with("install.exe");
    let quick_support = args.is_empty() && arg_exe.to_lowercase().ends_with("qs.exe");

    let mut ui = false;
    let reader = BinaryReader::default();
    if let Some(exe) = setup(
        reader,
        None,
        click_setup || args.contains(&"--silent-install".to_owned()),
        &args,
        &mut ui,
    ) {
        if click_setup {
            args = vec!["--install".to_owned()];
        } else if quick_support {
            args = vec!["--quick_support".to_owned()];
        }
        execute(exe, args, ui);
    }
}

#[cfg(windows)]
mod win {
    use std::{fs, os::windows::process::CommandExt, path::Path, process::Command};

    // Used for privacy mode(magnifier impl).
    pub const RUNTIME_BROKER_EXE: &'static str = "C:\\Windows\\System32\\RuntimeBroker.exe";
    pub const WIN_TOPMOST_INJECTED_PROCESS_EXE: &'static str = "RuntimeBroker_workedin.exe";

    pub(super) fn copy_runtime_broker(dir: &Path) {
        let src = RUNTIME_BROKER_EXE;
        let tgt = WIN_TOPMOST_INJECTED_PROCESS_EXE;
        let target_file = dir.join(tgt);
        if target_file.exists() {
            if let (Ok(src_file), Ok(tgt_file)) = (fs::read(src), fs::read(&target_file)) {
                let src_md5 = format!("{:x}", md5::compute(&src_file));
                let tgt_md5 = format!("{:x}", md5::compute(&tgt_file));
                if src_md5 == tgt_md5 {
                    return;
                }
            }
        }
        let _allow_err = Command::new("taskkill")
            .args(&["/F", "/IM", WIN_TOPMOST_INJECTED_PROCESS_EXE])
            .creation_flags(winapi::um::winbase::CREATE_NO_WINDOW)
            .output();
        let _allow_err = std::fs::copy(src, &format!("{}\\{}", dir.to_string_lossy(), tgt));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_base(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("wp329-{}-{}", name, std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        std::fs::create_dir_all(base.join(LEGACY_APP_PREFIX)).unwrap();
        base
    }

    #[test]
    fn the_old_unpack_folder_is_removed_when_it_is_ours() {
        let base = temp_base("ours");
        std::fs::write(
            base.join(LEGACY_APP_PREFIX).join("workedin-assistant.exe"),
            b"x",
        )
        .unwrap();
        remove_legacy_dir(&base, "workedin-assistant.exe");
        assert!(!base.join(LEGACY_APP_PREFIX).exists());
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        // A folder left by an interrupted delete goes at the next start.
        std::fs::create_dir_all(base.join("workedin-assistant.old-1").join("x")).unwrap();
        remove_legacy_dir(&base, "workedin-assistant.exe");
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_real_rustdesk_folder_is_never_touched() {
        // RustDesk's own portable copy.
        let base = temp_base("upstream");
        let legacy = base.join(LEGACY_APP_PREFIX);
        std::fs::write(legacy.join("rustdesk.exe"), b"x").unwrap();
        remove_legacy_dir(&base, "workedin-assistant.exe");
        assert!(legacy.join("rustdesk.exe").exists());
        // Both executables: still not ours alone.
        std::fs::write(legacy.join("workedin-assistant.exe"), b"x").unwrap();
        remove_legacy_dir(&base, "workedin-assistant.exe");
        assert!(legacy.join("rustdesk.exe").exists());
        // Without our executable.
        std::fs::remove_file(legacy.join("rustdesk.exe")).unwrap();
        std::fs::remove_file(legacy.join("workedin-assistant.exe")).unwrap();
        std::fs::write(legacy.join("meta.toml"), b"timestamp = 1").unwrap();
        remove_legacy_dir(&base, "workedin-assistant.exe");
        assert!(legacy.join("meta.toml").exists());
        // An upstream package names its exe rustdesk.exe.
        remove_legacy_dir(&base, "rustdesk.exe");
        remove_legacy_dir(&base, "");
        assert!(legacy.exists());
        std::fs::remove_dir_all(&base).ok();
    }
}
