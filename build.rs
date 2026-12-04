#[cfg(windows)]
fn build_windows() {
    let file = "src/platform/windows.cc";
    let file2 = "src/platform/windows_delete_test_cert.cc";
    cc::Build::new().file(file).file(file2).compile("windows");
    println!("cargo:rustc-link-lib=WtsApi32");
    
    // Link against FFmpeg libraries for hwcodec support
    println!("cargo:rustc-link-lib=swresample");
    
    // Link against Windows Media Foundation libraries
    println!("cargo:rustc-link-lib=mf");
    println!("cargo:rustc-link-lib=mfplat");
    println!("cargo:rustc-link-lib=mfuuid");
    println!("cargo:rustc-link-lib=strmiids");
    println!("cargo:rustc-link-lib=wmcodecdspuuid");
    
    println!("cargo:rerun-if-changed={}", file);
    println!("cargo:rerun-if-changed={}", file2);
}

#[cfg(target_os = "macos")]
fn build_mac() {
    let file = "src/platform/macos.mm";
    let mut b = cc::Build::new();
    if let Ok(os_version::OsVersion::MacOS(v)) = os_version::detect() {
        let v = v.version;
        if v.contains("10.14") {
            b.flag("-DNO_InputMonitoringAuthStatus=1");
        }
    }
    b.flag("-std=c++17").file(file).compile("macos");
    println!("cargo:rerun-if-changed={}", file);
}

#[cfg(all(windows, feature = "inline"))]
fn build_manifest() {
    use std::io::Write;
    if std::env::var("PROFILE").unwrap() == "release" {
        let mut res = winres::WindowsResource::new();
        res.set_icon("res/icon.ico")
            .set_language(winapi::um::winnt::MAKELANGID(
                winapi::um::winnt::LANG_ENGLISH,
                winapi::um::winnt::SUBLANG_ENGLISH_US,
            ))
            .set_manifest_file("res/manifest.xml");
        match res.compile() {
            Err(e) => {
                write!(std::io::stderr(), "{}", e).unwrap();
                std::process::exit(1);
            }
            Ok(_) => {}
        }
    }
}

fn install_android_deps() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if target_os != "android" {
        return;
    }
    let mut target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    if target_arch == "x86_64" {
        target_arch = "x64".to_owned();
    } else if target_arch == "x86" {
        target_arch = "x86".to_owned();
    } else if target_arch == "aarch64" {
        target_arch = "arm64".to_owned();
    } else {
        target_arch = "arm".to_owned();
    }
    let target = format!("{}-android", target_arch);
    let vcpkg_root = std::env::var("VCPKG_ROOT").unwrap();
    let mut path: std::path::PathBuf = vcpkg_root.into();
    if let Ok(vcpkg_root) = std::env::var("VCPKG_INSTALLED_ROOT") {
        path = vcpkg_root.into();
    } else {
        path.push("installed");
    }
    path.push(target);
    println!(
        "cargo:rustc-link-search={}",
        path.join("lib").to_str().unwrap()
    );
    println!("cargo:rustc-link-lib=ndk_compat");
    println!("cargo:rustc-link-lib=oboe");
    println!("cargo:rustc-link-lib=c++");
    println!("cargo:rustc-link-lib=OpenSLES");
}

/// Bake the operator-controlled networking endpoints into the binary at build
/// time. Values come from a repo-root `.env` (dev defaults) OR from real
/// environment variables (the production pipeline), which take precedence — so
/// `cargo build` with `ID_SERVER=… cargo build` overrides whatever `.env` holds.
/// Consumed in the main crate via `option_env!` (see `workedin::apply_baked_env`).
fn bake_env() {
    // Load `.env` for any keys not already present in the real environment.
    // dotenvy does not overwrite existing env vars, so CI/pipeline values win.
    let _ = dotenvy::from_filename(".env");
    // SOURCE_CODE_URL (WP-329): where the source of this exact version is published
    // (AGPL-3.0); see `workedin::source_code_url`.
    for key in [
        "ID_SERVER",
        "RELAY_SERVER",
        "API_SERVER",
        // WO-69: optional sign-in host (see `workedin::auth_base`).
        "AUTH_SERVER",
        "KEY",
        "WORKEDIN_REGION",
        "SOURCE_CODE_URL",
    ] {
        let val = std::env::var(key).unwrap_or_default();
        println!("cargo:rustc-env={key}={val}");
        println!("cargo:rerun-if-env-changed={key}");
    }
    println!("cargo:rerun-if-changed=.env");
}

fn main() {
    hbb_common::gen_version();
    bake_env();
    install_android_deps();
    #[cfg(all(windows, feature = "inline"))]
    build_manifest();
    #[cfg(windows)]
    build_windows();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if target_os == "macos" {
        #[cfg(target_os = "macos")]
        build_mac();
        println!("cargo:rustc-link-lib=framework=ApplicationServices");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
