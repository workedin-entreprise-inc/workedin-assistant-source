//! Asks Windows itself whether the security agent's installer is validly signed, with
//! a revocation check of the whole chain (WP-332), and reads the chain it built so the
//! pins in [`workedin_update::agent_signature`] can be compared with it.

use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::{
    CertGetCertificateContextProperty, CertGetEnhancedKeyUsage, CertGetNameStringW,
    CERT_CONTEXT, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, CERT_KEY_IDENTIFIER_PROP_ID,
    CERT_NAME_ATTR_TYPE, CERT_SHA1_HASH_PROP_ID, CTL_USAGE, szOID_COMMON_NAME,
    szOID_DEVICE_SERIAL_NUMBER,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use workedin_update::agent_signature::ChainCert;

/// What `WinVerifyTrust` said about the file (an HRESULT, 0 when validly signed) and,
/// when it was, the signer's chain, leaf first.
///
/// Revocation: every certificate of the chain is checked (`WTD_REVOKE_WHOLECHAIN` and
/// `WTD_REVOCATION_CHECK_CHAIN`), fetching the CRL or OCSP answer online when Windows
/// has no fresh one cached (`WTD_CACHE_ONLY_URL_RETRIEVAL` is not set). When that
/// can't be done, Windows answers `CRYPT_E_REVOCATION_OFFLINE`, which refuses the
/// installer. `WTD_LIFETIME_SIGNING_FLAG` is not set either: SentinelOne's leaf
/// certificate lasts three days, and its signature is valid after that through its
/// timestamp, as Windows itself treats it.
pub fn verify(path: &std::path::Path) -> (i32, Vec<ChainCert>) {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_CHAIN,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // INVALID_HANDLE_VALUE: there's no interactive user to show anything to.
    let no_ui = HWND(-1isize as *mut core::ffi::c_void);
    // SAFETY: `file`, `wide` and `data` outlive both calls; the state data is read
    // only between VERIFY and CLOSE.
    unsafe {
        let hr = WinVerifyTrust(no_ui, &mut action, &mut data as *mut _ as *mut _);
        let chain = if hr == 0 { signer_chain(data.hWVTStateData) } else { Vec::new() };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(no_ui, &mut action, &mut data as *mut _ as *mut _);
        (hr, chain)
    }
}

/// The primary signer's chain, as WinVerifyTrust built it.
unsafe fn signer_chain(state: HANDLE) -> Vec<ChainCert> {
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return Vec::new();
    }
    let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
    if signer.is_null() || (*signer).pasCertChain.is_null() {
        return Vec::new();
    }
    let certs = std::slice::from_raw_parts((*signer).pasCertChain, (*signer).csCertChain as usize);
    certs
        .iter()
        .enumerate()
        .map(|(i, c)| read_cert(c.pCert, i == 0))
        .collect()
}

unsafe fn read_cert(cert: *const CERT_CONTEXT, leaf: bool) -> ChainCert {
    if cert.is_null() {
        return ChainCert::default();
    }
    ChainCert {
        common_name: subject_attr(cert, szOID_COMMON_NAME),
        thumbprint: property_hex(cert, CERT_SHA1_HASH_PROP_ID),
        key_id: property_hex(cert, CERT_KEY_IDENTIFIER_PROP_ID),
        ekus: if leaf { ekus(cert) } else { Vec::new() },
        // The subject's serialNumber (2.5.4.5): an EV certificate's registration number,
        // not the certificate's own serial number.
        registration: if leaf { subject_attr(cert, szOID_DEVICE_SERIAL_NUMBER) } else { String::new() },
    }
}

/// The first value of a subject attribute (`oid`), empty when it has none.
unsafe fn subject_attr(cert: *const CERT_CONTEXT, oid: windows::core::PCSTR) -> String {
    let oid = Some(oid.as_ptr() as *const core::ffi::c_void);
    let len = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, None);
    if len <= 1 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize];
    let n = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, Some(&mut buf));
    String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
}

unsafe fn property_hex(cert: *const CERT_CONTEXT, id: u32) -> String {
    let mut len = 0u32;
    if CertGetCertificateContextProperty(cert, id, None, &mut len).is_err() || len == 0 {
        return String::new();
    }
    let mut buf = vec![0u8; len as usize];
    if CertGetCertificateContextProperty(cert, id, Some(buf.as_mut_ptr() as *mut _), &mut len)
        .is_err()
    {
        return String::new();
    }
    buf[..len as usize].iter().map(|b| format!("{b:02X}")).collect()
}

/// The EKUs in the certificate's own extension (not ones a local store may add).
unsafe fn ekus(cert: *const CERT_CONTEXT) -> Vec<String> {
    let flags = CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0;
    let mut len = 0u32;
    if CertGetEnhancedKeyUsage(cert, flags, None, &mut len).is_err() || len == 0 {
        return Vec::new();
    }
    // u64 backing keeps the CTL_USAGE header aligned.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let usage = buf.as_mut_ptr() as *mut CTL_USAGE;
    if CertGetEnhancedKeyUsage(cert, flags, Some(usage), &mut len).is_err() {
        return Vec::new();
    }
    let usage = &*usage;
    if usage.rgpszUsageIdentifier.is_null() {
        return Vec::new();
    }
    std::slice::from_raw_parts(usage.rgpszUsageIdentifier, usage.cUsageIdentifier as usize)
        .iter()
        .filter_map(|oid| oid.to_string().ok())
        .collect()
}
