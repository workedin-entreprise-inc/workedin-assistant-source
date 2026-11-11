// Unit tests for the findings rules (pure: &Assessment -> findings) and the
// report model. These need no Windows/OS access — they evaluate fixture facts.

use super::facts::*;
use super::findings::engine::FindingsEngine;
use super::findings::Severity;
use super::report::*;

fn empty_assessment() -> Assessment {
    Assessment {
        manifest: AssessmentManifest {
            profile: "quick".into(),
            profile_version: 1,
            collectors: vec![],
        },
        metadata: AssessmentMetadata {
            assessment_uid: "test-uid".into(),
            device_uid: "test-device".into(),
            schema_version: SCHEMA_VERSION,
            assessment_version: ASSESSMENT_VERSION,
            assistant_version: "test".into(),
            service_request_id: None,
            mission_id: None,
            started_at: 0,
            completed_at: 0,
            duration_ms: 0,
        },
        device: DeviceSnapshot::default(),
        os: None,
        security: None,
        updates: None,
        storage: None,
        remote_access: None,
        open_ports: None,
        startup: None,
        accounts: None,
        installed_apps: None,
        services: None,
        shares: None,
        certificates: None,
        scheduled_tasks: None,
        network_devices: None,
        edr: None,
        wifi: None,
        speed_test: None,
        collector_results: vec![],
        findings: vec![],
        summary: AssessmentSummary {
            status: SecurityStatus::Healthy,
            counts: SeverityCounts::default(),
            collectors: CollectorCounts::default(),
        },
        statistics: AssessmentStatistics::default(),
        errors: vec![],
        warnings: vec![],
    }
}

fn healthy_security() -> WindowsSecurityInformation {
    WindowsSecurityInformation {
        firewall: FirewallProfiles {
            domain: Some(true),
            private: Some(true),
            public: Some(true),
        },
        defender_realtime: Tri::On,
        defender_signature_age_days: Some(1),
        tamper_protection: Tri::On,
        uac_enabled: Tri::On,
        uac_admin_consent: Some(5),
        smartscreen: Tri::On,
        secure_boot: Tri::On,
        bitlocker_system_volume: BitlockerState::On,
        smb1_enabled: Tri::Off,
        llmnr_enabled: Tri::Off,
        autorun_enabled: Tri::Off,
        antivirus_products: vec![],
        firewall_products: vec![],
    }
}

/// An enabled, up-to-date third-party antivirus (what Security Center reports when
/// e.g. ESET is active). Used by the WP-57 rule tests.
fn active_av(name: &str) -> SecurityProduct {
    SecurityProduct { name: name.to_string(), enabled: true, up_to_date: Some(true), instance_guid: None }
}

#[test]
fn firewall_disabled_yields_fw001_high() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.firewall.public = Some(false);
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    let fw = findings.iter().find(|f| f.code == "FW-001").expect("FW-001 expected");
    assert_eq!(fw.severity, Severity::High);
}

#[test]
fn healthy_security_yields_no_findings() {
    let mut a = empty_assessment();
    a.security = Some(healthy_security());
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(
        findings.is_empty(),
        "expected none, got {:?}",
        findings.iter().map(|f| f.code).collect::<Vec<_>>()
    );
}

#[test]
fn defender_off_is_critical() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Off;
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    let av = findings.iter().find(|f| f.code == "AV-001").expect("AV-001 expected");
    assert_eq!(av.severity, Severity::Critical);
    // Highest-severity-first ordering: the critical finding sorts to the top.
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[test]
fn bitlocker_unknown_does_not_fault_home_edition() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.bitlocker_system_volume = BitlockerState::Unsupported;
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(findings.iter().all(|f| f.code != "ENC-001"));
}

#[test]
fn counts_and_status_derivation() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Off; // critical
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    let counts = SeverityCounts::tally(&findings);
    assert_eq!(counts.critical, 1);
    assert_eq!(counts.status(), SecurityStatus::AtRisk);

    assert_eq!(SeverityCounts::default().status(), SecurityStatus::Healthy);
    let needs = SeverityCounts { medium: 1, ..Default::default() };
    assert_eq!(needs.status(), SecurityStatus::NeedsAttention);
}

#[test]
fn os_eol_rule_quiet_on_supported_build() {
    let mut a = empty_assessment();
    a.os = Some(OperatingSystemInformation {
        product_name: "Windows 11 Pro".into(),
        build: 22631,
        is_windows_11: true,
        eol_status: EolStatus::Supported,
        ..Default::default()
    });
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(findings.iter().all(|f| f.code != "OS-001"));
}

#[test]
fn report_serializes_without_health_score() {
    let json = empty_assessment().to_json();
    assert!(json.contains("\"manifest\""));
    assert!(json.contains("\"summary\""));
    assert!(!json.to_lowercase().contains("healthscore"));
    assert!(!json.contains("health_score"));
}

#[test]
fn legacy_facade_maps_engine_facts_to_checks() {
    // The facade keeps the old SecurityDiagnostic JSON contract: a disabled
    // firewall + Defender off must surface as `fail` rows, with tallied counts.
    let mut a = empty_assessment();
    a.device.hostname = "TEST-PC".into();
    a.os = Some(OperatingSystemInformation {
        product_name: "Windows 11 Pro".into(),
        build: 22631,
        is_windows_11: true,
        eol_status: EolStatus::Supported,
        ..Default::default()
    });
    let mut sec = healthy_security();
    sec.firewall.public = Some(false);
    sec.defender_realtime = Tri::Off;
    a.security = Some(sec);

    let json = super::stream::legacy_diagnostic_json(&a);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");

    assert_eq!(v["hostname"], "TEST-PC");
    let checks = v["checks"].as_array().expect("checks array");
    let status_of = |id: &str| {
        checks
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].as_str().unwrap().to_owned())
    };
    assert_eq!(status_of("os_version").as_deref(), Some("ok"));
    assert_eq!(status_of("firewall").as_deref(), Some("fail"));
    assert_eq!(status_of("antivirus").as_deref(), Some("fail"));
    assert_eq!(status_of("disk_encryption").as_deref(), Some("ok"));
    // Top-level tallies count every check row.
    assert_eq!(v["fail"].as_u64(), Some(2));
    assert_eq!(
        v["ok"].as_u64().unwrap()
            + v["warn"].as_u64().unwrap()
            + v["fail"].as_u64().unwrap()
            + v["unknown"].as_u64().unwrap(),
        checks.len() as u64
    );
}

#[test]
fn netstat_parser_keeps_listeners_only() {
    use super::collectors::open_ports::parse_netstat;
    let out = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1044
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    127.0.0.1:50000        127.0.0.1:50001        ESTABLISHED     2200
  UDP    0.0.0.0:5353           *:*                                    2576
";
    let l = parse_netstat(out);
    assert_eq!(l.len(), 3, "ESTABLISHED row must be dropped: {l:?}");
    assert!(l.iter().any(|x| x.proto == "TCP" && x.port == 135 && x.pid == Some(1044)));
    assert!(l.iter().any(|x| x.proto == "TCP" && x.port == 445 && x.local_addr == "[::]"));
    assert!(l.iter().any(|x| x.proto == "UDP" && x.port == 5353 && x.pid == Some(2576)));
}

#[test]
fn accounts_builder_resolves_admins_and_guest() {
    use super::collectors::accounts::build_accounts;
    let json = r#"{"users":[
        {"Name":"Administrator","Enabled":false,"PwNeverExpires":true},
        {"Name":"alice","Enabled":true,"PwNeverExpires":false},
        {"Name":"Guest","Enabled":true,"PwNeverExpires":true}],
        "admins":["DESKTOP-1\\alice","DESKTOP-1\\Administrator"]}"#;
    let info = build_accounts(json, Tri::On).expect("parsed");
    assert_eq!(info.local_users.len(), 3);
    assert_eq!(info.guest_enabled, Tri::On);
    assert_eq!(info.auto_logon, Tri::On);
    let alice = info.local_users.iter().find(|u| u.name == "alice").unwrap();
    assert!(alice.is_admin && alice.enabled);
    let guest = info.local_users.iter().find(|u| u.name == "Guest").unwrap();
    assert!(!guest.is_admin);
}

#[test]
fn hardening_rules_fire_on_their_inputs() {
    use super::findings::engine::FindingsEngine;
    let has = |a: &Assessment, code: &str| FindingsEngine::new().evaluate(a).iter().any(|f| f.code == code);

    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.tamper_protection = Tri::Off;
    sec.uac_admin_consent = Some(0);
    sec.smb1_enabled = Tri::On;
    sec.llmnr_enabled = Tri::On;
    sec.autorun_enabled = Tri::On;
    a.security = Some(sec);

    assert!(has(&a, "AV-003"));
    assert!(has(&a, "UAC-002"));
    assert!(has(&a, "SMB-001"));
    assert!(has(&a, "LLMNR-001"));
    assert!(has(&a, "AR-001"));

    // Healthy security still yields none of these.
    let mut clean = empty_assessment();
    clean.security = Some(healthy_security());
    for code in ["AV-003", "UAC-002", "SMB-001", "LLMNR-001", "AR-001"] {
        assert!(!has(&clean, code), "{code} should not fire on healthy input");
    }
}

#[test]
fn defender_and_smb_status_parses_what_windows_reports() {
    use super::collectors::security::parse_powershell_status;
    // A normal PC: real-time on (no registry value at this default), SMBv1 off.
    let s = parse_powershell_status(r#"{"age":1,"tamper":true,"rtp":true,"smb1":false}"#);
    assert_eq!(s.signature_age_days, Some(1));
    assert_eq!(s.tamper, Tri::On);
    assert_eq!(s.realtime, Tri::On);
    assert_eq!(s.smb1, Tri::Off);
    // Defender absent or not queryable: its fields stay unknown, SMB still known.
    let s = parse_powershell_status(r#"{"age":null,"tamper":null,"rtp":null,"smb1":true}"#);
    assert_eq!(s.realtime, Tri::Unknown);
    assert_eq!(s.signature_age_days, None);
    assert_eq!(s.smb1, Tri::On);
    // Nothing usable: all unknown, never a guess.
    let s = parse_powershell_status("");
    assert_eq!((s.realtime, s.tamper, s.smb1), (Tri::Unknown, Tri::Unknown, Tri::Unknown));
    // 65535 (0xFFFF) is Defender's "unknown age" sentinel — common when it's
    // passive behind a third-party AV. It must map to None, never a real age,
    // so no finding can claim "signatures are 65535 days old" (WP-57).
    let s = parse_powershell_status(r#"{"age":65535,"tamper":null,"rtp":false,"smb1":false}"#);
    assert_eq!(s.signature_age_days, None, "0xFFFF sentinel → unknown age");
    assert_eq!(s.realtime, Tri::Off);
    // Any larger value is a sentinel too; a plausible age still comes through.
    assert_eq!(parse_powershell_status(r#"{"age":70000}"#).signature_age_days, None);
    assert_eq!(parse_powershell_status(r#"{"age":9}"#).signature_age_days, Some(9));
}

#[test]
fn auto_logon_absent_means_off() {
    use super::collectors::accounts::auto_logon_from;
    assert_eq!(auto_logon_from(None), Tri::Off);
    assert_eq!(auto_logon_from(Some("0")), Tri::Off);
    assert_eq!(auto_logon_from(Some("1")), Tri::On);
}

#[test]
fn guest_account_is_found_by_sid_whatever_its_name() {
    use super::collectors::accounts::{build_accounts, is_guest};
    assert!(is_guest("Invité", Some("S-1-5-21-1004336348-1177238915-682003330-501")));
    assert!(!is_guest("Guest", Some("S-1-5-21-1004336348-1177238915-682003330-1001")));
    assert!(is_guest("Guest", None));
    // French Windows: the guest account is "Invité", disabled.
    let json = r#"{"users":[
        {"Name":"Administrateur","Enabled":false,"PwNeverExpires":true,"Sid":"S-1-5-21-1-2-3-500"},
        {"Name":"Invité","Enabled":false,"PwNeverExpires":true,"Sid":"S-1-5-21-1-2-3-501"},
        {"Name":"marie","Enabled":true,"PwNeverExpires":false,"Sid":"S-1-5-21-1-2-3-1001"}],
        "admins":["DESKTOP-1\\marie"]}"#;
    let info = build_accounts(json, Tri::Off).expect("parsed");
    assert_eq!(info.guest_enabled, Tri::Off);
}

#[test]
fn install_date_comes_from_the_first_dated_line() {
    use super::collectors::updates::install_date_line;
    assert_eq!(install_date_line("\r\n2026-10-08 14:02:11\r\n").as_deref(), Some("2026-10-08 14:02:11"));
    assert_eq!(install_date_line(""), None);
    assert_eq!(install_date_line("Get-HotFix : access denied"), None);
}

// --- WP-57: third-party AV / firewall detection ----------------------------

#[test]
fn product_state_decoding_matches_known_values() {
    use super::collectors::security::decode_product_state;
    // Defender on + definitions up to date (observed on a real Windows 11 PC).
    let d = decode_product_state(397568);
    assert!(d.enabled && d.up_to_date, "397568 → enabled + up-to-date");
    // Defender passive/off, definitions still current.
    let d = decode_product_state(393472);
    assert!(!d.enabled && d.up_to_date, "393472 → off + up-to-date");
    // Third-party AV enabled + up to date.
    let d = decode_product_state(266240);
    assert!(d.enabled && d.up_to_date, "266240 → enabled + up-to-date");
    // Out-of-date bit (byte 3 = 0x10) set.
    let d = decode_product_state(397584);
    assert!(d.enabled && !d.up_to_date, "397584 → enabled + out-of-date");
}

#[test]
fn security_center_json_parses_av_and_firewall() {
    use super::collectors::security::parse_security_center;
    let json = r#"{"av":[{"name":"ESET Security","state":266240,"guid":"{11111111-2222-3333-4444-555555555555}"},{"name":"Windows Defender","state":393472,"guid":"{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}"}],"fw":[{"name":"ESET Firewall","state":266240,"guid":"{66666666-7777-8888-9999-000000000000}"}]}"#;
    let (av, fw) = parse_security_center(json);
    assert_eq!(av.len(), 2);
    assert_eq!(av[0].name, "ESET Security");
    assert!(av[0].enabled && av[0].up_to_date == Some(true));
    assert_eq!(av[0].instance_guid.as_deref(), Some("{11111111-2222-3333-4444-555555555555}"));
    assert_eq!(av[1].name, "Windows Defender");
    assert!(!av[1].enabled, "393472 is passive → not enabled");
    assert_eq!(fw.len(), 1);
    assert!(fw[0].enabled && fw[0].up_to_date.is_none(), "firewall products carry no freshness");
    // Unreadable / empty → no products (never a false "present").
    assert!(parse_security_center("not json").0.is_empty());
    assert!(parse_security_center(r#"{"av":[],"fw":[]}"#).0.is_empty());
}

#[test]
fn defender_identified_by_guid_despite_localized_name() {
    // French Windows: Defender's displayName is localized but the instanceGuid is
    // stable — it must still count as Microsoft (not third-party coverage).
    let mut sec = healthy_security();
    sec.antivirus_products = vec![SecurityProduct {
        name: "Antivirus Microsoft Defender (localisé)".into(),
        enabled: true,
        up_to_date: Some(true),
        instance_guid: Some("{d68ddc3a-831f-4fae-9e44-da132c1acf46}".into()), // lowercase on purpose
    }];
    assert!(!sec.has_active_third_party_av(), "Defender (by GUID) must not count as third-party");
    // Antivirus name fallback (used when no GUID): English/localized Defender names
    // are Microsoft; a third-party AV name is not. (The firewall side uses no name
    // check — see any_enabled_firewall_product_suppresses_fw001_regardless_of_name.)
    assert!(is_microsoft_security_product("Microsoft Defender Antivirus", None));
    assert!(!is_microsoft_security_product("ESET Endpoint Antivirus", None));
}

#[test]
fn stale_third_party_av_still_raises_av002() {
    // ESET active but definitions out of date → AV-001 silenced, AV-002 still fires.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Off;
    sec.antivirus_products = vec![SecurityProduct {
        name: "ESET Endpoint Antivirus".into(),
        enabled: true,
        up_to_date: Some(false),
        instance_guid: Some("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".into()),
    }];
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    let codes: Vec<&str> = findings.iter().map(|f| f.code).collect();
    assert!(!codes.contains(&"AV-001"), "active third-party → no AV-001: {codes:?}");
    let av002 = findings.iter().find(|f| f.code == "AV-002").expect("AV-002 expected for stale third-party");
    assert!(av002.detail.contains("ESET"), "AV-002 should name the product, got: {}", av002.detail);
}

#[test]
fn server_third_party_unknown_freshness_raises_no_av002() {
    // Service-fallback product (up_to_date unknown) → no AV-001 and no AV-002.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Unknown;
    sec.antivirus_products = vec![SecurityProduct {
        name: "SentinelOne".into(),
        enabled: true,
        up_to_date: None,
        instance_guid: None,
    }];
    a.security = Some(sec);
    let codes: Vec<&str> = FindingsEngine::new().evaluate(&a).iter().map(|f| f.code).collect();
    assert!(!codes.contains(&"AV-001"), "active product → no AV-001: {codes:?}");
    assert!(!codes.contains(&"AV-002"), "unknown freshness → no AV-002: {codes:?}");
}

#[test]
fn service_fallback_maps_known_av_services() {
    use super::collectors::security::service_av_product;
    assert_eq!(service_av_product("SentinelAgent"), Some("SentinelOne"));
    assert_eq!(service_av_product("ekrn"), Some("ESET"));
    assert_eq!(service_av_product("bdservicehost"), Some("Bitdefender"));
    assert_eq!(service_av_product("VSSERV"), Some("Bitdefender"));
    assert_eq!(service_av_product("CSFalconService"), Some("CrowdStrike Falcon"));
    assert_eq!(service_av_product("SophosHealth"), Some("Sophos")); // prefix match
    assert_eq!(service_av_product("WinDefend"), Some("Microsoft Defender"));
    assert_eq!(service_av_product("Spooler"), None);
}

#[test]
fn active_third_party_av_suppresses_defender_av_findings() {
    // Defender passive (off), stale, tamper off — but ESET is active + up to date.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Off;
    sec.defender_signature_age_days = Some(365);
    sec.tamper_protection = Tri::Off;
    sec.antivirus_products = vec![active_av("ESET Endpoint Antivirus")];
    a.security = Some(sec);
    let codes: Vec<&str> = FindingsEngine::new().evaluate(&a).iter().map(|f| f.code).collect();
    assert!(!codes.contains(&"AV-001"), "AV-001 must not fire with an active third-party AV: {codes:?}");
    assert!(!codes.contains(&"AV-002"), "AV-002 must not fire with an active third-party AV: {codes:?}");
    assert!(!codes.contains(&"AV-003"), "AV-003 must not fire with an active third-party AV: {codes:?}");
}

#[test]
fn nothing_active_still_raises_av001() {
    // Defender off and the only third-party product is itself disabled → antivirus is off.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Off;
    sec.antivirus_products = vec![SecurityProduct {
        name: "ESET Endpoint Antivirus".into(),
        enabled: false,
        up_to_date: Some(true),
        instance_guid: None,
    }];
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(findings.iter().any(|f| f.code == "AV-001"), "AV-001 should fire when nothing is active");
}

#[test]
fn server_unknown_antivirus_raises_nothing() {
    // Windows Server with no Security Center: Defender Unknown, no products detected.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_realtime = Tri::Unknown;
    sec.antivirus_products = vec![];
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(!findings.iter().any(|f| f.code == "AV-001"), "AV-001 must not fire on UNKNOWN");
}

#[test]
fn active_third_party_firewall_suppresses_fw001() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.firewall.public = Some(false); // Windows Firewall off on a profile
    sec.firewall_products = vec![active_av("ESET Firewall")]; // but a third-party firewall is active
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    assert!(!findings.iter().any(|f| f.code == "FW-001"), "FW-001 must not fire with an active third-party firewall");
}

#[test]
fn any_enabled_firewall_product_suppresses_fw001_regardless_of_name() {
    // Option (c), WP-57: Windows' own firewall never registers as a SecurityCenter2
    // FirewallProduct, so anything present + enabled is third-party coverage — no
    // name check. A localized name (here Spanish "Firewall de Windows", which an AV-
    // style substring match would miss) must still silence FW-001. Documents that
    // the firewall side is locale-proof by design, not by name.
    let fw001 = |a: &Assessment| FindingsEngine::new().evaluate(a).iter().any(|f| f.code == "FW-001");

    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.firewall.public = Some(false); // Windows Firewall off on a profile
    sec.firewall_products = vec![active_av("Firewall de Windows")];
    a.security = Some(sec);
    assert!(!fw001(&a), "any enabled firewall product silences FW-001, whatever its name");

    // A product that is present but NOT enabled does not cover the role.
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.firewall.public = Some(false);
    sec.firewall_products = vec![SecurityProduct {
        name: "ESET Firewall".into(),
        enabled: false,
        up_to_date: None,
        instance_guid: None,
    }];
    a.security = Some(sec);
    assert!(fw001(&a), "a disabled firewall product must not silence FW-001");
}

#[test]
fn parsers_age_and_net_accounts() {
    use super::collectors::accounts::parse_net_accounts;
    use super::collectors::updates::parse_age_days;

    assert!(parse_age_days("2000-01-01 03:00:00").unwrap() > 9000);
    assert_eq!(parse_age_days("garbage"), None);

    let na = "Minimum password length:                              6\nLockout threshold:                                    Never\n";
    let (min_len, lockout) = parse_net_accounts(na);
    assert_eq!(min_len, Some(6));
    assert_eq!(lockout, Some(0));
}

#[test]
fn patch_and_account_policy_rules_fire() {
    use super::findings::engine::FindingsEngine;
    let has = |a: &Assessment, code: &str| FindingsEngine::new().evaluate(a).iter().any(|f| f.code == code);

    let mut a = empty_assessment();
    a.updates = Some(WindowsUpdatesInformation {
        last_install_age_days: Some(120),
        ..Default::default()
    });
    assert!(has(&a, "UPD-003"));

    let mut a = empty_assessment();
    a.accounts = Some(UserAccountsInformation {
        lockout_threshold: Some(0),
        min_password_length: Some(4),
        ..Default::default()
    });
    assert!(has(&a, "ACC-003"));
    assert!(has(&a, "ACC-004"));
}

#[test]
fn phase3_rules_fire_on_their_inputs() {
    use super::findings::engine::FindingsEngine;
    let has = |a: &Assessment, code: &str| FindingsEngine::new().evaluate(a).iter().any(|f| f.code == code);

    let mut a = empty_assessment();
    a.storage = Some(StorageInformation {
        volumes: vec![VolumeInfo {
            letter: "C:".into(),
            filesystem: Some("NTFS".into()),
            total_bytes: 100,
            free_bytes: 5,
            percent_free: 5,
        }],
    });
    assert!(has(&a, "STR-001"));

    let mut a = empty_assessment();
    a.remote_access = Some(RemoteAccessInformation {
        rdp_enabled: Tri::On,
        nla_required: Tri::Off,
        rdp_port: None,
        winrm_enabled: Tri::Unknown,
    });
    assert!(has(&a, "RDP-001"));
    assert!(has(&a, "RDP-002"));

    let mut a = empty_assessment();
    a.accounts = Some(UserAccountsInformation {
        local_users: vec![],
        guest_enabled: Tri::On,
        auto_logon: Tri::On,
        ..Default::default()
    });
    assert!(has(&a, "ACC-001"));
    assert!(has(&a, "ACC-002"));

    let mut a = empty_assessment();
    a.updates = Some(WindowsUpdatesInformation { au_option: Some(1), ..Default::default() });
    assert!(has(&a, "UPD-001"));

    let mut a = empty_assessment();
    a.startup = Some(StartupInformation { entries: vec![], count: 20 });
    assert!(has(&a, "STARTUP-001"));
}

#[test]
fn unquoted_service_path_detection() {
    use super::collectors::services::is_unquoted_path_risk;
    // Vulnerable: unquoted path with a space before the .exe.
    assert!(is_unquoted_path_risk(r"C:\Program Files\My App\svc.exe"));
    assert!(is_unquoted_path_risk(r"C:\Program Files\My App\svc.exe -k arg"));
    // Safe: quoted.
    assert!(!is_unquoted_path_risk(r#""C:\Program Files\My App\svc.exe""#));
    // Safe: no space in the executable path (args may have spaces).
    assert!(!is_unquoted_path_risk(r"C:\Windows\system32\svchost.exe -k netsvcs"));
    // Safe: drivers (no .exe).
    assert!(!is_unquoted_path_risk(r"\SystemRoot\System32\drivers\foo.sys"));
    assert!(!is_unquoted_path_risk(""));
}

#[test]
fn shares_parser_drops_admin_and_chrome() {
    use super::collectors::shares::parse_shares;
    let out = "\
Share name   Resource                        Remark
-------------------------------------------------------------------------------
C$           C:\\                              Default share
IPC$                                          Remote IPC
ADMIN$       C:\\Windows                       Remote Admin
Public       C:\\Users\\Public                 Public files
Data         D:\\Data
The command completed successfully.
";
    let shares = parse_shares(out);
    assert_eq!(shares.len(), 2, "only non-default shares: {shares:?}");
    assert!(shares.iter().any(|s| s.name == "Public" && s.path.as_deref() == Some("C:\\Users\\Public")));
    assert!(shares.iter().any(|s| s.name == "Data" && s.path.as_deref() == Some("D:\\Data")));
}

#[test]
fn certs_parser_handles_single_and_array() {
    use super::collectors::certificates::parse_certs;
    // Array shape.
    let arr = r#"[{"subject":"CN=a","notAfter":"2030-01-01","days":100},
                  {"subject":"CN=b","notAfter":"2020-01-01","days":-50}]"#;
    let certs = parse_certs(arr);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[1].days_to_expiry, Some(-50));
    // Single-object shape (PowerShell emits this for one cert).
    let one = r#"{"subject":"CN=solo","notAfter":"2031-01-01","days":365}"#;
    let certs = parse_certs(one);
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].subject, "CN=solo");
    // Empty / garbage → empty.
    assert!(parse_certs("").is_empty());
    assert!(parse_certs("not json").is_empty());
}

#[test]
fn breadth_findings_fire_on_their_inputs() {
    use super::findings::engine::FindingsEngine;
    let has = |a: &Assessment, code: &str| FindingsEngine::new().evaluate(a).iter().any(|f| f.code == code);

    // SVC-001 — unquoted service path.
    let mut a = empty_assessment();
    a.services = Some(ServicesInformation {
        total: 200,
        unquoted_path_services: vec![ServiceItem {
            name: "BadSvc".into(),
            display_name: Some("Bad Service".into()),
            image_path: Some(r"C:\Program Files\Bad\svc.exe".into()),
        }],
    });
    assert!(has(&a, "SVC-001"));

    // SHARE-001 — non-default share.
    let mut a = empty_assessment();
    a.shares = Some(SharesInformation {
        non_default_shares: vec![ShareItem { name: "Public".into(), path: Some("C:\\Public".into()) }],
    });
    assert!(has(&a, "SHARE-001"));

    // CERT-001 — expiring (Medium) vs expired (High).
    let mut a = empty_assessment();
    a.certificates = Some(CertificatesInformation {
        total: 5,
        expiring: vec![CertificateItem {
            subject: "CN=soon".into(),
            not_after: Some("2026-07-01".into()),
            days_to_expiry: Some(10),
        }],
    });
    let f = FindingsEngine::new().evaluate(&a);
    let cert = f.iter().find(|f| f.code == "CERT-001").expect("CERT-001");
    assert_eq!(cert.severity, Severity::Medium);

    let mut a = empty_assessment();
    a.certificates = Some(CertificatesInformation {
        total: 5,
        expiring: vec![CertificateItem {
            subject: "CN=dead".into(),
            not_after: Some("2020-01-01".into()),
            days_to_expiry: Some(-30),
        }],
    });
    let f = FindingsEngine::new().evaluate(&a);
    let cert = f.iter().find(|f| f.code == "CERT-001").expect("CERT-001");
    assert_eq!(cert.severity, Severity::High);

    // Empty inputs → no findings.
    let mut clean = empty_assessment();
    clean.services = Some(ServicesInformation { total: 50, unquoted_path_services: vec![] });
    clean.shares = Some(SharesInformation { non_default_shares: vec![] });
    clean.certificates = Some(CertificatesInformation { total: 5, expiring: vec![] });
    for code in ["SVC-001", "SHARE-001", "CERT-001"] {
        assert!(!has(&clean, code), "{code} should not fire on clean input");
    }
}

#[test]
fn exposed_ports_and_pw_never_expire_rules() {
    use super::findings::engine::FindingsEngine;
    use super::findings::rules_ports::is_loopback;

    assert!(is_loopback("127.0.0.1"));
    assert!(is_loopback("[::1]"));
    assert!(!is_loopback("0.0.0.0"));
    assert!(!is_loopback("192.168.0.173"));

    // PORT-001 — SMB on 0.0.0.0 + LAN IP collapses to one evidence line; a
    // loopback-only sensitive port does not fire.
    let mut a = empty_assessment();
    a.open_ports = Some(OpenPortsInformation {
        listeners: vec![
            ListenerInfo { proto: "TCP".into(), local_addr: "0.0.0.0".into(), port: 445, pid: Some(4) },
            ListenerInfo { proto: "TCP".into(), local_addr: "[::]".into(), port: 445, pid: Some(4) },
            ListenerInfo { proto: "TCP".into(), local_addr: "192.168.0.173".into(), port: 139, pid: Some(4) },
            ListenerInfo { proto: "TCP".into(), local_addr: "127.0.0.1".into(), port: 5432, pid: Some(9) },
            ListenerInfo { proto: "TCP".into(), local_addr: "0.0.0.0".into(), port: 49664, pid: Some(1) },
        ],
    });
    let f = FindingsEngine::new().evaluate(&a);
    let port = f.iter().find(|f| f.code == "PORT-001").expect("PORT-001");
    assert_eq!(port.severity, Severity::Medium);
    // SMB (445/TCP) once + NetBIOS (139/TCP); loopback Postgres + ephemeral excluded.
    assert_eq!(port.evidence.len(), 2, "{:?}", port.evidence);
    assert!(port.evidence.iter().any(|e| e.contains("SMB")));
    assert!(port.evidence.iter().any(|e| e.contains("NetBIOS")));

    // Loopback-only / no sensitive ports → no finding.
    let mut clean = empty_assessment();
    clean.open_ports = Some(OpenPortsInformation {
        listeners: vec![
            ListenerInfo { proto: "TCP".into(), local_addr: "127.0.0.1".into(), port: 445, pid: Some(4) },
            ListenerInfo { proto: "TCP".into(), local_addr: "0.0.0.0".into(), port: 135, pid: Some(1) },
        ],
    });
    assert!(!FindingsEngine::new().evaluate(&clean).iter().any(|f| f.code == "PORT-001"));

    // ACC-005 — only enabled accounts with never-expiring passwords count.
    let mut a = empty_assessment();
    a.accounts = Some(UserAccountsInformation {
        local_users: vec![
            AccountInfo { name: "Administrator".into(), enabled: false, is_admin: true, password_never_expires: true },
            AccountInfo { name: "jonat".into(), enabled: true, is_admin: true, password_never_expires: true },
            AccountInfo { name: "temp".into(), enabled: true, is_admin: false, password_never_expires: false },
        ],
        ..Default::default()
    });
    let f = FindingsEngine::new().evaluate(&a);
    let acc = f.iter().find(|f| f.code == "ACC-005").expect("ACC-005");
    assert_eq!(acc.evidence.len(), 1, "only enabled jonat: {:?}", acc.evidence);
    assert!(acc.evidence[0].contains("jonat") && acc.evidence[0].contains("administrator"));
}

#[test]
fn scheduled_tasks_parse_and_persistence_rule() {
    use super::collectors::scheduled_tasks::{build_scheduled_tasks, is_system_path};
    use super::findings::engine::FindingsEngine;

    assert!(is_system_path(r"C:\Windows\system32\svchost.exe"));
    assert!(is_system_path(r"%windir%\System32\foo.exe"));
    assert!(is_system_path(r#""C:\Program Files\App\x.exe""#));
    assert!(!is_system_path(r"C:\Users\jonat\AppData\Local\Temp\evil.exe"));

    // Array of tasks: one system (dropped), one COM-handler/no-exec (dropped),
    // one user-Temp logon task (retained + flagged).
    let json = r#"[
        {"name":"OneSystem","path":"\\Microsoft\\Windows\\","state":"Ready",
         "execute":"C:\\Windows\\system32\\svchost.exe","triggers":["MSFT_TaskBootTrigger"]},
        {"name":"ComHandler","path":"\\Microsoft\\","state":"Ready","execute":"","triggers":[]},
        {"name":"Sketchy","path":"\\","state":"Ready",
         "execute":"C:\\Users\\jonat\\AppData\\Local\\Temp\\run.exe",
         "triggers":["MSFT_TaskLogonTrigger"]}
    ]"#;
    let info = build_scheduled_tasks(json);
    assert_eq!(info.total, 3);
    assert_eq!(info.non_system_tasks.len(), 1, "{:?}", info.non_system_tasks);
    let only = &info.non_system_tasks[0];
    assert_eq!(only.name, "Sketchy");
    assert!(only.enabled && only.run_at_logon && !only.run_at_boot);

    let mut a = empty_assessment();
    a.scheduled_tasks = Some(info);
    let f = FindingsEngine::new().evaluate(&a);
    let task = f.iter().find(|f| f.code == "TASK-001").expect("TASK-001");
    assert_eq!(task.severity, Severity::High);
    assert_eq!(task.evidence.len(), 1);

    // Single-object shape + a non-system but Program-less benign path that isn't
    // user-writable → retained but NOT flagged.
    let one = r#"{"name":"Custom","path":"\\","state":"Ready",
                 "execute":"D:\\Tools\\agent.exe","triggers":["MSFT_TaskDailyTrigger"]}"#;
    let info = build_scheduled_tasks(one);
    assert_eq!(info.non_system_tasks.len(), 1);
    let mut a = empty_assessment();
    a.scheduled_tasks = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "TASK-001"));

    // Garbage → empty, no panic.
    assert_eq!(build_scheduled_tasks("not json").total, 0);
}

// --- WP-59: device type ----------------------------------------------------

#[test]
fn device_type_from_chassis_codes() {
    use super::collectors::device::classify_device_type;
    // Laptop form factors: clamshell + tablet/convertible/detachable.
    for c in [8u16, 9, 10, 14, 30, 31, 32] {
        assert_eq!(classify_device_type(&[c], false, Some(1)), DeviceType::Laptop, "chassis {c} → laptop");
    }
    // Desktop form factors incl. all-in-one, sealed-case, mini/stick PC.
    for c in [3u16, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36] {
        assert_eq!(classify_device_type(&[c], false, Some(1)), DeviceType::Desktop, "chassis {c} → desktop");
    }
    // Server enclosures incl. multi-system and blade enclosure.
    for c in [17u16, 23, 25, 28, 29] {
        assert_eq!(classify_device_type(&[c], false, Some(1)), DeviceType::Server, "chassis {c} → server");
    }
}

#[test]
fn device_type_server_os_overrides_chassis() {
    use super::collectors::device::classify_device_type;
    // A server OS (product type 2 = DC, 3 = server) is SERVER whatever the chassis.
    assert_eq!(classify_device_type(&[3], false, Some(3)), DeviceType::Server);
    assert_eq!(classify_device_type(&[9], true, Some(2)), DeviceType::Server);
    // Workstation OS (1) does not force anything.
    assert_eq!(classify_device_type(&[3], false, Some(1)), DeviceType::Desktop);
}

#[test]
fn device_type_battery_only_disambiguates_unknown_chassis() {
    use super::collectors::device::classify_device_type;
    // Unknown/unrecognized chassis: a battery means laptop; no battery stays
    // Unknown (absence of a battery is not evidence of a desktop — never a guess).
    assert_eq!(classify_device_type(&[2], true, Some(1)), DeviceType::Laptop);
    assert_eq!(classify_device_type(&[2], false, Some(1)), DeviceType::Unknown);
    assert_eq!(classify_device_type(&[], true, None), DeviceType::Laptop);
    assert_eq!(classify_device_type(&[], false, None), DeviceType::Unknown);
    // A decisive desktop chassis is NOT overridden by a (rare) battery, e.g. a UPS.
    assert_eq!(classify_device_type(&[3], true, Some(1)), DeviceType::Desktop);
    // A laptop chassis stays a laptop even with no battery reported.
    assert_eq!(classify_device_type(&[10], false, Some(1)), DeviceType::Laptop);
}

#[test]
fn device_type_conflicting_chassis_is_ambiguous() {
    use super::collectors::device::classify_device_type;
    // Laptop + desktop codes disagree → ambiguous → fall back to the battery.
    assert_eq!(classify_device_type(&[9, 3], false, Some(1)), DeviceType::Unknown);
    assert_eq!(classify_device_type(&[9, 3], true, Some(1)), DeviceType::Laptop);
    // Repeated agreeing codes are fine.
    assert_eq!(classify_device_type(&[3, 3], false, Some(1)), DeviceType::Desktop);
}

#[test]
fn device_signals_parse_scalar_and_array() {
    use super::collectors::device::parse_device_signals;
    let (chassis, battery, pt) = parse_device_signals(r#"{"chassis":[10],"battery":true,"producttype":1}"#);
    assert_eq!(chassis, vec![10]);
    assert!(battery);
    assert_eq!(pt, Some(1));
    // Windows PowerShell 5.1 can serialize a single chassis value as a scalar;
    // parse it just like a one-element array.
    let (chassis, _, _) = parse_device_signals(r#"{"chassis":10,"battery":false,"producttype":1}"#);
    assert_eq!(chassis, vec![10], "scalar chassis must parse as [10]");
    // Garbage / missing → safe empties (classify then yields Unknown).
    let (chassis, battery, pt) = parse_device_signals("not json");
    assert!(chassis.is_empty() && !battery && pt.is_none());
}

#[test]
fn device_type_serializes_as_lowercase_kebab() {
    use super::facts::DeviceSnapshot;
    let snap = DeviceSnapshot { device_type: Some(DeviceType::Laptop), ..Default::default() };
    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains(r#""device_type":"laptop""#), "got: {json}");
    // Omitted entirely when not collected.
    let none = DeviceSnapshot::default();
    assert!(!serde_json::to_string(&none).unwrap().contains("device_type"));
}

// --- WP-58: EDR detection --------------------------------------------------

#[test]
fn edr_service_lines_parse_name_and_running() {
    use super::collectors::edr::parse_services;
    let out = "SentinelAgent|True\r\nSpooler|False\n  Sense | False \n|True\nbadline\n";
    let got = parse_services(out);
    assert_eq!(got.len(), 3, "blank-name and no-pipe lines are skipped: {got:?}");
    assert_eq!(got[0], ("sentinelagent".to_string(), true)); // lowercased, running
    assert_eq!(got[1], ("spooler".to_string(), false));
    assert_eq!(got[2], ("sense".to_string(), false)); // trimmed
}

#[test]
fn edr_signature_table_excludes_consumer_antivirus() {
    use super::collectors::edr::{EDR_SIGNATURES, SENSE_SERVICE};
    // An AV is not an EDR: none of the consumer-AV service names may be a signature,
    // and Sense is handled specially (never in the generic table).
    for sig in EDR_SIGNATURES {
        for s in sig.services {
            assert!(
                !["bdservicehost", "vsserv", "ekrn", "windefend", SENSE_SERVICE].contains(s),
                "{s} (an AV/Sense service) must not be an EDR signature"
            );
        }
    }
    // SentinelOne and CrowdStrike are the verified entries.
    assert!(EDR_SIGNATURES.iter().any(|s| s.product == "SentinelOne" && s.verified));
    assert!(EDR_SIGNATURES.iter().any(|s| s.product == "CrowdStrike Falcon" && s.verified));
}

#[test]
fn edr_detects_running_agent_and_sets_present_on() {
    use super::collectors::edr::classify_edr;
    let services = vec![
        ("sentinelagent".to_string(), true),
        ("spooler".to_string(), true),
    ];
    let info = classify_edr(&services, None, true);
    assert_eq!(info.edr_present, Tri::On);
    assert_eq!(info.edr_products, vec![EdrProduct { name: "SentinelOne".into(), running: true }]);

    let mut a = empty_assessment();
    a.edr = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "EDR-001"),
        "EDR-001 must not fire when an agent is running");
}

#[test]
fn edr_installed_but_stopped_is_off_and_listed() {
    use super::collectors::edr::classify_edr;
    // Agent present but its service is stopped → not active protection.
    let services = vec![("csfalconservice".to_string(), false)];
    let info = classify_edr(&services, None, true);
    assert_eq!(info.edr_present, Tri::Off);
    assert_eq!(info.edr_products, vec![EdrProduct { name: "CrowdStrike Falcon".into(), running: false }]);

    let mut a = empty_assessment();
    a.edr = Some(info);
    assert!(FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "EDR-001"),
        "EDR-001 fires when the only agent is installed-but-stopped");
}

#[test]
fn edr_none_present_raises_edr001() {
    use super::collectors::edr::classify_edr;
    // Consumer AV only (e.g. Bitdefender) → no EDR service → Off → EDR-001.
    let services = vec![
        ("bdservicehost".to_string(), true),
        ("windefend".to_string(), false),
        ("sense".to_string(), false), // present on stock Windows, not onboarded
    ];
    let info = classify_edr(&services, None, true);
    assert_eq!(info.edr_present, Tri::Off);
    assert!(info.edr_products.is_empty(), "no EDR products: {:?}", info.edr_products);

    let mut a = empty_assessment();
    a.edr = Some(info);
    assert!(FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "EDR-001"));
}

#[test]
fn edr_unknown_when_query_failed_raises_nothing() {
    use super::collectors::edr::classify_edr;
    let info = classify_edr(&[], None, false);
    assert_eq!(info.edr_present, Tri::Unknown);
    assert!(info.edr_products.is_empty());

    let mut a = empty_assessment();
    a.edr = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "EDR-001"),
        "Unknown is an honest non-result, never EDR-001");

    // And with no edr facts at all, the rule is silent.
    let a = empty_assessment();
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "EDR-001"));
}

#[test]
fn mde_counts_only_when_onboarded() {
    use super::collectors::edr::classify_edr;
    // Sense running but NOT onboarded → MDE is not an EDR.
    let services = vec![("sense".to_string(), true)];
    let info = classify_edr(&services, None, true);
    assert!(info.edr_products.is_empty(), "Sense alone is not MDE EDR");
    assert_eq!(info.edr_present, Tri::Off);

    // Onboarded (state 1) + Sense running → MDE present and running.
    let info = classify_edr(&services, Some(1), true);
    assert_eq!(info.edr_products, vec![EdrProduct {
        name: "Microsoft Defender for Endpoint".into(), running: true
    }]);
    assert_eq!(info.edr_present, Tri::On);

    // Onboarded but Sense stopped → listed, not running → Off.
    let info = classify_edr(&[("sense".to_string(), false)], Some(1), true);
    assert_eq!(info.edr_present, Tri::Off);
    assert_eq!(info.edr_products.len(), 1);
    assert!(!info.edr_products[0].running);

    // Onboarded but Sense absent from a COMPLETE enumeration → MDE listed, not
    // running (service genuinely missing = broken EDR), so EDR-001 still fires.
    let info = classify_edr(&[("spooler".to_string(), true)], Some(1), true);
    assert_eq!(info.edr_products, vec![EdrProduct {
        name: "Microsoft Defender for Endpoint".into(), running: false
    }]);
    assert_eq!(info.edr_present, Tri::Off);
}

#[test]
fn edr_query_completeness_requires_sentinel() {
    use super::collectors::edr::{parse_services, service_query_complete};
    // A complete run ends with the sentinel; a truncated one does not.
    let complete = "SentinelAgent|True\nSpooler|False\nEDR-SVC-END\n";
    let truncated = "SentinelAgent|True\nSpoole"; // process died mid-line
    assert!(service_query_complete(complete));
    assert!(!service_query_complete(truncated));
    // The sentinel line itself is not parsed as a service (no pipe).
    assert!(!parse_services(complete).iter().any(|(n, _)| n == "edr-svc-end"));
}

// --- WP-60: Wi-Fi security -------------------------------------------------

/// A minimal `netsh wlan show interfaces` block with the given auth/cipher values.
fn netsh_wifi(ssid: &str, auth: &str, cipher: &str) -> String {
    format!(
        "\nThere is 1 interface on the system:\n\n    Name                   : Wi-Fi\n    \
         Description            : Some Wireless LAN Card\n    State                  : connected\n    \
         SSID                   : {ssid}\n    AP BSSID               : 62:0b:61:ca:c2:f1\n    \
         Authentication         : {auth}\n    Cipher                 : {cipher}\n    \
         Profile                : {ssid}\n    Signal                 : 83%\n"
    )
}

#[test]
fn wifi_wpa2_ccmp_is_secure_no_finding() {
    use super::collectors::wifi::parse_wifi;
    let info = parse_wifi(&netsh_wifi("Home-5G", "WPA2-Personal", "CCMP"));
    assert!(info.connected);
    assert_eq!(info.security, Some(WifiSecurity::Wpa2));
    assert_eq!(info.cipher.as_deref(), Some("CCMP"));
    assert!(!info.is_weak());

    let mut a = empty_assessment();
    a.wifi = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"));
}

#[test]
fn wifi_wpa3_gcmp_is_secure() {
    use super::collectors::wifi::parse_wifi;
    let info = parse_wifi(&netsh_wifi("Office", "WPA3-Personal", "GCMP"));
    assert_eq!(info.security, Some(WifiSecurity::Wpa3));
    assert!(!info.is_weak());
}

#[test]
fn wifi_open_wep_wpa1_and_wpa2_tkip_are_weak() {
    use super::collectors::wifi::parse_wifi;
    let fires = |out: &str| {
        let mut a = empty_assessment();
        a.wifi = Some(parse_wifi(out));
        FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001")
    };
    // Open network: netsh shows Authentication "Open", no cipher.
    let open = parse_wifi(&netsh_wifi("CoffeeShop", "Open", ""));
    assert_eq!(open.security, Some(WifiSecurity::Open));
    assert_eq!(open.cipher.as_deref(), Some("NONE"));
    assert!(open.is_weak());
    // WEP: authentication "Open"/"Shared" but cipher WEP → classed as WEP.
    let wep = parse_wifi(&netsh_wifi("OldRouter", "Open", "WEP"));
    assert_eq!(wep.security, Some(WifiSecurity::Wep));
    assert!(wep.is_weak());
    // WPA1 (TKIP).
    assert_eq!(parse_wifi(&netsh_wifi("Legacy", "WPA-Personal", "TKIP")).security, Some(WifiSecurity::Wpa));
    // WPA2 but with a TKIP cipher → still weak (caught by the cipher).
    let wpa2tkip = parse_wifi(&netsh_wifi("MixedMode", "WPA2-Personal", "TKIP"));
    assert_eq!(wpa2tkip.security, Some(WifiSecurity::Wpa2));
    assert!(wpa2tkip.is_weak(), "WPA2 with TKIP is weak");

    for out in [
        netsh_wifi("CoffeeShop", "Open", ""),
        netsh_wifi("OldRouter", "Open", "WEP"),
        netsh_wifi("Legacy", "WPA-Personal", "TKIP"),
        netsh_wifi("MixedMode", "WPA2-Personal", "TKIP"),
    ] {
        assert!(fires(&out), "WIFI-001 should fire for: {out}");
    }
}

#[test]
fn wifi_enhanced_open_owe_is_not_flagged() {
    use super::collectors::wifi::parse_wifi;
    // OWE / "Enhanced Open": Authentication shows Open but the link IS encrypted
    // (CCMP). Must NOT be reported as an unencrypted open network.
    let info = parse_wifi(&netsh_wifi("Airport-WiFi", "Open", "CCMP"));
    assert_eq!(info.security, Some(WifiSecurity::Unknown), "encrypted-but-not-WPA → Unknown, not Open");
    assert_eq!(info.cipher.as_deref(), Some("CCMP"));
    assert!(!info.is_weak(), "an encrypted open network must not be flagged weak");
    let mut a = empty_assessment();
    a.wifi = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"));
}

#[test]
fn wifi_hidden_ssid_still_classified() {
    use super::collectors::wifi::parse_wifi;
    // Hidden SSID: netsh emits an empty SSID but still lists the cipher/auth. The
    // connection must still be detected and evaluated (here WPA2/CCMP → secure).
    let hidden = "\n    Name           : Wi-Fi\n    State          : connected\n    \
                  SSID           : \n    Authentication : WPA2-Personal\n    Cipher         : CCMP\n";
    let info = parse_wifi(hidden);
    assert!(info.connected, "a hidden-SSID connection is still connected");
    assert_eq!(info.security, Some(WifiSecurity::Wpa2));
    assert!(!info.is_weak());
}

#[test]
fn wifi_wired_or_disconnected_is_not_applicable() {
    use super::collectors::wifi::parse_wifi;
    // No wireless interface: netsh prints a message with no SSID line.
    let none = parse_wifi("There is no wireless interface on the system.\n");
    assert!(!none.connected && none.security.is_none());
    // Disconnected radio: interface present, state disconnected, no SSID.
    let disc = "\n    Name   : Wi-Fi\n    State  : disconnected\n";
    let info = parse_wifi(disc);
    assert!(!info.connected && info.security.is_none());
    // The rule stays silent (never "insecure" on a wired device).
    let mut a = empty_assessment();
    a.wifi = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"));
}

#[test]
fn wifi_localized_labels_and_ssid_tokens_are_handled() {
    use super::collectors::wifi::parse_wifi;
    // French Windows: labels translated, values (WPA2-Personal/CCMP) not → secure.
    let fr = "\n    Nom                    : Wi-Fi\n    État                   : connecté\n    \
              SSID                   : MaBox\n    Authentification       : WPA2-Personal\n    \
              Chiffrement            : CCMP\n    Profil                 : MaBox\n";
    let info = parse_wifi(fr);
    assert!(info.connected);
    assert_eq!(info.security, Some(WifiSecurity::Wpa2));
    assert!(!info.is_weak(), "localized WPA2/CCMP must still read as secure");
    // An SSID literally named with a weak-security token must not be misread: only
    // exact auth/cipher values classify, so the SSID/Profile is ignored.
    let tricky = netsh_wifi("WEP-Cafe-WPA", "WPA2-Personal", "CCMP");
    let info = parse_wifi(&tricky);
    assert_eq!(info.security, Some(WifiSecurity::Wpa2), "SSID token must not drive classification");
    assert!(!info.is_weak());
}

#[test]
fn wifi_profile_name_and_description_tokens_do_not_mislead() {
    use super::collectors::wifi::parse_wifi;
    // An OPEN network whose saved profile is renamed "Cafe WPA2" and whose adapter
    // description contains "WPA3" must still read as Open and fire WIFI-001 — only
    // the exact auth/cipher VALUES count, not substrings of profile/adapter text.
    let out = "\n    Name                   : Wi-Fi\n    \
               Description            : WPA3 Super Wireless Adapter\n    State                  : connected\n    \
               SSID                   : FreeWiFi\n    Authentication         : Open\n    \
               Cipher                 : None\n    Profile                : Cafe WPA2\n";
    let info = parse_wifi(out);
    assert_eq!(info.security, Some(WifiSecurity::Open), "profile/description tokens must not classify");
    assert!(info.is_weak());
    let mut a = empty_assessment();
    a.wifi = Some(info);
    assert!(FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"));

    // And the finding text must not embed the SSID.
    let detail = FindingsEngine::new().evaluate(&a).into_iter()
        .find(|f| f.code == "WIFI-001").unwrap().detail;
    assert!(!detail.contains("FreeWiFi"), "SSID must not appear in the finding: {detail}");
    assert!(detail.contains("current Wi-Fi network"));
}

#[test]
fn wifi_ssid_named_after_an_auth_token_is_not_misclassified() {
    use super::collectors::wifi::parse_wifi;
    // A secure WPA2/CCMP network whose SSID is literally an authentication value
    // ("Open" / French "Ouvrir" / "Partagé") must classify from the Authentication
    // line, not from the SSID line (which precedes it) — else WIFI-001 false-fires.
    for ssid in ["Open", "Ouvrir", "Ouvert", "Partagé"] {
        let info = parse_wifi(&netsh_wifi(ssid, "WPA2-Personal", "CCMP"));
        assert_eq!(
            info.security,
            Some(WifiSecurity::Wpa2),
            "SSID {ssid:?} must not drive classification"
        );
        assert!(!info.is_weak(), "SSID {ssid:?}: secure network must not be flagged");
        let mut a = empty_assessment();
        a.wifi = Some(info);
        assert!(
            !FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"),
            "SSID {ssid:?}: WIFI-001 must not fire on a WPA2 network"
        );
    }
    // Pathological: an SSID whose value is EXACTLY the authentication string
    // ("WPA2-Personal") makes the real Authentication line indistinguishable from
    // the (excluded) SSID line, so the auth isn't labelled — but the strong cipher
    // keeps it classified as encrypted (Unknown), never a false weak/open finding.
    let info = parse_wifi(&netsh_wifi("WPA2-Personal", "WPA2-Personal", "CCMP"));
    assert!(!info.is_weak(), "even the pathological SSID must not be flagged weak");
    let mut a = empty_assessment();
    a.wifi = Some(info);
    assert!(!FindingsEngine::new().evaluate(&a).iter().any(|f| f.code == "WIFI-001"));

    // A genuinely open network named "Open" is still correctly open + flagged.
    let open = parse_wifi(&netsh_wifi("Open", "Open", "None"));
    assert_eq!(open.security, Some(WifiSecurity::Open));
    assert!(open.is_weak());
}

/// French `netsh wlan show interfaces` block (localized labels AND localized
/// authentication / "none" cipher values).
fn netsh_wifi_fr(ssid: &str, auth: &str, cipher: &str) -> String {
    format!(
        "\n    Nom                    : Wi-Fi\n    État                   : connecté\n    \
         SSID                   : {ssid}\n    BSSID du point d'accès  : 62:0b:61:ca:c2:f1\n    \
         Authentification       : {auth}\n    Chiffrement            : {cipher}\n    \
         Profil                 : {ssid}\n"
    )
}

#[test]
fn wifi_french_open_and_wpa_classify_correctly() {
    use super::collectors::wifi::parse_wifi;
    let fires = |info: WifiInformation| {
        let mut a = empty_assessment();
        a.wifi = Some(info);
        FindingsEngine::new().evaluate(&a).into_iter().find(|f| f.code == "WIFI-001").map(|f| f.detail)
    };
    // French OPEN network (Ouvrir / Aucun) → Open + WIFI-001. The Quebec case.
    let open = parse_wifi(&netsh_wifi_fr("Cafe-Gratuit", "Ouvrir", "Aucun"));
    assert_eq!(open.security, Some(WifiSecurity::Open));
    assert!(fires(open).is_some(), "French open network must raise WIFI-001");
    // French WPA2-Personnel / CCMP → Wpa2, secure, silent.
    let wpa2 = parse_wifi(&netsh_wifi_fr("MaBox", "WPA2-Personnel", "CCMP"));
    assert_eq!(wpa2.security, Some(WifiSecurity::Wpa2));
    assert!(fires(wpa2).is_none());
    // French WPA-Personnel / TKIP → Wpa with the "deprecated WPA" text (not "open").
    let wpa = parse_wifi(&netsh_wifi_fr("Vieux", "WPA-Personnel", "TKIP"));
    assert_eq!(wpa.security, Some(WifiSecurity::Wpa));
    let detail = fires(wpa).expect("WPA/TKIP must fire");
    assert!(detail.contains("deprecated WPA"), "wrong text: {detail}");
    // Shared-key with WEP, accented auth value: the accented "Partagé" must fold
    // under Unicode uppercasing (ASCII uppercasing would leave the é and miss it).
    let wep = parse_wifi(&netsh_wifi_fr("Antique", "Partagé", "WEP"));
    assert_eq!(wep.security, Some(WifiSecurity::Wep));
    assert!(fires(wep).is_some());
}

#[test]
fn wifi_connected_falls_back_to_ssid_for_unrecognized_auth() {
    use super::collectors::wifi::parse_wifi;
    // A connected network whose authentication is in a language/wording we don't
    // list, with no recognized cipher: the SSID line still makes it connected, and
    // with no WPA/strong-cipher marker it classifies as Open (never silently
    // dropped as "not connected"). This is what makes the fix locale-proof.
    let out = "\n    Name           : Wi-Fi\n    State          : connected\n    \
               SSID           : SomeNetwork\n    Authentication : Système ouvert\n    Cipher         : —\n";
    let info = parse_wifi(out);
    assert!(info.connected, "a connected network with an unlisted auth is still connected");
    assert_eq!(info.security, Some(WifiSecurity::Open));
    assert!(info.is_weak());
}

#[cfg(windows)]
#[test]
fn standard_profile_runs_all_collectors() {
    // Exercises the full V1 catalog on the host. Storage is pure Win32 and
    // deterministic, so assert it populated; the run must be complete regardless
    // of any individual collector's outcome.
    let a = super::stream::run_blocking(
        "standard",
        "test-device".into(),
        std::sync::Arc::new(super::NullListener),
        super::report::AssessmentLinks::default(),
    );
    assert_eq!(a.collector_results.len(), 17);
    assert!(a.storage.as_ref().map(|s| !s.volumes.is_empty()).unwrap_or(false));
}

#[test]
fn engine_runs_end_to_end_and_streams_lifecycle() {
    use super::progress::{ProgressEvent, ProgressListener};
    use std::sync::Mutex;

    // A listener that records the event variant names it sees.
    struct Recorder(Mutex<Vec<&'static str>>);
    impl ProgressListener for Recorder {
        fn on_event(&self, ev: &ProgressEvent) {
            let name = match ev {
                ProgressEvent::Started { .. } => "started",
                ProgressEvent::State { .. } => "state",
                ProgressEvent::CollectorStarted { .. } => "collector-started",
                ProgressEvent::CollectorFinished { .. } => "collector-finished",
                ProgressEvent::FindingsGenerated { .. } => "findings",
                ProgressEvent::Completed { .. } => "completed",
                ProgressEvent::Failed { .. } => "failed",
            };
            self.0.lock().unwrap().push(name);
        }
    }

    let rec = std::sync::Arc::new(Recorder(Mutex::new(Vec::new())));
    let a = super::stream::run_blocking(
        "quick",
        "test-device".into(),
        rec.clone(),
        super::report::AssessmentLinks::default(),
    );

    // Self-contained, complete report regardless of platform/collector outcomes.
    assert_eq!(a.metadata.device_uid, "test-device");
    assert_eq!(a.manifest.profile, "quick");
    assert!(!a.collector_results.is_empty());
    assert!(a.to_json().contains("\"manifest\""));

    let events = rec.0.lock().unwrap();
    assert!(events.contains(&"started"));
    assert!(events.contains(&"findings"));
    assert!(events.contains(&"completed"));
}

// --- Network Devices collector: pure parser tests --------------------------

#[test]
fn adapter_mac_parser_lists_this_computers_adapters_once() {
    use super::collectors::network_devices::parse_adapter_macs;
    // Get-NetAdapter's MacAddress, one per line (a Hyper-V switch that getmac
    // skips), then `getmac /fo csv /nh`: MAC first; a disconnected adapter
    // still has one, a disabled or virtual one may show "N/A".
    let out = "\
00-15-5D-28-02-00
AA-BB-CC-DD-EE-FF

\"AA-BB-CC-DD-EE-FF\",\"\\Device\\Tcpip_{0E1F2A3B-0000-0000-0000-000000000001}\"
\"00-15-5D-01-02-03\",\"Media disconnected\"
\"N/A\",\"Disabled\"
\"aa-bb-cc-dd-ee-ff\",\"\\Device\\Tcpip_{0E1F2A3B-0000-0000-0000-000000000002}\"
";
    assert_eq!(
        parse_adapter_macs(out),
        vec![
            "00:15:5d:28:02:00".to_owned(),
            "aa:bb:cc:dd:ee:ff".to_owned(),
            "00:15:5d:01:02:03".to_owned()
        ]
    );
    assert!(parse_adapter_macs("").is_empty());
}

#[test]
fn local_macs_are_left_out_of_the_report_when_none_were_read() {
    use super::facts::NetworkDevicesInformation;
    let none = serde_json::to_value(NetworkDevicesInformation::default()).unwrap();
    assert!(none.get("local_macs").is_none(), "{none}");
    let some = serde_json::to_value(NetworkDevicesInformation {
        local_macs: vec!["aa:bb:cc:dd:ee:ff".into()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(some["local_macs"][0], "aa:bb:cc:dd:ee:ff");
}

#[test]
fn arp_parser_keeps_dynamic_entries_and_normalizes_mac() {
    use super::collectors::network_devices::parse_arp;
    // Real `arp -a` layout: an "Interface:" header, a column header row, then
    // dynamic + static rows. Only the dynamic rows should survive, with MACs
    // normalized to lowercase colon form.
    let out = "\
Interface: 192.168.1.42 --- 0xb
  Internet Address      Physical Address      Type
  192.168.1.1           AA-BB-CC-DD-EE-FF     dynamic
  192.168.1.55          00-1A-2F-11-22-33     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static

Interface: 10.0.0.5 --- 0x4
  Internet Address      Physical Address      Type
  10.0.0.1              b8-27-eb-00-11-22     dynamic
";
    let d = parse_arp(out);
    assert_eq!(d.len(), 3, "static/multicast rows must be dropped: {d:?}");
    assert_eq!(d[0], ("192.168.1.1".to_owned(), "aa:bb:cc:dd:ee:ff".to_owned()));
    assert!(d.iter().any(|(ip, mac)| ip == "192.168.1.55" && mac == "00:1a:2f:11:22:33"));
    assert!(d.iter().any(|(ip, mac)| ip == "10.0.0.1" && mac == "b8:27:eb:00:11:22"));
    // No static/broadcast entries leaked in.
    assert!(!d.iter().any(|(ip, _)| ip == "224.0.0.22" || ip == "255.255.255.255"));
}

#[test]
fn arp_vendor_lookup_maps_known_ouis() {
    use super::collectors::network_devices::{is_locally_administered, vendor_for_mac};

    // Known real OUIs resolve to their actual IEEE-registered vendor. We assert
    // on a substring (not the exact string) so the test survives the registry's
    // cosmetic name normalization across DB revisions.
    let arcadyan = vendor_for_mac("d4:86:60:11:22:33").expect("d4:86:60 is assigned");
    assert!(arcadyan.contains("Arcadyan"), "got {arcadyan:?}");
    let pi = vendor_for_mac("b8:27:eb:00:11:22").expect("b8:27:eb is assigned");
    assert!(pi.contains("Raspberry Pi"), "got {pi:?}");

    // Locally-administered (bit 0x02 set → second nibble 2/6/a/e) is randomized;
    // there is no manufacturer to look up.
    assert!(is_locally_administered("1a:a4:4a:00:11:22"));
    assert!(!is_locally_administered("b8:27:eb:00:11:22"));
    assert_eq!(
        vendor_for_mac("1a:a4:4a:00:11:22").as_deref(),
        Some("Randomized (private)")
    );

    // A clearly-unassigned OUI (not locally administered) is unknown → None.
    assert_eq!(vendor_for_mac("fc:ff:ff:00:00:01"), None);
}

#[test]
fn nbtstat_parser_extracts_unique_workstation_name() {
    use super::collectors::network_devices::parse_nbtstat_name;
    // A real `nbtstat -A <ip>` block: header, column row, separator, then the
    // name table. Only the "<00> UNIQUE" row is the workstation name; the
    // "<00> GROUP" (workgroup) and "__MSBROWSE__" rows must be skipped.
    let out = "\

Local Area Connection:
Node IpAddress: [192.168.1.42] Scope Id: []

           NetBIOS Remote Machine Name Table

       Name               Type         Status
    ---------------------------------------------
    WORKGROUP      <00>  GROUP       Registered
    DESKTOP-ABC123 <00>  UNIQUE      Registered
    DESKTOP-ABC123 <20>  UNIQUE      Registered
    WORKGROUP      <1E>  GROUP       Registered
    ..__MSBROWSE__.<01>  GROUP       Registered

    MAC Address = AA-BB-CC-DD-EE-FF
";
    assert_eq!(parse_nbtstat_name(out).as_deref(), Some("DESKTOP-ABC123"));

    // No unique <00> name (host reachable but only group entries) → None.
    let none = "\
           NetBIOS Remote Machine Name Table

       Name               Type         Status
    ---------------------------------------------
    WORKGROUP      <00>  GROUP       Registered
    ..__MSBROWSE__.<01>  GROUP       Registered
";
    assert_eq!(parse_nbtstat_name(none), None);
    assert_eq!(parse_nbtstat_name(""), None);
}

#[test]
fn reverse_ptr_name_builds_in_addr_arpa() {
    use super::collectors::network_devices::reverse_ptr_name;
    assert_eq!(
        reverse_ptr_name("192.168.1.5").as_deref(),
        Some("5.1.168.192.in-addr.arpa")
    );
    assert_eq!(reverse_ptr_name("10.0.0.255").as_deref(), Some("255.0.0.10.in-addr.arpa"));
    assert_eq!(reverse_ptr_name("not.an.ip"), None);
    assert_eq!(reverse_ptr_name("1.2.3"), None);
    assert_eq!(reverse_ptr_name("1.2.3.999"), None);
}

#[test]
fn build_ptr_query_is_valid_wire_format() {
    use super::collectors::network_devices::build_ptr_query;
    let q = build_ptr_query(0, "5.1.168.192.in-addr.arpa", true);
    // Header: id=0, flags=0, QDCOUNT=1, others 0.
    assert_eq!(&q[0..2], &[0x00, 0x00]);
    assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT
    assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]);
    // Trailer: QTYPE=PTR(12), QCLASS with mDNS QU bit set (0x8001).
    assert_eq!(&q[q.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);
    // Without the QU bit, QCLASS is plain IN(1).
    let q2 = build_ptr_query(0, "5.1.168.192.in-addr.arpa", false);
    assert_eq!(&q2[q2.len() - 4..], &[0x00, 0x0C, 0x00, 0x01]);
}

#[test]
fn parse_ptr_response_reads_compressed_answer() {
    use super::collectors::network_devices::{clean_name, parse_ptr_response};

    // Hand-built PTR response: question for the reverse name, one PTR answer whose
    // owner name is a compression pointer back to the question and whose RDATA is
    // "printer-3f.local".
    fn ptr_response(qname: &str, target: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&[0x00, 0x00]); // ID
        p.extend_from_slice(&[0x81, 0x80]); // flags: response
        p.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        p.extend_from_slice(&[0x00, 0x01]); // ANCOUNT
        p.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        p.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
        for l in qname.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x0C]); // QTYPE PTR
        p.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
        p.extend_from_slice(&[0xC0, 0x0C]); // answer name → pointer to question
        p.extend_from_slice(&[0x00, 0x0C]); // TYPE PTR
        p.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        p.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
        let mut rd = Vec::new();
        for l in target.split('.') {
            rd.push(l.len() as u8);
            rd.extend_from_slice(l.as_bytes());
        }
        rd.push(0);
        p.extend_from_slice(&(rd.len() as u16).to_be_bytes()); // RDLENGTH
        p.extend_from_slice(&rd);
        p
    }

    let resp = ptr_response("5.1.168.192.in-addr.arpa", "printer-3f.local");
    assert_eq!(parse_ptr_response(&resp).as_deref(), Some("printer-3f.local"));
    assert_eq!(clean_name("printer-3f.local"), "printer-3f");

    // No answers / truncated → None (never panics on malformed input).
    assert_eq!(parse_ptr_response(&[0u8; 12]), None);
    assert_eq!(parse_ptr_response(&[]), None);
    assert_eq!(parse_ptr_response(&resp[..15]), None);
}

#[test]
fn parse_nslookup_and_clean_name() {
    use super::collectors::network_devices::{clean_name, parse_nslookup_name};
    let ok = "\
Server:  UnKnown
Address:  192.168.1.1

Name:    workstation-07.corp.local
Address:  192.168.1.42
";
    assert_eq!(
        parse_nslookup_name(ok).as_deref(),
        Some("workstation-07.corp.local")
    );
    let fail = "*** UnKnown can't find 192.168.1.99: Non-existent domain";
    assert_eq!(parse_nslookup_name(fail), None);

    assert_eq!(clean_name("host.local."), "host");
    assert_eq!(clean_name("  mac-mini.local "), "mac-mini");
    assert_eq!(clean_name("server.corp.com"), "server.corp.com");
}

#[test]
fn ipconfig_parser_extracts_ipv4_and_mask() {
    use super::collectors::network_devices::parse_ipv4_and_mask;
    let out = "\
Windows IP Configuration

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : lan
   IPv4 Address. . . . . . . . . . . : 192.168.1.42(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
";
    let (ip, mask) = parse_ipv4_and_mask(out).expect("parsed a pair");
    assert_eq!(ip, "192.168.1.42".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(mask, "255.255.255.0".parse::<std::net::Ipv4Addr>().unwrap());
}

#[test]
fn ipconfig_parser_skips_apipa_and_loopback() {
    use super::collectors::network_devices::parse_ipv4_and_mask;
    // A disconnected adapter with an APIPA address must not be selected; the
    // real adapter that follows should win.
    let out = "\
Ethernet adapter Disconnected:

   Autoconfiguration IPv4 Address. . : 169.254.10.20(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0

Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 10.0.0.7
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
";
    let (ip, mask) = parse_ipv4_and_mask(out).expect("parsed the real adapter");
    assert_eq!(ip, "10.0.0.7".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(mask, "255.255.255.0".parse::<std::net::Ipv4Addr>().unwrap());
}

#[test]
fn ipconfig_parser_prefers_gatewayed_physical_over_virtual_listed_first() {
    use super::collectors::network_devices::parse_ipv4_and_mask;
    // The "sometimes works" bug: WSL's vEthernet is enumerated FIRST with a full
    // IPv4 + mask (but no gateway). The real Wi-Fi — which HAS a default gateway —
    // must be chosen regardless of order, so the sweep hits the real LAN.
    let out = "\
Ethernet adapter vEthernet (WSL):

   IPv4 Address. . . . . . . . . . . : 172.20.240.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0

Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 192.168.1.50(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
";
    let (ip, mask) = parse_ipv4_and_mask(out).expect("picked the physical adapter");
    assert_eq!(ip, "192.168.1.50".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(mask, "255.255.255.0".parse::<std::net::Ipv4Addr>().unwrap());
}

#[test]
fn ipconfig_parser_skips_virtualbox_hostonly_for_real_lan() {
    use super::collectors::network_devices::parse_ipv4_and_mask;
    // VirtualBox host-only (no gateway) is listed AFTER the real Ethernet; the
    // real NIC (gateway present) is picked. Also guards order-independence: the
    // physical adapter is first here, virtual second.
    let out = "\
Ethernet adapter Ethernet:

   IPv4 Address. . . . . . . . . . . : 192.168.4.20(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.4.1

Ethernet adapter VirtualBox Host-Only Network:

   IPv4 Address. . . . . . . . . . . : 192.168.56.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
";
    let (ip, mask) = parse_ipv4_and_mask(out).expect("picked the physical adapter");
    assert_eq!(ip, "192.168.4.20".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(mask, "255.255.255.0".parse::<std::net::Ipv4Addr>().unwrap());
}

#[test]
fn network_inventory_rule_emits_info_finding() {
    use super::facts::{DiscoveredDevice, NetworkDevicesInformation};
    let mut a = empty_assessment();
    a.network_devices = Some(NetworkDevicesInformation {
        devices: vec![DiscoveredDevice {
            ip: "192.168.1.1".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            vendor: Some("Cisco".into()),
            hostname: None,
            hostname_source: None,
        }],
        count: 3,
        local_macs: vec![],
    });
    let findings = FindingsEngine::new().evaluate(&a);
    let f = findings.iter().find(|f| f.code == "NET-001").expect("NET-001 fired");
    assert_eq!(f.severity, Severity::Info);
    assert!(f.detail.contains('3'), "detail carries the device count: {}", f.detail);
    assert!(!f.evidence.is_empty());
}

// --- Finding params (WP-100): the values a detail states, so the platform can translate it ---

fn finding<'a>(findings: &'a [super::findings::Finding], code: &str) -> &'a super::findings::Finding {
    findings.iter().find(|f| f.code == code).unwrap_or_else(|| panic!("{code} expected"))
}

#[test]
fn net001_counts_the_whole_subnet_not_its_evidence() {
    use super::facts::{DiscoveredDevice, NetworkDevicesInformation};
    let mut a = empty_assessment();
    let devices = (1..=12)
        .map(|i| DiscoveredDevice {
            ip: format!("192.168.1.{i}"),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            vendor: None,
            hostname: None,
            hostname_source: None,
        })
        .collect();
    a.network_devices = Some(NetworkDevicesInformation {
        devices,
        count: 12,
        local_macs: vec![],
    });
    let findings = FindingsEngine::new().evaluate(&a);
    let f = finding(&findings, "NET-001");
    assert_eq!(f.params["count"], 12);
    assert_eq!(f.evidence.len(), 8, "only a sample of the devices is attached");
}

#[test]
fn fw001_names_the_profiles_that_are_off() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.firewall.domain = Some(false);
    sec.firewall.public = Some(false);
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    assert_eq!(finding(&findings, "FW-001").params["profiles"], serde_json::json!(["domain", "public"]));
}

#[test]
fn av002_says_which_wording_applies() {
    let mut a = empty_assessment();
    let mut sec = healthy_security();
    sec.defender_signature_age_days = Some(30);
    a.security = Some(sec);
    let findings = FindingsEngine::new().evaluate(&a);
    let f = finding(&findings, "AV-002");
    assert_eq!(f.params["variant"], "defender");
    assert_eq!(f.params["days"], 30);
}

#[test]
fn str001_lists_each_low_volume() {
    let mut a = empty_assessment();
    a.storage = Some(StorageInformation {
        volumes: vec![
            VolumeInfo { letter: "C:".into(), filesystem: None, total_bytes: 100, free_bytes: 5, percent_free: 5 },
            VolumeInfo { letter: "D:".into(), filesystem: None, total_bytes: 100, free_bytes: 60, percent_free: 60 },
        ],
    });
    let findings = FindingsEngine::new().evaluate(&a);
    assert_eq!(
        finding(&findings, "STR-001").params["volumes"],
        serde_json::json!([{ "letter": "C:", "percent_free": 5 }])
    );
}

#[test]
fn a_finding_without_values_sends_no_params() {
    let f = super::findings::Finding::new(
        "X-001", 1, super::collector::Category::Other, Severity::Low, "title", "detail",
    );
    assert!(serde_json::to_value(&f).unwrap().get("params").is_none());
}
