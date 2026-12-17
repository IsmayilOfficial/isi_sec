use ed25519_dalek::SigningKey;
use isisec_engine::sha256_db::{Sha256Database, ThreatHashEntry};
use isisec_engine::yara_engine::{YaraEngine, YaraRule};
use isisec_engine::{ScanConfig, ScannerEngine, ThreatVerdict};
use isisec_updater::mock_server::MockUpdateServer;
use isisec_updater::{
    load_active_bundle, perform_signed_update, rollback_to_previous, sign_bundle_manifest,
    validate_update_url, SignatureBundle, TrustedKeySet, TrustedPublicKey, UpdateClientConfig,
    UpdateError, UpdateOutcome,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tempfile::TempDir;

fn key_from_seed(seed_byte: u8, key_id: &str) -> (SigningKey, TrustedPublicKey) {
    let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
    let pub_key = TrustedPublicKey {
        key_id: key_id.to_string(),
        public_key_bytes: signing_key.verifying_key().to_bytes(),
    };
    (signing_key, pub_key)
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn make_bundle_bytes(version: &str, sequence: u64, marker: &str, threat_payload: &[u8]) -> Vec<u8> {
    let threat_hash = sha256_hex_bytes(threat_payload);
    let bundle = SignatureBundle {
        version: version.to_string(),
        sequence,
        sha256_entries: vec![
            ThreatHashEntry {
                sha256_hex: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
                    .to_string(),
                family: "EICAR-Test-File".to_string(),
                severity: "critical".to_string(),
            },
            ThreatHashEntry {
                sha256_hex: threat_hash,
                family: format!("TestThreat.{}", marker),
                severity: "high".to_string(),
            },
        ],
        yara_rules: vec![YaraRule {
            name: format!("MockRule_{}", marker),
            description: format!("Detects {}", marker),
            severity: "high".to_string(),
            patterns: vec![marker.as_bytes().to_vec()],
            min_matches: 1,
        }],
        yara_source: None,
    };
    serde_json::to_vec_pretty(&bundle).expect("serialize bundle")
}

#[test]
fn signed_update_stages_validates_swaps_and_supports_rollback() {
    let tmp = TempDir::new().unwrap();
    let db_root = tmp.path().join("databases");
    let (sk1, pk1) = key_from_seed(0x11, "isisec-root-k1");
    let keys = TrustedKeySet::with_primary(pk1.key_id.clone(), pk1.public_key_bytes);

    let bundle_v2 = make_bundle_bytes("2026.12.05-02", 2, "ALPHA_V2", b"payload_v2");
    let server = MockUpdateServer::start("{}".to_string(), Vec::new()).unwrap();
    let manifest_v2 = sign_bundle_manifest(
        &sk1,
        "isisec-root-k1",
        "2026.12.05-02",
        2,
        &bundle_v2,
        server.bundle_url(),
    );
    server.set_payload(serde_json::to_string(&manifest_v2).unwrap(), bundle_v2);

    let cfg = UpdateClientConfig::for_local_test(server.manifest_url(), keys.clone());

    let out2 = perform_signed_update(&db_root, "2026.12.01-01", 1, &cfg).expect("v2 update");
    match out2 {
        UpdateOutcome::Updated {
            sha256_db,
            yara,
            meta,
            previous_preserved,
        } => {
            assert_eq!(meta.version, "2026.12.05-02");
            assert_eq!(meta.sequence, 2);
            assert!(!previous_preserved);
            assert_eq!(sha256_db.len(), 2);
            assert_eq!(yara.len(), 1);
        }
        other => panic!("Unexpected outcome: {:?}", other),
    }

    assert!(db_root.join("active").join("meta.json").exists());
    let staging_entries = fs::read_dir(db_root.join("staging")).unwrap().count();
    assert_eq!(staging_entries, 0, "staging directory must be clean after swap");

    // Apply v3 -> previous/ must preserve v2
    let bundle_v3 = make_bundle_bytes("2026.12.05-03", 3, "BETA_V3", b"payload_v3");
    let manifest_v3 = sign_bundle_manifest(
        &sk1,
        "isisec-root-k1",
        "2026.12.05-03",
        3,
        &bundle_v3,
        server.bundle_url(),
    );
    server.set_payload(serde_json::to_string(&manifest_v3).unwrap(), bundle_v3);

    let out3 = perform_signed_update(&db_root, "2026.12.05-02", 2, &cfg).expect("v3 update");
    match out3 {
        UpdateOutcome::Updated {
            meta,
            previous_preserved,
            ..
        } => {
            assert_eq!(meta.sequence, 3);
            assert!(previous_preserved);
        }
        other => panic!("Unexpected outcome: {:?}", other),
    }

    // Rollback -> restores v2 (sequence=2)
    let (_db_prev, _yara_prev, meta_prev) = rollback_to_previous(&db_root).expect("rollback");
    assert_eq!(meta_prev.version, "2026.12.05-02");
    assert_eq!(meta_prev.sequence, 2);

    let loaded = load_active_bundle(&db_root).unwrap().expect("active bundle exists");
    assert_eq!(loaded.2.sequence, 2);
}

#[test]
fn dual_key_rotation_accepts_primary_and_secondary_and_rejects_untrusted() {
    let tmp = TempDir::new().unwrap();
    let db_root = tmp.path().join("databases");
    let (sk1, pk1) = key_from_seed(0x21, "key-2026");
    let (sk2, pk2) = key_from_seed(0x22, "key-2027");
    let (sk_rogue, _) = key_from_seed(0x99, "key-2027");

    let dual_keys = TrustedKeySet::with_rotation(pk1.clone(), pk2.clone());
    let server = MockUpdateServer::start("{}".to_string(), Vec::new()).unwrap();
    let cfg_dual = UpdateClientConfig::for_local_test(server.manifest_url(), dual_keys);

    // Signed by primary
    let b2 = make_bundle_bytes("2026.12.05-02", 2, "K1", b"k1_data");
    let m2 = sign_bundle_manifest(&sk1, "key-2026", "2026.12.05-02", 2, &b2, server.bundle_url());
    server.set_payload(serde_json::to_string(&m2).unwrap(), b2);
    let r2 = perform_signed_update(&db_root, "2026.12.01-01", 1, &cfg_dual).unwrap();
    assert!(matches!(r2, UpdateOutcome::Updated { meta, .. } if meta.key_id == "key-2026"));

    // Signed by secondary (smooth key rollover)
    let b3 = make_bundle_bytes("2026.12.05-03", 3, "K2", b"k2_data");
    let m3 = sign_bundle_manifest(&sk2, "key-2027", "2026.12.05-03", 3, &b3, server.bundle_url());
    server.set_payload(serde_json::to_string(&m3).unwrap(), b3);
    let r3 = perform_signed_update(&db_root, "2026.12.05-02", 2, &cfg_dual).unwrap();
    assert!(matches!(r3, UpdateOutcome::Updated { meta, .. } if meta.key_id == "key-2027"));

    // Signed by rogue key impersonating secondary key_id -> rejected
    let b4 = make_bundle_bytes("2026.12.05-04", 4, "ROGUE", b"rogue_data");
    let m4 = sign_bundle_manifest(
        &sk_rogue,
        "key-2027",
        "2026.12.05-04",
        4,
        &b4,
        server.bundle_url(),
    );
    server.set_payload(serde_json::to_string(&m4).unwrap(), b4.clone());
    let err = perform_signed_update(&db_root, "2026.12.05-03", 3, &cfg_dual).unwrap_err();
    assert!(matches!(err, UpdateError::SignatureInvalid(_)));

    // After retiring key-2026, old primary key is rejected
    let rotated_keys = TrustedKeySet::with_primary(pk2.key_id, pk2.public_key_bytes);
    let cfg_retired = UpdateClientConfig::for_local_test(server.manifest_url(), rotated_keys);
    let m4_old = sign_bundle_manifest(&sk1, "key-2026", "2026.12.05-04", 4, &b4, server.bundle_url());
    server.set_payload(serde_json::to_string(&m4_old).unwrap(), b4);
    let err_retired = perform_signed_update(&db_root, "2026.12.05-03", 3, &cfg_retired).unwrap_err();
    assert!(matches!(err_retired, UpdateError::SignatureInvalid(_)));
}

#[test]
fn rejects_downgrade_and_same_sequence_substitution() {
    let tmp = TempDir::new().unwrap();
    let db_root = tmp.path().join("databases");
    let (sk1, pk1) = key_from_seed(0x31, "isisec-root-k1");
    let keys = TrustedKeySet::with_primary(pk1.key_id, pk1.public_key_bytes);
    let server = MockUpdateServer::start("{}".to_string(), Vec::new()).unwrap();
    let cfg = UpdateClientConfig::for_local_test(server.manifest_url(), keys);

    // Apply seq=5
    let b5 = make_bundle_bytes("2026.12.05-05", 5, "SEQ5", b"seq5_payload");
    let m5 = sign_bundle_manifest(&sk1, "isisec-root-k1", "2026.12.05-05", 5, &b5, server.bundle_url());
    server.set_payload(serde_json::to_string(&m5).unwrap(), b5);
    perform_signed_update(&db_root, "2026.12.01-01", 1, &cfg).unwrap();

    // Validly signed seq=4 downgrade -> rejected
    let b4 = make_bundle_bytes("2026.12.04-04", 4, "SEQ4", b"seq4_payload");
    let m4 = sign_bundle_manifest(&sk1, "isisec-root-k1", "2026.12.04-04", 4, &b4, server.bundle_url());
    server.set_payload(serde_json::to_string(&m4).unwrap(), b4);
    let err_down = perform_signed_update(&db_root, "2026.12.05-05", 5, &cfg).unwrap_err();
    assert!(matches!(err_down, UpdateError::DowngradeRejected(_)));

    // Validly signed seq=5 with different content -> rejected
    let b5_alt = make_bundle_bytes("2026.12.05-05", 5, "ALT5", b"different_payload");
    let m5_alt = sign_bundle_manifest(&sk1, "isisec-root-k1", "2026.12.05-05", 5, &b5_alt, server.bundle_url());
    server.set_payload(serde_json::to_string(&m5_alt).unwrap(), b5_alt);
    let err_sub = perform_signed_update(&db_root, "2026.12.05-05", 5, &cfg).unwrap_err();
    assert!(matches!(err_sub, UpdateError::DowngradeRejected(_)));
}

#[test]
fn rejects_checksum_tamper_and_malformed_yara_without_touching_active_db() {
    let tmp = TempDir::new().unwrap();
    let db_root = tmp.path().join("databases");
    let (sk1, pk1) = key_from_seed(0x41, "isisec-root-k1");
    let keys = TrustedKeySet::with_primary(pk1.key_id, pk1.public_key_bytes);
    let server = MockUpdateServer::start("{}".to_string(), Vec::new()).unwrap();
    let cfg = UpdateClientConfig::for_local_test(server.manifest_url(), keys);

    // Valid seq=2 baseline
    let b2 = make_bundle_bytes("2026.12.05-02", 2, "GOOD2", b"good2");
    let m2 = sign_bundle_manifest(&sk1, "isisec-root-k1", "2026.12.05-02", 2, &b2, server.bundle_url());
    server.set_payload(serde_json::to_string(&m2).unwrap(), b2);
    perform_signed_update(&db_root, "2026.12.01-01", 1, &cfg).unwrap();

    // Tampered bundle bytes for seq=3 -> ChecksumMismatch
    let b3 = make_bundle_bytes("2026.12.05-03", 3, "GOOD3", b"good3");
    let m3 = sign_bundle_manifest(&sk1, "isisec-root-k1", "2026.12.05-03", 3, &b3, server.bundle_url());
    let mut tampered = b3;
    tampered[0] = b' ';
    server.set_payload(serde_json::to_string(&m3).unwrap(), tampered);
    let err_sha = perform_signed_update(&db_root, "2026.12.05-02", 2, &cfg).unwrap_err();
    assert!(matches!(err_sha, UpdateError::ChecksumMismatch(_)));

    // Malformed YARA syntax in validly signed & hashed seq=4 -> InvalidBundle, active remains seq=2
    let broken_bundle = SignatureBundle {
        version: "2026.12.05-04".into(),
        sequence: 4,
        sha256_entries: vec![ThreatHashEntry {
            sha256_hex: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            family: "EICAR".into(),
            severity: "high".into(),
        }],
        yara_rules: Vec::new(),
        yara_source: Some("rule BrokenRule { condition: all of them }".into()),
    };
    let broken_bytes = serde_json::to_vec(&broken_bundle).unwrap();
    let m4 = sign_bundle_manifest(
        &sk1,
        "isisec-root-k1",
        "2026.12.05-04",
        4,
        &broken_bytes,
        server.bundle_url(),
    );
    server.set_payload(serde_json::to_string(&m4).unwrap(), broken_bytes);
    let err_rules = perform_signed_update(&db_root, "2026.12.05-02", 2, &cfg).unwrap_err();
    assert!(matches!(err_rules, UpdateError::InvalidBundle(_)));

    let (_, _, active_meta) = load_active_bundle(&db_root).unwrap().unwrap();
    assert_eq!(active_meta.sequence, 2);
}

#[test]
fn rejects_insecure_http_transport_in_production_and_non_loopback() {
    assert!(matches!(
        validate_update_url("http://updates.example.com/manifest.json", false),
        Err(UpdateError::InsecureTransport(_))
    ));
    assert!(matches!(
        validate_update_url("http://updates.example.com/manifest.json", true),
        Err(UpdateError::InsecureTransport(_))
    ));
    assert!(matches!(
        validate_update_url("http://127.0.0.1:8080/manifest.json", false),
        Err(UpdateError::InsecureTransport(_))
    ));
    assert!(matches!(
        validate_update_url("https://user:pass@updates.example.com/manifest.json", false),
        Err(UpdateError::InsecureTransport(_))
    ));
    assert!(validate_update_url("https://updates.example.com/manifest.json", false).is_ok());
}

#[test]
fn hot_reload_does_not_drop_inflight_scans() {
    let tmp = TempDir::new().unwrap();
    let scan_dir = tmp.path().join("corpus");
    fs::create_dir_all(&scan_dir).unwrap();
    for i in 0..24 {
        fs::write(
            scan_dir.join(format!("doc_{}.txt", i)),
            format!("Clean enterprise document number {}", i),
        )
        .unwrap();
    }
    let future_threat = tmp.path().join("zero_day_sample.bin");
    fs::write(&future_threat, b"PAYLOAD-HOTRELOAD-SIG-2026-XYZ").unwrap();

    let engine = Arc::new(ScannerEngine::new());
    let mut cfg = ScanConfig::default();
    cfg.max_cpu_percent = 50.0;

    let bg_engine = Arc::clone(&engine);
    let bg_dir = scan_dir.clone();
    let bg_cfg = cfg.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let handle = std::thread::spawn(move || {
        bg_engine.scan_directory_throttled(&bg_dir, &bg_cfg, cancel)
    });

    // Hot-reload immediately while background directory scan is executing
    let new_db = Sha256Database::with_builtin_signatures();
    let new_yara = YaraEngine::try_compile(vec![YaraRule {
        name: "ZeroDay_HotReload_Test".into(),
        description: "New signature pushed via hot-reload".into(),
        severity: "critical".into(),
        patterns: vec![b"HOTRELOAD-SIG-2026-XYZ".to_vec()],
        min_matches: 1,
    }])
    .unwrap();
    let old_snap = engine.hot_reload(new_db, new_yara, 9);
    assert_eq!(old_snap.sequence, 1);
    assert_eq!(engine.sequence(), 9);

    let results = handle.join().unwrap();
    assert_eq!(results.len(), 24, "no in-flight scan items may be dropped");

    let post_scan = engine.scan_file(&future_threat, &cfg).unwrap();
    assert_eq!(post_scan.verdict, ThreatVerdict::Malicious);
    assert_eq!(post_scan.detection_layer.as_deref(), Some("YARA"));
    assert_eq!(post_scan.threat_name.as_deref(), Some("ZeroDay_HotReload_Test"));
}

#[test]
fn signed_update_supports_native_yarax_regex_and_pe_rules_without_false_positives() {
    let tmp = TempDir::new().unwrap();
    let db_root = tmp.path().join("databases");
    let (sk1, pk1) = key_from_seed(0x55, "isisec-root-k1");
    let keys = TrustedKeySet::with_primary(pk1.key_id.clone(), pk1.public_key_bytes);

    let yara_source = r#"
        import "pe"
        rule Synthetic_YaraX_Script_Pattern {
            meta:
                author = "isiSec Test"
                license = "Apache-2.0"
                description = "Synthetic YARA-X regex rule inside signed update"
                severity = "high"
            strings:
                $marker = /SYNTHETIC_YARAX_PAYLOAD_[0-9]{4}/i ascii
            condition:
                filesize < 1MB and not pe.is_pe and $marker
        }
    "#
    .to_string();

    let bundle = SignatureBundle {
        version: "2026.12.10-02".into(),
        sequence: 2,
        sha256_entries: vec![ThreatHashEntry {
            sha256_hex: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            family: "EICAR-Test-File".into(),
            severity: "critical".into(),
        }],
        yara_rules: Vec::new(),
        yara_source: Some(yara_source),
    };
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let server = MockUpdateServer::start("{}".to_string(), Vec::new()).unwrap();
    let manifest = sign_bundle_manifest(
        &sk1,
        "isisec-root-k1",
        "2026.12.10-02",
        2,
        &bundle_bytes,
        server.bundle_url(),
    );
    server.set_payload(serde_json::to_string(&manifest).unwrap(), bundle_bytes);

    let cfg = UpdateClientConfig::for_local_test(server.manifest_url(), keys);
    let outcome = perform_signed_update(&db_root, "2026.12.01-01", 1, &cfg).expect("yarax update");

    let yara = match outcome {
        UpdateOutcome::Updated { yara, meta, .. } => {
            assert_eq!(meta.yara_rules_count, 1);
            yara
        }
        other => panic!("Unexpected outcome: {:?}", other),
    };

    isisec_updater::verify_no_false_positives_on_clean_corpus(&yara)
        .expect("signed YARA-X rules must not false-positive on clean corpus");

    let hits = yara.scan_bytes(b"harmless prefix synthetic_yarax_payload_2026 suffix");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_name, "Synthetic_YaraX_Script_Pattern");
}

