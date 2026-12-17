use isisec_engine::heuristics::{analyze_heuristics, has_double_extension, SensitivityLevel};
use isisec_engine::{ScanConfig, ScannerEngine, ThreatVerdict};
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

#[test]
fn detects_standard_eicar_test_file() {
    let mut temp = NamedTempFile::new().expect("temp file");
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    temp.write_all(eicar).expect("write eicar");

    let engine = ScannerEngine::new();
    let result = engine
        .scan_file(temp.path(), &ScanConfig::default())
        .expect("scan eicar");

    assert_eq!(result.verdict, ThreatVerdict::Malicious);
    assert_eq!(result.detection_layer.as_deref(), Some("SHA-256"));
    assert_eq!(result.threat_name.as_deref(), Some("EICAR-Test-File"));
}

#[test]
fn detects_double_extension_spoofing() {
    assert!(has_double_extension(Path::new("C:\\Users\\Demo\\Downloads\\Счет_2026.pdf.exe")));
    assert!(!has_double_extension(Path::new("C:\\Users\\Demo\\Documents\\report_final.pdf")));
}

#[test]
fn detects_high_entropy_and_office_macro_heuristics() {
    let mut pseudo_random = Vec::with_capacity(4096);
    let mut state: u32 = 0x12345678;
    for _ in 0..4096 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        pseudo_random.push((state >> 24) as u8);
    }

    let report = analyze_heuristics(
        Path::new("payload.bin"),
        &pseudo_random,
        SensitivityLevel::Balanced,
    );
    assert!(report.shannon_entropy > 7.5);
    assert!(report.score >= 35);

    let macro_doc = b"OLE2 vbaProject.bin Sub AutoOpen() Shell(\"cmd.exe /c ...\") End Sub";
    let macro_report = analyze_heuristics(
        Path::new("invoice.docm"),
        macro_doc,
        SensitivityLevel::Balanced,
    );
    assert!(macro_report.office_macro_risk);
    assert!(macro_report.score >= 45);
}

#[test]
fn scan_paths_with_progress_reports_live_updates_and_respects_cancel() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use tempfile::tempdir;

    let root_a = tempdir().expect("tempdir a");
    let root_b = tempdir().expect("tempdir b");

    let clean_path = root_a.path().join("clean_readme.txt");
    std::fs::write(&clean_path, b"Plain harmless readme text for scanner verification.")
        .expect("write clean file");

    let eicar_path = root_b.path().join("eicar_drop.txt");
    std::fs::write(
        &eicar_path,
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    )
    .expect("write eicar file");

    for i in 0..28 {
        let extra = root_a.path().join(format!("sample_{}.txt", i));
        std::fs::write(&extra, format!("Harmless file payload #{}", i).as_bytes())
            .expect("write extra");
    }

    let engine = ScannerEngine::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut updates = Vec::new();
    let results = engine.scan_paths_with_progress(
        &[root_a.path().to_path_buf(), root_b.path().to_path_buf()],
        &ScanConfig::default(),
        Arc::clone(&cancel),
        |u| updates.push(u),
    );

    assert_eq!(results.len(), 30);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.verdict == ThreatVerdict::Malicious)
            .count(),
        1
    );
    let last_update = updates.last().expect("at least one progress update");
    assert!(last_update.discovery_complete);
    assert_eq!(last_update.total_files_discovered, 30);
    assert_eq!(last_update.files_scanned, 30);
    assert_eq!(last_update.threats_found, 1);

    // Проверка отмены во время сканирования
    let cancel_mid = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_mid);
    let single_thread_cfg = ScanConfig {
        max_cpu_percent: 5.0,
        ..ScanConfig::default()
    };
    let cancelled_results = engine.scan_paths_with_progress(
        &[root_a.path().to_path_buf(), root_b.path().to_path_buf()],
        &single_thread_cfg,
        cancel_mid,
        move |u| {
            if u.files_scanned >= 2 {
                cancel_trigger.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        },
    );
    assert!(
        cancelled_results.len() < 30,
        "Expected cancelled scan to stop early, got {}",
        cancelled_results.len()
    );
}

