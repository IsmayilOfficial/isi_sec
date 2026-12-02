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
