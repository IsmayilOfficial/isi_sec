use isisec_engine::yara_engine::{validate_yara_source, YaraEngine, YaraRule};
use isisec_engine::{ScanConfig, ScannerEngine, ThreatVerdict};
use tempfile::TempDir;

const COMMUNITY_YARA: &str = include_str!("../../rules/baseline_community.yar");

fn build_synthetic_clean_pe_stub() -> Vec<u8> {
    // Минимальный корректный PE64-заголовок (DOS stub + PE\0\0 + COFF + Optional Header PE32+),
    // содержащий стандартную фразу DOS stub для проверки отсутствия ложных срабатываний на легитимных EXE.
    let mut buf = vec![0u8; 512];
    buf[0..8].copy_from_slice(&[0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
    buf[0x18..0x1A].copy_from_slice(&[0xFF, 0xFF]);
    // e_lfanew = 0x80
    buf[0x3C..0x40].copy_from_slice(&(0x80u32.to_le_bytes()));
    let dos_msg = b"This program cannot be run in DOS mode\r\n$";
    buf[0x4E..0x4E + dos_msg.len()].copy_from_slice(dos_msg);

    // PE signature
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF Machine = AMD64 (0x8664), NumberOfSections = 1, SizeOfOptionalHeader = 0xF0
    buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    buf[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    // Characteristics = EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    // Optional Header Magic = PE32+ (0x020B)
    buf[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    // Benigns APIs (только безопасные функции, не образующие цепочку инъекции)
    let apis = b"kernel32.dll\0GetStdHandle\0WriteFile\0ExitProcess\0";
    buf[0x1A0..0x1A0 + apis.len()].copy_from_slice(apis);
    buf
}

fn clean_corpus_samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty.txt", Vec::new()),
        ("tiny.txt", b"a".to_vec()),
        (
            "readme_ru.md",
            "Документация исиSec: руководство администратора Windows 10/11 и журнал аудита."
                .as_bytes()
                .to_vec(),
        ),
        (
            "package.json",
            br#"{"name":"isisec-ui","version":"1.0.0","scripts":{"build":"vite build","lint":"tsc --noEmit"}}"#.to_vec(),
        ),
        (
            "config.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><configuration><appSettings><add key="Mode" value="Balanced"/></appSettings></configuration>"#.to_vec(),
        ),
        (
            "build_script.ps1",
            br#"# Harmless CI build helper
$ErrorActionPreference = "Stop"
Write-Host "Running build verification..."
Get-ChildItem -Path .\src -Filter *.ts | Measure-Object
"#.to_vec(),
        ),
        (
            "deploy.bat",
            br#"@echo off
echo Starting standard application maintenance...
powershell.exe -NoProfile -NonInteractive -Command "Get-Date"
certutil.exe -hashfile app.zip SHA256
"#.to_vec(),
        ),
        (
            "doc_mentioning_security_terms.txt",
            b"Security review note: powershell scripts should avoid hidden execution flags; VirtualAllocEx is a Win32 API documented on MSDN; vssadmin list shadows inspects snapshots read-only."
                .to_vec(),
        ),
        (
            "office_document.xml",
            br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Quarterly budget report 2026 clean document.</w:t></w:r></w:p></w:body></w:document>"#.to_vec(),
        ),
        (
            "sample.pdf",
            b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n".to_vec(),
        ),
        (
            "sample.png",
            vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52],
        ),
        (
            "sample.zip",
            vec![0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x21, 0x00],
        ),
        ("benign_app.exe", build_synthetic_clean_pe_stub()),
    ]
}

#[test]
fn yarax_engine_compiles_advanced_syntax_and_rejects_broken_rules() {
    let advanced = r#"
        import "pe"
        rule Test_Advanced_YaraX_Syntax {
            meta:
                description = "Advanced YARA-X regex and boundary test"
                severity = "medium"
            strings:
                $re = /BENIGN_SYNTHETIC_[A-Z]{4}_[0-9]{2}/ nocase
                $hex = { DE AD ?? EF }
            condition:
                filesize < 64KB and not pe.is_pe and ($re or $hex)
        }
    "#;

    let count = validate_yara_source(advanced).expect("valid YARA-X source");
    assert_eq!(count, 1);

    let engine = YaraEngine::from_yara_source(advanced).expect("compile advanced source");
    assert_eq!(engine.len(), 1);
    assert!(engine
        .scan_bytes(b"prefix benign_synthetic_test_42 suffix")
        .iter()
        .any(|m| m.rule_name == "Test_Advanced_YaraX_Syntax"));
    assert!(engine
        .scan_bytes(&[0x00, 0xDE, 0xAD, 0x42, 0xEF, 0x00])
        .iter()
        .any(|m| m.rule_name == "Test_Advanced_YaraX_Syntax"));

    let err = YaraEngine::from_yara_source("rule InvalidRule { condition: $missing_str }")
        .expect_err("broken YARA-X rule must return Err without panicking");
    assert!(!err.is_empty());

    let combined = YaraEngine::compile_bundle(
        vec![YaraRule {
            name: "Structured_Rule_One".into(),
            description: "Structured rule".into(),
            severity: "low".into(),
            patterns: vec![b"STRUCTURED-MARKER-ONLY".to_vec()],
            min_matches: 1,
        }],
        Some(advanced),
    )
    .expect("compile_bundle should combine structured + source rules");
    assert_eq!(combined.len(), 2);
}

#[test]
fn clean_file_corpus_has_zero_false_positives_under_default_and_community_rules() {
    let default_yara = YaraEngine::with_default_rules();
    let community_yara =
        YaraEngine::from_yara_source(COMMUNITY_YARA).expect("baseline_community.yar compiles");
    assert!(community_yara.len() >= 6);

    let scanner = ScannerEngine::new();
    let community_scanner = ScannerEngine::with_snapshot(
        isisec_engine::sha256_db::Sha256Database::with_builtin_signatures(),
        community_yara.clone(),
        1,
    );

    let tmp = TempDir::new().expect("tempdir for clean corpus");
    let cfg = ScanConfig::default();

    for (name, content) in clean_corpus_samples() {
        let default_hits = default_yara.scan_bytes(&content);
        assert!(
            default_hits.is_empty(),
            "Ложное срабатывание встроенных правил YARA-X на чистом файле '{}': {:?}",
            name,
            default_hits
        );

        let community_hits = community_yara.scan_bytes(&content);
        assert!(
            community_hits.is_empty(),
            "Ложное срабатывание rules/baseline_community.yar на чистом файле '{}': {:?}",
            name,
            community_hits
        );

        let file_path = tmp.path().join(name);
        std::fs::write(&file_path, &content).expect("write clean corpus file");

        let res_default = scanner
            .scan_file(&file_path, &cfg)
            .expect("scan clean file default");
        assert_eq!(
            res_default.verdict, ThreatVerdict::Clean,
            "Неожиданный вердикт для чистого файла '{}': {:?}",
            name, res_default
        );

        let res_community = community_scanner
            .scan_file(&file_path, &cfg)
            .expect("scan clean file community");
        assert_eq!(
            res_community.verdict, ThreatVerdict::Clean,
            "Неожиданный вердикт (community rules) для чистого файла '{}': {:?}",
            name, res_community
        );
    }
}

#[test]
fn yarax_detects_eicar_variant_and_harmless_synthetic_patterns() {
    let community_yara =
        YaraEngine::from_yara_source(COMMUNITY_YARA).expect("baseline_community.yar compiles");
    let scanner = ScannerEngine::with_snapshot(
        isisec_engine::sha256_db::Sha256Database::with_builtin_signatures(),
        community_yara,
        1,
    );

    let tmp = TempDir::new().expect("tempdir for positive tests");
    let cfg = ScanConfig::default();

    // EICAR с добавленным комментарием -> SHA-256 не совпадёт, сработает именно слой YARA-X
    let eicar_wrapped = tmp.path().join("eicar_yara_only.txt");
    std::fs::write(
        &eicar_wrapped,
        b"# wrapped\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n",
    )
    .unwrap();
    let eicar_res = scanner.scan_file(&eicar_wrapped, &cfg).unwrap();
    assert_eq!(eicar_res.verdict, ThreatVerdict::Malicious);
    assert_eq!(eicar_res.detection_layer.as_deref(), Some("YARA"));
    assert_eq!(eicar_res.threat_name.as_deref(), Some("EICAR_Standard_Test_File"));

    // Безобидный синтетический тестовый артефакт, имитирующий кодированный PowerShell-загрузчик
    let ps_dropper = tmp.path().join("synthetic_ps_test.ps1");
    std::fs::write(
        &ps_dropper,
        b"powershell.exe -WindowStyle Hidden -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0AA==",
    )
    .unwrap();
    let ps_res = scanner.scan_file(&ps_dropper, &cfg).unwrap();
    assert_eq!(ps_res.verdict, ThreatVerdict::Malicious);
    assert_eq!(ps_res.detection_layer.as_deref(), Some("YARA"));
    assert_eq!(
        ps_res.threat_name.as_deref(),
        Some("Win_PowerShell_Encoded_Dropper")
    );
}
