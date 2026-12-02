use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SensitivityLevel {
    Basic,
    Balanced,
    Strict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicReport {
    pub score: u32,
    pub shannon_entropy: f64,
    pub packer_detected: Option<String>,
    pub suspicious_apis: Vec<String>,
    pub double_extension: bool,
    pub office_macro_risk: bool,
    pub indicators: Vec<String>,
}

/// Вычисляет энтропию Шеннона в битах на байт (0.0 .. 8.0).
pub fn calculate_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Проверяет маскировку двойным расширением, например `invoice.pdf.exe`.
pub fn has_double_extension(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    let exec_exts = [".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".js", ".hta", ".pif"];
    let decoy_exts = [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip"];

    for exec in exec_exts {
        if let Some(stem) = lower.strip_suffix(exec) {
            for decoy in decoy_exts {
                if stem.ends_with(decoy) {
                    return true;
                }
            }
        }
    }
    false
}

/// Слой 3: Эвристический анализ (энтропия, упаковщики PE, опасные WinAPI, двойное расширение, макросы Office).
pub fn analyze_heuristics(path: &Path, sample: &[u8], sensitivity: SensitivityLevel) -> HeuristicReport {
    let mut score: u32 = 0;
    let mut indicators = Vec::new();
    let mut suspicious_apis = Vec::new();
    let mut packer_detected = None;
    let mut office_macro_risk = false;

    let entropy = calculate_shannon_entropy(sample);
    let entropy_threshold = match sensitivity {
        SensitivityLevel::Basic => 7.6,
        SensitivityLevel::Balanced => 7.2,
        SensitivityLevel::Strict => 6.8,
    };

    if entropy >= entropy_threshold {
        score += 35;
        indicators.push(format!("Высокая энтропия ({:.2} бит/байт) — возможная обфускация или шифрование", entropy));
    }

    let double_extension = has_double_extension(path);
    if double_extension {
        score += 40;
        indicators.push("Обнаружено двойное расширение для маскировки исполняемого файла".into());
    }

    // Проверка структуры PE и известных секций упаковщиков
    if sample.starts_with(b"MZ") {
        if let Ok(pe) = PE::parse(sample) {
            let packer_sections = ["UPX0", "UPX1", ".themida", ".vmp0", ".aspack", ".nsp0"];
            for section in &pe.sections {
                if let Ok(name) = section.name() {
                    if packer_sections.iter().any(|p| name.eq_ignore_ascii_case(p)) {
                        packer_detected = Some(name.to_string());
                        score += 25;
                        indicators.push(format!("Обнаружена секция упаковщика/протектора PE: {}", name));
                        break;
                    }
                }
            }

            let danger_apis = [
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "CryptEncrypt",
                "SetWindowsHookExW",
                "ShellExecuteW",
            ];
            for import in &pe.imports {
                if danger_apis.contains(&import.name.as_ref()) {
                    suspicious_apis.push(import.name.to_string());
                }
            }
            if suspicious_apis.len() >= 2 {
                score += 30;
                indicators.push(format!("Подозрительные импорты Win32 API: {}", suspicious_apis.join(", ")));
            }
        }
    }

    // Проверка на потенциально опасные макросы Office (OLE2 / OOXML vbaProject.bin)
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "docm" | "xlsm" | "pptm" | "doc" | "xls") {
        let has_vba = contains_ascii_ci(sample, b"vbaProject.bin")
            || contains_ascii_ci(sample, b"AutoOpen")
            || contains_ascii_ci(sample, b"Workbook_Open");
        let has_shell = contains_ascii_ci(sample, b"Shell")
            || contains_ascii_ci(sample, b"WScript")
            || contains_ascii_ci(sample, b"URLDownloadToFile");
        if has_vba && has_shell {
            office_macro_risk = true;
            score += 45;
            indicators.push("Документ Office содержит автозапускаемый VBA-макрос с внешними вызовами".into());
        }
    }

    HeuristicReport {
        score: score.min(100),
        shannon_entropy: entropy,
        packer_detected,
        suspicious_apis,
        double_extension,
        office_macro_risk,
        indicators,
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}
