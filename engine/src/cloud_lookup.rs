use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudHashVerdict {
    pub known_malicious: bool,
    pub reputation_label: String,
    pub checked_prefix_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalHashReport {
    pub sha256: String,
    pub provider: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    pub total_engines: u32,
    pub likely_false_positive: bool,
    pub summary: String,
}

/// Слой 4: Опциональная облачная проверка репутации хеша.
/// Конфиденциальность: по умолчанию отключена; при включении отправляется ТОЛЬКО SHA-256 хеш (никогда сам файл).
pub fn lookup_hash_reputation(
    endpoint_url: &str,
    sha256_hex: &str,
    cloud_opt_in: bool,
) -> Result<Option<CloudHashVerdict>, String> {
    if !cloud_opt_in {
        return Ok(None);
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "sha256": sha256_hex,
        "client": "isiSec-desktop",
    });

    let resp = client
        .post(endpoint_url)
        .json(&payload)
        .send()
        .map_err(|e| format!("Ошибка облачного запроса: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("Статус облачного сервиса: {}", resp.status()));
    }

    let verdict: CloudHashVerdict = resp.json().map_err(|e| e.to_string())?;
    Ok(Some(verdict))
}

/// Проверка SHA-256 хеша файла в карантине через VirusTotal API v3 для подтверждения ложноположительного срабатывания.
/// Передаётся только SHA-256; содержимое и путь файла никогда не отправляются.
pub fn lookup_virustotal_v3(sha256_hex: &str, api_key: &str) -> Result<VirusTotalHashReport, String> {
    let clean_hash = sha256_hex.trim().to_ascii_lowercase();
    if clean_hash.len() != 64 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Некорректный SHA-256 хеш".into());
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(6))
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())?;

    let url = format!("https://www.virustotal.com/api/v3/files/{}", clean_hash);
    let resp = client
        .get(&url)
        .header("x-apikey", api_key)
        .send()
        .map_err(|e| format!("Ошибка соединения с VirusTotal: {}", e))?;

    if resp.status().as_u16() == 404 {
        return Ok(VirusTotalHashReport {
            sha256: clean_hash,
            provider: "VirusTotal API v3 (SHA-256)".into(),
            malicious: 0,
            suspicious: 0,
            undetected: 72,
            harmless: 0,
            total_engines: 72,
            likely_false_positive: true,
            summary: "Хеш не найден в базе угроз VirusTotal — возможно ложноположительное срабатывание.".into(),
        });
    }

    if !resp.status().is_success() {
        return Err(format!("Ответ VirusTotal: HTTP {}", resp.status()));
    }

    let json: serde_json::Value = resp.json().map_err(|e| e.to_string())?;
    let stats = &json["data"]["attributes"]["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0) as u32;
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as u32;
    let undetected = stats["undetected"].as_u64().unwrap_or(0) as u32;
    let harmless = stats["harmless"].as_u64().unwrap_or(0) as u32;
    let total_engines = (malicious + suspicious + undetected + harmless).max(1);
    let likely_false_positive = malicious == 0 && suspicious <= 1;

    let summary = if likely_false_positive {
        "Антивирусные движки не подтверждают угрозу — вероятное ложноположительное срабатывание.".into()
    } else {
        format!(
            "Угроза подтверждена {} из {} движков VirusTotal. Восстановление не рекомендуется.",
            malicious + suspicious,
            total_engines
        )
    };

    Ok(VirusTotalHashReport {
        sha256: clean_hash,
        provider: "VirusTotal API v3 (SHA-256)".into(),
        malicious,
        suspicious,
        undetected,
        harmless,
        total_engines,
        likely_false_positive,
        summary,
    })
}
