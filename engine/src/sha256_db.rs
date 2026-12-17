use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Размер блока для потокового чтения файла (64 КиБ) без перегрузки ОЗУ.
pub const CHUNK_SIZE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatHashEntry {
    pub sha256_hex: String,
    pub family: String,
    pub severity: String,
}

/// Локальная база SHA-256 хешей известных угроз.
#[derive(Debug, Clone, Default)]
pub struct Sha256Database {
    entries: HashMap<[u8; 32], ThreatHashEntry>,
    pub version: String,
}

impl Sha256Database {
    pub fn with_builtin_signatures() -> Self {
        let mut db = Self {
            entries: HashMap::new(),
            version: "2026.12.01-01".to_string(),
        };

        // Стандартный тестовый файл EICAR (SHA-256)
        db.insert_hex(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "EICAR-Test-File",
            "critical",
        );
        db
    }

    /// Строгая сборка и валидация базы SHA-256 из пакета обновлений перед атомарной заменой.
    pub fn from_entries(version: String, entries: Vec<ThreatHashEntry>) -> Result<Self, String> {
        let clean_ver = version.trim();
        if clean_ver.is_empty() {
            return Err("Версия базы SHA-256 не может быть пустой".into());
        }
        if entries.is_empty() {
            return Err("Пакет базы SHA-256 должен содержать хотя бы одну запись".into());
        }

        let mut map = HashMap::with_capacity(entries.len());
        for (idx, item) in entries.into_iter().enumerate() {
            let norm_hex = item.sha256_hex.trim().to_ascii_lowercase();
            let digest = decode_sha256_hex(&norm_hex).ok_or_else(|| {
                format!(
                    "Некорректный SHA-256 хеш в записи #{}: '{}'",
                    idx, item.sha256_hex
                )
            })?;
            let family = item.family.trim().to_string();
            if family.is_empty() {
                return Err(format!("Пустое имя семейства угроз в записи #{}", idx));
            }
            let severity = item.severity.trim().to_ascii_lowercase();
            if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
                return Err(format!(
                    "Недопустимый уровень критичности '{}' в записи #{}",
                    item.severity, idx
                ));
            }
            map.insert(
                digest,
                ThreatHashEntry {
                    sha256_hex: norm_hex,
                    family,
                    severity,
                },
            );
        }

        Ok(Self {
            entries: map,
            version: clean_ver.to_string(),
        })
    }

    pub fn insert_hex(&mut self, hex_str: &str, family: &str, severity: &str) {
        let norm = hex_str.trim().to_ascii_lowercase();
        if let Some(bytes) = decode_sha256_hex(&norm) {
            self.entries.insert(
                bytes,
                ThreatHashEntry {
                    sha256_hex: norm,
                    family: family.to_string(),
                    severity: severity.to_string(),
                },
            );
        }
    }

    pub fn lookup(&self, digest: &[u8; 32]) -> Option<&ThreatHashEntry> {
        self.entries.get(digest)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &ThreatHashEntry> {
        self.entries.values()
    }
}

/// Вычисляет SHA-256 файла блоками по 64 КиБ.
pub fn compute_file_sha256_chunked(path: &Path) -> std::io::Result<([u8; 32], String, u64)> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let read_count = reader.read(&mut buffer)?;
        if read_count == 0 {
            break;
        }
        hasher.update(&buffer[..read_count]);
        total_bytes += read_count as u64;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    let hex = encode_hex(&digest);
    Ok((digest, hex, total_bytes))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}
