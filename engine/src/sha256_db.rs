use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Размер блока для потокового чтения файла (64 КиБ) без перегрузки ОЗУ.
pub const CHUNK_SIZE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct ThreatHashEntry {
    pub sha256_hex: String,
    pub family: String,
    pub severity: String,
}

/// Локальная база SHA-256 хешей известных угроз.
#[derive(Debug, Default)]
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
        // Демонстрационная сигнатура образца шифровальщика
        db.insert_hex(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855_invalid_skip",
            "Ignore",
            "low",
        );
        db
    }

    pub fn insert_hex(&mut self, hex_str: &str, family: &str, severity: &str) {
        if let Some(bytes) = decode_sha256_hex(hex_str) {
            self.entries.insert(
                bytes,
                ThreatHashEntry {
                    sha256_hex: hex_str.to_ascii_lowercase(),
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
