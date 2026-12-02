use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Изоляция и шифрование файлов карантина (AES-256-GCM).
/// На Windows мастер-ключ запечатывается через DPAPI (CryptProtectData) под учетной записью SYSTEM.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    master_key: [u8; 32],
}

impl QuarantineVault {
    pub fn new(vault_dir: PathBuf, master_key: [u8; 32]) -> std::io::Result<Self> {
        fs::create_dir_all(&vault_dir)?;
        Ok(Self {
            vault_dir,
            master_key,
        })
    }

    /// Шифрует файл, сохраняет в защищенную директорию и безопасно удаляет оригинал.
    pub fn isolate_file(&self, source_path: &Path) -> Result<(String, PathBuf), String> {
        let plaintext = fs::read(source_path).map_err(|e| format!("Ошибка чтения: {}", e))?;
        let cipher = Aes256Gcm::new_from_slice(&self.master_key).map_err(|e| e.to_string())?;

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| format!("Ошибка шифрования карантина: {}", e))?;

        let id = Uuid::new_v4().to_string();
        let vault_file = self.vault_dir.join(format!("{}.isq", id));

        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&vault_file)
            .map_err(|e| e.to_string())?;

        out.write_all(b"ISQ1").map_err(|e| e.to_string())?;
        out.write_all(&nonce_bytes).map_err(|e| e.to_string())?;
        out.write_all(&ciphertext).map_err(|e| e.to_string())?;
        out.sync_all().map_err(|e| e.to_string())?;

        fs::remove_file(source_path).map_err(|e| format!("Не удалось удалить оригинал: {}", e))?;
        Ok((id, vault_file))
    }

    /// Расшифровывает файл и восстанавливает его по исходному пути.
    pub fn restore_file(&self, vault_file: &Path, restore_path: &Path) -> Result<(), String> {
        let mut raw = Vec::new();
        fs::File::open(vault_file)
            .and_then(|mut f| f.read_to_end(&mut raw))
            .map_err(|e| e.to_string())?;

        if raw.len() < 16 || &raw[..4] != b"ISQ1" {
            return Err("Некорректный формат контейнера карантина".into());
        }

        let nonce = Nonce::from_slice(&raw[4..16]);
        let cipher = Aes256Gcm::new_from_slice(&self.master_key).map_err(|e| e.to_string())?;
        let plaintext = cipher
            .decrypt(nonce, &raw[16..])
            .map_err(|_| "Ошибка расшифровки контейнера карантина".to_string())?;

        if let Some(parent) = restore_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(restore_path, plaintext).map_err(|e| e.to_string())?;
        fs::remove_file(vault_file).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Окончательное перезаписывание и удаление контейнера карантина.
    pub fn purge_file(&self, vault_file: &Path) -> Result<(), String> {
        if vault_file.exists() {
            let meta = fs::metadata(vault_file).map_err(|e| e.to_string())?;
            let zeros = vec![0u8; meta.len().min(1024 * 1024) as usize];
            if let Ok(mut f) = OpenOptions::new().write(true).open(vault_file) {
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
            fs::remove_file(vault_file).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Фоновая очистка контейнеров карантина старше max_age_days суток.
    pub fn purge_expired(&self, max_age_days: u64) -> Result<Vec<String>, String> {
        if !self.vault_dir.exists() {
            return Ok(Vec::new());
        }
        let max_age = std::time::Duration::from_secs(max_age_days.saturating_mul(86_400));
        let now = std::time::SystemTime::now();
        let mut purged_files = Vec::new();

        let entries = fs::read_dir(&self.vault_dir).map_err(|e| e.to_string())?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("isq") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let timestamp = meta.modified().or_else(|_| meta.created());
            if let Ok(ts) = timestamp {
                if let Ok(age) = now.duration_since(ts) {
                    if age >= max_age && self.purge_file(&path).is_ok() {
                        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                            purged_files.push(name.to_string());
                        }
                    }
                }
            }
        }
        Ok(purged_files)
    }
}
