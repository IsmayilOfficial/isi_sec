use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_QUARANTINE_AGE_DAYS: u64 = 3650;
const QUARANTINE_MAGIC_V2: &[u8; 4] = b"ISQ2";
const MAX_METADATA_BYTES: usize = 64 * 1024;

const RESERVED_DOS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineMetadata {
    pub version: u8,
    pub original_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub vault_file: PathBuf,
    pub metadata: QuarantineMetadata,
}

fn normalize_path_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

fn has_reserved_dos_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    RESERVED_DOS_NAMES.contains(&stem.as_str())
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("Операции с символическими ссылками (symlink/junction) запрещены".into());
        }
    }
    Ok(())
}

fn now_unix_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{}", secs)
}

/// Проверяет допустимость пути восстановления из карантина и блокирует системные каталоги, UNC и traversal.
pub fn validate_safe_restore_path(restore_path: &Path) -> Result<PathBuf, String> {
    if !restore_path.is_absolute() {
        return Err("Путь восстановления должен быть абсолютным".into());
    }

    let raw = restore_path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err("Недопустимый путь восстановления".into());
    }
    if restore_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Переходы '..' в пути восстановления запрещены".into());
    }

    let normalized = normalize_path_slashes(restore_path);
    if normalized.starts_with(r"\\") {
        return Err("Восстановление в сетевые UNC-пути и пути устройств запрещено".into());
    }
    if has_reserved_dos_name(restore_path) {
        return Err("Запрещено восстановление в системное имя устройства".into());
    }

    let without_drive = if normalized.as_bytes().get(1) == Some(&b':') {
        &normalized[2..]
    } else {
        normalized.as_str()
    };

    let protected_prefixes = [
        r"\windows",
        r"\program files",
        r"\program files (x86)",
        r"\programdata\microsoft",
        r"\programdata\isisec",
        r"\system volume information",
        r"\$recycle.bin",
        r"\recovery",
        r"\boot",
        r"\etc",
        r"\usr",
        r"\bin",
        r"\sbin",
        r"\sys",
        r"\proc",
        r"\var",
        r"\lib",
        r"\lib64",
        r"\dev",
    ];
    for prefix in protected_prefixes {
        if without_drive == prefix || without_drive.starts_with(&format!(r"{}\", prefix)) {
            return Err("Восстановление в защищённые системные директории заблокировано".into());
        }
    }

    ensure_not_symlink(restore_path)?;
    if let Some(parent) = restore_path.parent() {
        ensure_not_symlink(parent)?;
    }

    Ok(restore_path.to_path_buf())
}

/// Проверяет допустимость исходного пути для помещения файла в карантин (блокирует системные каталоги, хранилище/БД службы, UNC, symlink и обход '..').
pub fn validate_safe_quarantine_source(
    source_path: &Path,
    vault_dir: &Path,
    db_path: &Path,
) -> Result<PathBuf, String> {
    let checked = validate_safe_restore_path(source_path)?;

    let meta = fs::symlink_metadata(&checked)
        .map_err(|_| "Файл для помещения в карантин не найден".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Операции с символическими ссылками (symlink/junction) запрещены".into());
    }
    if !meta.is_file() {
        return Err("В карантин можно поместить только обычный файл".into());
    }
    if meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err("Размер файла превышает предел карантина (256 МиБ)".into());
    }

    let canonical_src =
        fs::canonicalize(&checked).map_err(|e| format!("Ошибка доступа к файлу: {}", e))?;
    if let Ok(canonical_vault) = fs::canonicalize(vault_dir) {
        if canonical_src.starts_with(&canonical_vault) {
            return Err("Нельзя повторно изолировать файлы из хранилища карантина".into());
        }
    }
    if let Some(db_parent) = db_path.parent() {
        if let Ok(canonical_db_dir) = fs::canonicalize(db_parent) {
            if canonical_src.starts_with(&canonical_db_dir) {
                return Err("Нельзя изолировать внутренние файлы базы данных службы".into());
            }
        }
    }

    Ok(checked)
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &in_blob,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("Ошибка DPAPI CryptProtectData: {}", e))?;

        let protected =
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        Ok(protected)
    }
}

#[cfg(windows)]
fn dpapi_unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("Ошибка DPAPI CryptUnprotectData: {}", e))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let plaintext = Zeroizing::new(slice.to_vec());
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        Ok(plaintext)
    }
}

/// Загружает или генерирует 256-битный мастер-ключ карантина однократно; на Windows хранится только запечатанный DPAPI blob (машинная область), а открытый ключ автоматически затирается в памяти.
pub fn load_or_create_master_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    ensure_not_symlink(key_path)?;
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Ошибка создания каталога ключа: {}", e))?;
    }

    if key_path.exists() {
        let sealed = fs::read(key_path)
            .map_err(|e| format!("Ошибка чтения запечатанного мастер-ключа карантина: {}", e))?;
        #[cfg(windows)]
        let raw = dpapi_unprotect(&sealed)?;
        #[cfg(not(windows))]
        let raw = Zeroizing::new(sealed);

        if raw.len() != 32 {
            return Err("Повреждён размер мастер-ключа карантина".into());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw);
        return Ok(key);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *key);

    #[cfg(windows)]
    let stored = dpapi_protect(&*key)?;
    #[cfg(not(windows))]
    let stored = Zeroizing::new(key.to_vec());

    let mut open_opts = OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts
        .open(key_path)
        .map_err(|e| format!("Не удалось сохранить запечатанный мастер-ключ: {}", e))?;
    file.write_all(&stored)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Ошибка записи мастер-ключа карантина: {}", e))?;

    Ok(key)
}

/// Изоляция и шифрование файлов карантина (AES-256-GCM с уникальным 96-битным nonce и аутентифицированными метаданными AAD).
pub struct QuarantineVault {
    vault_dir: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
}

impl QuarantineVault {
    pub fn new(vault_dir: PathBuf, master_key: Zeroizing<[u8; 32]>) -> std::io::Result<Self> {
        fs::create_dir_all(&vault_dir)?;
        let canonical_dir = fs::canonicalize(&vault_dir).unwrap_or(vault_dir);
        Ok(Self {
            vault_dir: canonical_dir,
            master_key,
        })
    }

    fn resolve_vault_file(&self, vault_file: &Path) -> Result<PathBuf, String> {
        if vault_file
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err("Недопустимый переход '..' в пути контейнера карантина".into());
        }
        if vault_file.extension().and_then(|s| s.to_str()) != Some("isq") {
            return Err("Недопустимое расширение файла карантина".into());
        }

        let candidate = if vault_file.is_absolute() {
            vault_file.to_path_buf()
        } else {
            self.vault_dir.join(vault_file)
        };
        ensure_not_symlink(&candidate)?;

        let canonical_vault =
            fs::canonicalize(&self.vault_dir).unwrap_or_else(|_| self.vault_dir.clone());
        let canonical_file = fs::canonicalize(&candidate)
            .map_err(|_| "Контейнер карантина не найден или недоступен".to_string())?;

        if !canonical_file.starts_with(&canonical_vault) {
            return Err("Путь контейнера выходит за пределы хранилища карантина".into());
        }
        Ok(canonical_file)
    }

    /// Шифрует файл с уникальным 96-битным nonce и аутентифицированными метаданными (исходный путь и SHA-256), удаляя оригинал.
    pub fn isolate_file(&self, source_path: &Path) -> Result<QuarantineEntry, String> {
        let meta_fs = fs::symlink_metadata(source_path)
            .map_err(|e| format!("Ошибка доступа к файлу: {}", e))?;
        if meta_fs.file_type().is_symlink() || !meta_fs.is_file() {
            return Err(
                "Карантин поддерживает только обычные файлы без символических ссылок".into(),
            );
        }
        if meta_fs.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err("Размер файла превышает предел карантина (256 МиБ)".into());
        }

        let plaintext = Zeroizing::new(
            fs::read(source_path).map_err(|e| format!("Ошибка чтения исходного файла: {}", e))?,
        );
        let mut hasher = Sha256::new();
        hasher.update(plaintext.as_slice());
        let sha256_hex = format!("{:x}", hasher.finalize());

        let q_meta = QuarantineMetadata {
            version: 2,
            original_path: source_path.to_string_lossy().to_string(),
            sha256: sha256_hex,
            size_bytes: plaintext.len() as u64,
            quarantined_at: now_unix_timestamp(),
        };
        let meta_bytes = serde_json::to_vec(&q_meta).map_err(|e| e.to_string())?;
        if meta_bytes.is_empty() || meta_bytes.len() > MAX_METADATA_BYTES {
            return Err("Некорректный размер метаданных карантина".into());
        }

        let cipher = Aes256Gcm::new_from_slice(self.master_key.as_ref()).map_err(|e| e.to_string())?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &meta_bytes,
                },
            )
            .map_err(|e| format!("Ошибка шифрования карантина: {}", e))?;

        let id = Uuid::new_v4().to_string();
        let vault_file = self.vault_dir.join(format!("{}.isq", id));

        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&vault_file)
            .map_err(|e| e.to_string())?;

        out.write_all(QUARANTINE_MAGIC_V2).map_err(|e| e.to_string())?;
        out.write_all(&nonce_bytes).map_err(|e| e.to_string())?;
        out.write_all(&(meta_bytes.len() as u32).to_le_bytes())
            .map_err(|e| e.to_string())?;
        out.write_all(&meta_bytes).map_err(|e| e.to_string())?;
        out.write_all(&ciphertext).map_err(|e| e.to_string())?;
        out.sync_all().map_err(|e| e.to_string())?;

        fs::remove_file(source_path).map_err(|e| format!("Не удалось удалить оригинал: {}", e))?;
        Ok(QuarantineEntry {
            id,
            vault_file,
            metadata: q_meta,
        })
    }

    /// Проверяет целостность контейнера (AEAD + AAD метаданные + SHA-256), валидирует безопасный путь и восстанавливает без перезаписи.
    pub fn restore_file(
        &self,
        vault_file: &Path,
        restore_path: &Path,
    ) -> Result<QuarantineMetadata, String> {
        let safe_vault_file = self.resolve_vault_file(vault_file)?;
        let mut raw = Zeroizing::new(Vec::new());
        fs::File::open(&safe_vault_file)
            .and_then(|mut f| f.read_to_end(&mut raw))
            .map_err(|e| e.to_string())?;

        // Минимум: 4 (ISQ2) + 12 (nonce) + 4 (meta_len) + 16 (GCM tag)
        if raw.len() < 36 || &raw[..4] != QUARANTINE_MAGIC_V2 {
            return Err("Некорректный формат контейнера карантина".into());
        }

        let nonce = Nonce::from_slice(&raw[4..16]);
        let mut len_arr = [0u8; 4];
        len_arr.copy_from_slice(&raw[16..20]);
        let meta_len = u32::from_le_bytes(len_arr) as usize;
        let meta_end = 20usize.saturating_add(meta_len);
        if meta_len == 0 || meta_len > MAX_METADATA_BYTES || raw.len() < meta_end + 16 {
            return Err("Повреждённый заголовок метаданных контейнера карантина".into());
        }

        let meta_bytes = &raw[20..meta_end];
        let ciphertext = &raw[meta_end..];

        let meta: QuarantineMetadata = serde_json::from_slice(meta_bytes)
            .map_err(|_| "Повреждённый JSON метаданных карантина".to_string())?;
        if meta.version != 2 {
            return Err("Неподдерживаемая версия формата карантина".into());
        }

        let cipher = Aes256Gcm::new_from_slice(self.master_key.as_ref()).map_err(|e| e.to_string())?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: meta_bytes,
                    },
                )
                .map_err(|_| {
                    "Ошибка расшифровки или нарушения целостности контейнера карантина (AEAD/ключ)"
                        .to_string()
                })?,
        );

        let mut hasher = Sha256::new();
        hasher.update(plaintext.as_slice());
        let actual_sha = format!("{:x}", hasher.finalize());
        if actual_sha != meta.sha256 {
            return Err("Нарушена контрольная сумма SHA-256 содержимого карантина".into());
        }

        if Path::new(&meta.original_path) != restore_path {
            return Err(
                "Запрошенный путь восстановления не совпадает с аутентифицированными метаданными"
                    .into(),
            );
        }

        let safe_restore = validate_safe_restore_path(restore_path)?;
        if let Some(parent) = safe_restore.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            ensure_not_symlink(parent)?;
        }

        let mut dest = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&safe_restore)
            .map_err(|e| format!("Не удалось безопасно восстановить файл без перезаписи: {}", e))?;
        dest.write_all(plaintext.as_slice())
            .map_err(|e| e.to_string())?;
        dest.sync_all().map_err(|e| e.to_string())?;

        fs::remove_file(&safe_vault_file).map_err(|e| e.to_string())?;
        Ok(meta)
    }

    /// Окончательное поблочное затирание и удаление контейнера карантина.
    pub fn purge_file(&self, vault_file: &Path) -> Result<(), String> {
        if !vault_file.exists() {
            return Ok(());
        }
        let safe_vault_file = self.resolve_vault_file(vault_file)?;
        let meta = fs::metadata(&safe_vault_file).map_err(|e| e.to_string())?;
        let mut remaining = meta.len();
        let zero_chunk = [0u8; 64 * 1024];

        if let Ok(mut f) = OpenOptions::new().write(true).open(&safe_vault_file) {
            while remaining > 0 {
                let to_write = (remaining as usize).min(zero_chunk.len());
                if f.write_all(&zero_chunk[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write as u64;
            }
            let _ = f.sync_all();
        }
        fs::remove_file(&safe_vault_file).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Фоновая очистка контейнеров карантина старше max_age_days суток (без фиктивного ключа).
    pub fn purge_expired_in_dir(vault_dir: &Path, max_age_days: u64) -> Result<Vec<String>, String> {
        if max_age_days == 0 || max_age_days > MAX_QUARANTINE_AGE_DAYS {
            return Err("Срок автоочистки карантина должен быть от 1 до 3650 дней".into());
        }
        if !vault_dir.exists() {
            return Ok(Vec::new());
        }
        ensure_not_symlink(vault_dir)?;

        let canonical_vault = fs::canonicalize(vault_dir).map_err(|e| e.to_string())?;
        let max_age = std::time::Duration::from_secs(max_age_days.saturating_mul(86_400));
        let now = SystemTime::now();
        let mut purged_files = Vec::new();
        let zero_chunk = [0u8; 64 * 1024];

        let entries = fs::read_dir(&canonical_vault).map_err(|e| e.to_string())?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("isq") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let timestamp = meta.modified().or_else(|_| meta.created());
            if let Ok(ts) = timestamp {
                if let Ok(age) = now.duration_since(ts) {
                    if age >= max_age {
                        let mut remaining = meta.len();
                        if let Ok(mut f) = OpenOptions::new().write(true).open(&path) {
                            while remaining > 0 {
                                let to_write = (remaining as usize).min(zero_chunk.len());
                                if f.write_all(&zero_chunk[..to_write]).is_err() {
                                    break;
                                }
                                remaining -= to_write as u64;
                            }
                            let _ = f.sync_all();
                        }
                        if fs::remove_file(&path).is_ok() {
                            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                                purged_files.push(name.to_string());
                            }
                        }
                    }
                }
            }
        }
        Ok(purged_files)
    }

    /// Фоновая очистка контейнеров карантина старше max_age_days суток.
    pub fn purge_expired(&self, max_age_days: u64) -> Result<Vec<String>, String> {
        Self::purge_expired_in_dir(&self.vault_dir, max_age_days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "isisec_qtest_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn test_roundtrip_unique_nonce_and_authenticated_metadata() {
        let dir = test_temp_dir("roundtrip");
        let key_path = dir.join("vault").join("master.key.dpapi");
        let master_key = load_or_create_master_key(&key_path).unwrap();
        let vault = QuarantineVault::new(dir.join("vault"), master_key).unwrap();

        let src_a = dir.join("payload_a.bin");
        let src_b = dir.join("payload_b.bin");
        let sample = b"SUSPICIOUS_BINARY_CONTENT_FOR_ISOLATION_TEST_0123456789";
        fs::write(&src_a, sample).unwrap();
        fs::write(&src_b, sample).unwrap();

        let entry_a = vault.isolate_file(&src_a).unwrap();
        let entry_b = vault.isolate_file(&src_b).unwrap();
        assert!(!src_a.exists());
        assert!(!src_b.exists());

        let blob_a = fs::read(&entry_a.vault_file).unwrap();
        let blob_b = fs::read(&entry_b.vault_file).unwrap();
        assert_eq!(&blob_a[..4], QUARANTINE_MAGIC_V2);
        assert_ne!(&blob_a[4..16], &blob_b[4..16], "96-bit nonce must be unique per file");
        assert!(
            !blob_a.windows(sample.len()).any(|w| w == sample),
            "Plaintext must not appear in sealed container"
        );

        let restored = vault.restore_file(&entry_a.vault_file, &src_a).unwrap();
        assert_eq!(restored.original_path, src_a.to_string_lossy());
        assert_eq!(restored.sha256, entry_a.metadata.sha256);
        assert_eq!(fs::read(&src_a).unwrap(), sample);
        assert!(!entry_a.vault_file.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tamper_detection_ciphertext_metadata_and_nonce_fail() {
        let dir = test_temp_dir("tamper");
        let key = load_or_create_master_key(&dir.join("vault").join("master.key.dpapi")).unwrap();
        let vault = QuarantineVault::new(dir.join("vault"), key).unwrap();

        let src = dir.join("target.bin");
        fs::write(&src, b"authenticated payload data").unwrap();
        let entry = vault.isolate_file(&src).unwrap();

        let original_blob = fs::read(&entry.vault_file).unwrap();
        let meta_len = u32::from_le_bytes(original_blob[16..20].try_into().unwrap()) as usize;
        let meta_end = 20 + meta_len;

        // 1. Flip 1 byte in ciphertext / GCM tag -> must fail without restoring
        let mut flipped_ct = original_blob.clone();
        let last_idx = flipped_ct.len() - 1;
        flipped_ct[last_idx] ^= 0x01;
        fs::write(&entry.vault_file, &flipped_ct).unwrap();
        assert!(vault.restore_file(&entry.vault_file, &src).is_err());
        assert!(!src.exists());

        // 2. Flip 1 byte inside authenticated JSON metadata (sha256 hex char) -> AAD verification must fail
        let mut flipped_meta = original_blob.clone();
        let meta_str = std::str::from_utf8(&flipped_meta[20..meta_end]).unwrap().to_string();
        let sha_pos = 20 + meta_str.find("\"sha256\":\"").unwrap() + 10;
        flipped_meta[sha_pos] = if flipped_meta[sha_pos] == b'a' { b'b' } else { b'a' };
        fs::write(&entry.vault_file, &flipped_meta).unwrap();
        assert!(vault.restore_file(&entry.vault_file, &src).is_err());
        assert!(!src.exists());

        // 3. Flip 1 byte in 96-bit nonce -> must fail
        let mut flipped_nonce = original_blob;
        flipped_nonce[5] ^= 0x80;
        fs::write(&entry.vault_file, &flipped_nonce).unwrap();
        assert!(vault.restore_file(&entry.vault_file, &src).is_err());
        assert!(!src.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_key_loss_fails_cleanly_without_partial_output() {
        let dir = test_temp_dir("keyloss");
        let vault_dir = dir.join("vault");
        let key_path = vault_dir.join("master.key.dpapi");

        let key1 = load_or_create_master_key(&key_path).unwrap();
        let vault1 = QuarantineVault::new(vault_dir.clone(), key1).unwrap();

        let src = dir.join("secret_malware_sample.exe");
        fs::write(&src, b"MZ_TEST_KEY_LOSS_BEHAVIOR").unwrap();
        let entry = vault1.isolate_file(&src).unwrap();
        drop(vault1);

        // Simulate key loss: delete DPAPI sealed key blob and generate a new random key
        fs::remove_file(&key_path).unwrap();
        let key2 = load_or_create_master_key(&key_path).unwrap();
        let vault2 = QuarantineVault::new(vault_dir, key2).unwrap();

        let err = vault2.restore_file(&entry.vault_file, &src).unwrap_err();
        assert!(!err.is_empty());
        assert!(!src.exists(), "Failed restore on key loss must not write partial file");
        assert!(entry.vault_file.exists(), "Container should remain preserved on failed decrypt");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_protected_system_paths_and_overwrite_refused() {
        assert!(validate_safe_restore_path(Path::new(r"C:\Windows\System32\evil.dll")).is_err());
        assert!(validate_safe_restore_path(Path::new(r"C:\Program Files\isiSec\x.exe")).is_err());
        assert!(validate_safe_restore_path(Path::new(r"\\attacker\share\evil.dll")).is_err());
        assert!(validate_safe_restore_path(Path::new(r"C:\Users\alice\..\Windows\x.dll")).is_err());
        assert!(validate_safe_restore_path(Path::new("/etc/passwd")).is_err());
        assert!(validate_safe_restore_path(Path::new("/usr/bin/sudo")).is_err());
    }

    #[test]
    fn test_validate_safe_quarantine_source_security_boundaries() {
        let dir = test_temp_dir("src_validation");
        let vault_dir = dir.join("quarantine");
        let db_dir = dir.join("data");
        let db_path = db_dir.join("isisec.db");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::create_dir_all(&db_dir).unwrap();

        let valid_file = dir.join("eicar_sample.txt");
        fs::write(
            &valid_file,
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        )
        .unwrap();
        let validated = validate_safe_quarantine_source(&valid_file, &vault_dir, &db_path).unwrap();
        assert_eq!(validated, valid_file);

        // Запрещён карантин файла из самого хранилища карантина или папки SQLite БД
        let vault_inner = vault_dir.join("abc.isq");
        fs::write(&vault_inner, b"vault-data").unwrap();
        assert!(validate_safe_quarantine_source(&vault_inner, &vault_dir, &db_path).is_err());

        let db_inner = db_dir.join("isisec.db");
        fs::write(&db_inner, b"sqlite-data").unwrap();
        assert!(validate_safe_quarantine_source(&db_inner, &vault_dir, &db_path).is_err());

        // Директории, отсутствующие файлы и защищённые пути запрещены
        assert!(validate_safe_quarantine_source(&dir, &vault_dir, &db_path).is_err());
        assert!(validate_safe_quarantine_source(&dir.join("missing.bin"), &vault_dir, &db_path).is_err());
        assert!(validate_safe_quarantine_source(Path::new(r"C:\Windows\System32\cmd.exe"), &vault_dir, &db_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
