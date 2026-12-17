pub mod mock_server;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use isisec_engine::sha256_db::{Sha256Database, ThreatHashEntry};
use isisec_engine::yara_engine::{YaraEngine, YaraRule};
use serde::{Deserialize, Serialize};
use url::Url;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPublicKey {
    pub key_id: String,
    pub public_key_bytes: [u8; 32],
}

/// Набор доверенных открытых ключей Ed25519 с поддержкой ротации (primary + secondary).
/// Наличие двух слотов позволяет бесшовно вводить новый ключ до отзыва старого.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeySet {
    pub primary: TrustedPublicKey,
    pub secondary: Option<TrustedPublicKey>,
}

impl TrustedKeySet {
    pub fn with_primary(key_id: impl Into<String>, public_key_bytes: [u8; 32]) -> Self {
        Self {
            primary: TrustedPublicKey {
                key_id: key_id.into(),
                public_key_bytes,
            },
            secondary: None,
        }
    }

    pub fn with_rotation(primary: TrustedPublicKey, secondary: TrustedPublicKey) -> Self {
        Self {
            primary,
            secondary: Some(secondary),
        }
    }

    /// Дефолтные открытые ключи релизного канала обновлений (без закрытых ключей).
    pub fn default_release_keys() -> Self {
        // Ключи соответствуют фиксированным публичным идентификаторам релизного канала исиSec.
        Self {
            primary: TrustedPublicKey {
                key_id: "isisec-root-2026-k1".into(),
                public_key_bytes: [
                    0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d,
                    0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d, 0x73,
                    0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6,
                    0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
                ],
            },
            secondary: Some(TrustedPublicKey {
                key_id: "isisec-root-2027-k2".into(),
                public_key_bytes: [
                    0x8a, 0x88, 0xe3, 0xdd, 0x74, 0x09, 0xf1, 0x95,
                    0xfd, 0x52, 0xdb, 0x2d, 0x3c, 0xba, 0x5d, 0x72,
                    0xca, 0x67, 0x09, 0xbf, 0x1d, 0x94, 0x12, 0x1b,
                    0xf3, 0x74, 0x88, 0x01, 0xb4, 0x0f, 0x6f, 0x5c,
                ],
            }),
        }
    }

    /// Проверяет Ed25519 подпись в строгом режиме (`verify_strict`) по primary или secondary ключу.
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature_hex: &str,
        requested_key_id: Option<&str>,
    ) -> Result<String, UpdateError> {
        let sig_raw = hex_decode_64(signature_hex.trim())
            .ok_or_else(|| UpdateError::SignatureInvalid("Некорректный hex-формат Ed25519 подписи".into()))?;
        let signature = Signature::from_bytes(&sig_raw);

        let mut candidates: Vec<&TrustedPublicKey> = Vec::with_capacity(2);
        if let Some(kid) = requested_key_id.map(str::trim).filter(|s| !s.is_empty()) {
            if self.primary.key_id == kid {
                candidates.push(&self.primary);
            }
            if let Some(sec) = &self.secondary {
                if sec.key_id == kid {
                    candidates.push(sec);
                }
            }
            if candidates.is_empty() {
                return Err(UpdateError::SignatureInvalid(format!(
                    "Идентификатор ключа '{}' отсутствует в списке доверенных ключей (primary/secondary)",
                    kid
                )));
            }
        } else {
            candidates.push(&self.primary);
            if let Some(sec) = &self.secondary {
                candidates.push(sec);
            }
        }

        for candidate in candidates {
            let verifying_key = VerifyingKey::from_bytes(&candidate.public_key_bytes)
                .map_err(|e| UpdateError::SignatureInvalid(format!("Некорректный открытый ключ '{}': {}", candidate.key_id, e)))?;
            if verifying_key.verify_strict(message, &signature).is_ok() {
                return Ok(candidate.key_id.clone());
            }
        }

        Err(UpdateError::SignatureInvalid(
            "Цифровая подпись Ed25519 не прошла проверку ни одним доверенным ключом".into(),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub sequence: u64,
    pub sha256_bundle_hex: String,
    pub signature_hex: String,
    #[serde(default)]
    pub key_id: Option<String>,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureBundle {
    pub version: String,
    pub sequence: u64,
    pub sha256_entries: Vec<ThreatHashEntry>,
    #[serde(default)]
    pub yara_rules: Vec<YaraRule>,
    #[serde(default)]
    pub yara_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveBundleMeta {
    pub version: String,
    pub sequence: u64,
    pub sha256_bundle_hex: String,
    pub signatures_count: usize,
    pub yara_rules_count: usize,
    pub key_id: String,
}

#[derive(Debug, Clone)]
pub struct UpdateClientConfig {
    pub manifest_url: String,
    pub trusted_keys: TrustedKeySet,
    /// Разрешает http:// ТОЛЬКО для localhost/127.0.0.1 в автоматических тестах.
    /// В продакшене всегда false — разрешён исключительно HTTPS.
    pub allow_http_loopback: bool,
    pub request_timeout: Duration,
    pub max_manifest_bytes: usize,
    pub max_bundle_bytes: usize,
}

impl UpdateClientConfig {
    pub fn https_production(manifest_url: String, trusted_keys: TrustedKeySet) -> Self {
        Self {
            manifest_url,
            trusted_keys,
            allow_http_loopback: false,
            request_timeout: DEFAULT_HTTP_TIMEOUT,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        }
    }

    pub fn for_local_test(manifest_url: String, trusted_keys: TrustedKeySet) -> Self {
        Self {
            manifest_url,
            trusted_keys,
            allow_http_loopback: true,
            request_timeout: Duration::from_secs(5),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        }
    }
}

#[derive(Debug)]
pub enum UpdateOutcome {
    Updated {
        sha256_db: Sha256Database,
        yara: YaraEngine,
        meta: ActiveBundleMeta,
        previous_preserved: bool,
    },
    UpToDate {
        meta: ActiveBundleMeta,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    InsecureTransport(String),
    NetworkError(String),
    SignatureInvalid(String),
    ChecksumMismatch(String),
    DowngradeRejected(String),
    InvalidBundle(String),
    StagingSwapError(String),
    RollbackUnavailable(String),
}

impl UpdateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InsecureTransport(_) => "INSECURE_TRANSPORT",
            Self::NetworkError(_) => "UPDATE_NETWORK_ERROR",
            Self::SignatureInvalid(_) => "SIGNATURE_INVALID",
            Self::ChecksumMismatch(_) => "CHECKSUM_MISMATCH",
            Self::DowngradeRejected(_) => "DOWNGRADE_REJECTED",
            Self::InvalidBundle(_) => "INVALID_RULES",
            Self::StagingSwapError(_) => "STAGING_SWAP_ERROR",
            Self::RollbackUnavailable(_) => "ROLLBACK_UNAVAILABLE",
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsecureTransport(m)
            | Self::NetworkError(m)
            | Self::SignatureInvalid(m)
            | Self::ChecksumMismatch(m)
            | Self::DowngradeRejected(m)
            | Self::InvalidBundle(m)
            | Self::StagingSwapError(m)
            | Self::RollbackUnavailable(m) => write!(f, "{}", m),
        }
    }
}

impl std::error::Error for UpdateError {}

/// Каноническое сообщение для подписи манифеста Ed25519.
/// Связывает монотонный номер версии `sequence`, строковую версию и SHA-256 пакета.
pub fn canonical_manifest_message(manifest: &UpdateManifest) -> Vec<u8> {
    format!(
        "isiSec-update-v1\n{}\n{}\n{}",
        manifest.sequence,
        manifest.version.trim(),
        manifest.sha256_bundle_hex.trim().to_ascii_lowercase()
    )
    .into_bytes()
}

/// Подписывает пакет обновлений и формирует готовый `UpdateManifest` (для сборочных скриптов и тестов).
pub fn sign_bundle_manifest(
    signing_key: &SigningKey,
    key_id: impl Into<String>,
    version: impl Into<String>,
    sequence: u64,
    bundle_bytes: &[u8],
    download_url: impl Into<String>,
) -> UpdateManifest {
    let sha256_bundle_hex = sha256_hex(bundle_bytes);
    let mut manifest = UpdateManifest {
        version: version.into(),
        sequence,
        sha256_bundle_hex,
        signature_hex: String::new(),
        key_id: Some(key_id.into()),
        download_url: download_url.into(),
    };
    let msg = canonical_manifest_message(&manifest);
    let sig = signing_key.sign(&msg);
    manifest.signature_hex = hex_encode(&sig.to_bytes());
    manifest
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let na = a.trim().to_ascii_lowercase();
    let nb = b.trim().to_ascii_lowercase();
    na.len() == nb.len() && na.as_bytes().ct_eq(nb.as_bytes()).into()
}

pub fn validate_update_url(raw: &str, allow_http_loopback: bool) -> Result<Url, UpdateError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| UpdateError::InsecureTransport(format!("Некорректный URL обновления: {}", e)))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UpdateError::InsecureTransport(
            "Учётные данные в URL обновления запрещены".into(),
        ));
    }
    let host = url.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(UpdateError::InsecureTransport("В URL обновления отсутствует хост".into()));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_http_loopback && is_loopback_host(host) => Ok(url),
        other => Err(UpdateError::InsecureTransport(format!(
            "Незащищённый транспорт '{}' запрещён (требуется HTTPS)",
            other
        ))),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn build_http_client(cfg: &UpdateClientConfig) -> Result<reqwest::blocking::Client, UpdateError> {
    reqwest::blocking::Client::builder()
        .timeout(cfg.request_timeout)
        .https_only(!cfg.allow_http_loopback)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| UpdateError::NetworkError(format!("Ошибка инициализации HTTP-клиента: {}", e)))
}

fn download_bounded_bytes(
    client: &reqwest::blocking::Client,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, UpdateError> {
    let resp = client
        .get(url.clone())
        .send()
        .map_err(|e| UpdateError::NetworkError(format!("Ошибка загрузки {}: {}", url, e)))?;
    if !resp.status().is_success() {
        return Err(UpdateError::NetworkError(format!(
            "Сервер обновлений вернул статус HTTP {} для {}",
            resp.status(),
            url
        )));
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(UpdateError::NetworkError(format!(
                "Размер ответа ({} байт) превышает лимит {} байт",
                cl, max_bytes
            )));
        }
    }

    let mut limited = resp.take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| UpdateError::NetworkError(format!("Ошибка чтения тела ответа: {}", e)))?;
    if buf.len() > max_bytes {
        return Err(UpdateError::NetworkError(format!(
            "Размер загруженного ответа превышает допустимый предел {} байт",
            max_bytes
        )));
    }
    Ok(buf)
}

/// Разбирает пакет сигнатур, компилирует Sha256Database и YaraEngine до подмены рабочих каталогов.
pub fn validate_and_compile_bundle(
    bundle_bytes: &[u8],
    expected_version: &str,
    expected_sequence: u64,
) -> Result<(SignatureBundle, Sha256Database, YaraEngine), UpdateError> {
    let bundle: SignatureBundle = serde_json::from_slice(bundle_bytes).map_err(|e| {
        UpdateError::InvalidBundle(format!("Ошибка синтаксиса пакета сигнатур JSON: {}", e))
    })?;

    if bundle.version.trim() != expected_version.trim() {
        return Err(UpdateError::InvalidBundle(format!(
            "Версия внутри пакета ('{}') не совпадает с манифестом ('{}')",
            bundle.version, expected_version
        )));
    }
    if bundle.sequence != expected_sequence {
        return Err(UpdateError::InvalidBundle(format!(
            "Номер последовательности внутри пакета ({}) не совпадает с манифестом ({})",
            bundle.sequence, expected_sequence
        )));
    }

    let sha256_db = Sha256Database::from_entries(bundle.version.clone(), bundle.sha256_entries.clone())
        .map_err(UpdateError::InvalidBundle)?;

    let yara = YaraEngine::compile_bundle(
        bundle.yara_rules.clone(),
        bundle.yara_source.as_deref(),
    )
    .map_err(UpdateError::InvalidBundle)?;

    Ok((bundle, sha256_db, yara))
}

/// Прогоняет скомпилированный движок YARA-X на контрольном корпусе безвредных файлов
/// (пустой файл, JSON, чистые скрипты PowerShell/BAT, легитимный PE64-заголовок) до публикации или в CI.
pub fn verify_no_false_positives_on_clean_corpus(yara: &YaraEngine) -> Result<(), UpdateError> {
    let mut benign_pe = vec![0u8; 256];
    benign_pe[0..8].copy_from_slice(&[0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
    benign_pe[0x3C..0x40].copy_from_slice(&(0x80u32.to_le_bytes()));
    let dos_msg = b"This program cannot be run in DOS mode\r\n$";
    benign_pe[0x4E..0x4E + dos_msg.len()].copy_from_slice(dos_msg);
    benign_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    benign_pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    benign_pe[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    benign_pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    benign_pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());

    let corpus: [(&str, &[u8]); 5] = [
        ("empty.txt", b""),
        ("config.json", br#"{"service":"isiSec","mode":"balanced"}"#),
        ("maintenance.ps1", b"powershell.exe -NoProfile -Command \"Get-ChildItem\""),
        ("readme.txt", b"Clean administrator release notes for Windows 11."),
        ("benign_app.exe", benign_pe.as_slice()),
    ];

    for (sample_name, bytes) in corpus {
        let hits = yara.scan_bytes(bytes);
        if !hits.is_empty() {
            let names: Vec<String> = hits.into_iter().map(|m| m.rule_name).collect();
            return Err(UpdateError::InvalidBundle(format!(
                "Ложное срабатывание правил YARA-X ({}) на чистом эталоне '{}'",
                names.join(", "),
                sample_name
            )));
        }
    }
    Ok(())
}

fn active_dir(db_root: &Path) -> PathBuf {
    db_root.join("active")
}

fn previous_dir(db_root: &Path) -> PathBuf {
    db_root.join("previous")
}

fn staging_root(db_root: &Path) -> PathBuf {
    db_root.join("staging")
}

/// Загружает текущий активный набор сигнатур с диска (если присутствует) и компилирует его.
pub fn load_active_bundle(
    db_root: &Path,
) -> Result<Option<(Sha256Database, YaraEngine, ActiveBundleMeta)>, UpdateError> {
    let act = active_dir(db_root);
    let meta_path = act.join("meta.json");
    let bundle_path = act.join("signatures.bundle.json");
    if !meta_path.exists() || !bundle_path.exists() {
        return Ok(None);
    }

    let meta_bytes = fs::read(&meta_path)
        .map_err(|e| UpdateError::InvalidBundle(format!("Ошибка чтения meta.json: {}", e)))?;
    let meta: ActiveBundleMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|e| UpdateError::InvalidBundle(format!("Некорректный meta.json: {}", e)))?;
    let bundle_bytes = fs::read(&bundle_path)
        .map_err(|e| UpdateError::InvalidBundle(format!("Ошибка чтения активного пакета: {}", e)))?;

    let actual_hex = sha256_hex(&bundle_bytes);
    if !constant_time_hex_eq(&actual_hex, &meta.sha256_bundle_hex) {
        return Err(UpdateError::ChecksumMismatch(
            "Контрольная сумма активного пакета на диске повреждена".into(),
        ));
    }

    let (_, sha256_db, yara) =
        validate_and_compile_bundle(&bundle_bytes, &meta.version, meta.sequence)?;
    Ok(Some((sha256_db, yara, meta)))
}

/// Выполняет полный цикл безопасного обновления:
/// HTTPS загрузка манифеста -> проверка Ed25519 (два ключа) -> проверка отката (sequence) ->
/// HTTPS загрузка бандла -> SHA-256 -> staging во временный каталог -> парсинг/компиляция DB и YARA ->
/// атомарная замена каталога active/ с сохранением previous/ для отката.
pub fn perform_signed_update(
    db_root: &Path,
    current_version: &str,
    current_sequence: u64,
    cfg: &UpdateClientConfig,
) -> Result<UpdateOutcome, UpdateError> {
    let manifest_url = validate_update_url(&cfg.manifest_url, cfg.allow_http_loopback)?;
    let client = build_http_client(cfg)?;

    let manifest_bytes = download_bounded_bytes(&client, &manifest_url, cfg.max_manifest_bytes)?;
    let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        UpdateError::InvalidBundle(format!("Ошибка разбора JSON манифеста обновлений: {}", e))
    })?;

    let bundle_url = validate_update_url(&manifest.download_url, cfg.allow_http_loopback)?;
    if manifest.version.trim().is_empty() || manifest.sequence == 0 {
        return Err(UpdateError::InvalidBundle(
            "В манифесте отсутствуют обязательные поля version или sequence".into(),
        ));
    }
    if manifest.sha256_bundle_hex.trim().len() != 64
        || !manifest
            .sha256_bundle_hex
            .trim()
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err(UpdateError::InvalidBundle(
            "Некорректный SHA-256 дайджест пакета в манифесте".into(),
        ));
    }

    // 1. Криптографическая проверка подписи Ed25519 ДО любых решений об обновлении/последовательности
    let signing_msg = canonical_manifest_message(&manifest);
    let verified_key_id = cfg.trusted_keys.verify_strict(
        &signing_msg,
        &manifest.signature_hex,
        manifest.key_id.as_deref(),
    )?;

    // 2. Защита от отката (downgrade protection) по монотонно возрастающему sequence
    if manifest.sequence < current_sequence {
        return Err(UpdateError::DowngradeRejected(format!(
            "Отклонён откат версии баз: получен sequence={} ({}) < текущего {} ({})",
            manifest.sequence, manifest.version, current_sequence, current_version
        )));
    }
    if manifest.sequence == current_sequence {
        if let Ok(Some((_, _, active_meta))) = load_active_bundle(db_root) {
            if constant_time_hex_eq(&active_meta.sha256_bundle_hex, &manifest.sha256_bundle_hex)
                && active_meta.version == manifest.version.trim()
            {
                return Ok(UpdateOutcome::UpToDate { meta: active_meta });
            }
        } else if manifest.version.trim() == current_version.trim() {
            return Ok(UpdateOutcome::UpToDate {
                meta: ActiveBundleMeta {
                    version: current_version.to_string(),
                    sequence: current_sequence,
                    sha256_bundle_hex: manifest.sha256_bundle_hex.to_ascii_lowercase(),
                    signatures_count: 0,
                    yara_rules_count: 0,
                    key_id: verified_key_id,
                },
            });
        }

        return Err(UpdateError::DowngradeRejected(format!(
            "Отклонена попытка подмены пакета без увеличения sequence ({} == {})",
            manifest.sequence, current_sequence
        )));
    }

    // 3. Загрузка пакета сигнатур по HTTPS и проверка SHA-256
    let bundle_bytes = download_bounded_bytes(&client, &bundle_url, cfg.max_bundle_bytes)?;
    let actual_bundle_sha = sha256_hex(&bundle_bytes);
    if !constant_time_hex_eq(&actual_bundle_sha, &manifest.sha256_bundle_hex) {
        return Err(UpdateError::ChecksumMismatch(format!(
            "Несовпадение SHA-256 загруженного пакета: ожидалось {}, получено {}",
            manifest.sha256_bundle_hex, actual_bundle_sha
        )));
    }

    apply_verified_bundle(
        db_root,
        &manifest,
        &bundle_bytes,
        &verified_key_id,
        current_sequence,
    )
}

/// Стадирует проверенный пакет во временную директорию, валидирует разбор DB + YARA,
/// затем атомарно переносит active/ -> previous/ и staging -> active/.
pub fn apply_verified_bundle(
    db_root: &Path,
    manifest: &UpdateManifest,
    bundle_bytes: &[u8],
    verified_key_id: &str,
    current_sequence: u64,
) -> Result<UpdateOutcome, UpdateError> {
    if manifest.sequence <= current_sequence {
        return Err(UpdateError::DowngradeRejected(format!(
            "Отклонён откат версии баз: sequence={} <= текущего {}",
            manifest.sequence, current_sequence
        )));
    }

    let st_root = staging_root(db_root);
    fs::create_dir_all(&st_root)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка создания staging: {}", e)))?;

    let stage_dir = st_root.join(format!("stage_{}", Uuid::new_v4()));
    fs::create_dir_all(&stage_dir)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка создания {}: {}", stage_dir.display(), e)))?;

    let cleanup_stage = |dir: &Path| {
        let _ = fs::remove_dir_all(dir);
    };

    // Временная запись во временный каталог до парсинга
    let staged_bundle_path = stage_dir.join("signatures.bundle.json");
    if let Err(e) = fs::write(&staged_bundle_path, bundle_bytes) {
        cleanup_stage(&stage_dir);
        return Err(UpdateError::StagingSwapError(format!(
            "Ошибка записи пакета в staging: {}",
            e
        )));
    }

    let staged_bytes = match fs::read(&staged_bundle_path) {
        Ok(b) => b,
        Err(e) => {
            cleanup_stage(&stage_dir);
            return Err(UpdateError::StagingSwapError(format!(
                "Ошибка чтения пакета из staging: {}",
                e
            )));
        }
    };

    // 4. Валидация и компиляция SHA-256 DB + YARA-правил строго ДО атомарной подмены
    let (bundle, sha256_db, yara) =
        match validate_and_compile_bundle(&staged_bytes, &manifest.version, manifest.sequence) {
            Ok(res) => res,
            Err(err) => {
                cleanup_stage(&stage_dir);
                return Err(err);
            }
        };

    let meta = ActiveBundleMeta {
        version: bundle.version.clone(),
        sequence: bundle.sequence,
        sha256_bundle_hex: manifest.sha256_bundle_hex.trim().to_ascii_lowercase(),
        signatures_count: sha256_db.len(),
        yara_rules_count: yara.len(),
        key_id: verified_key_id.to_string(),
    };

    if let Err(e) = write_staged_artifacts(&stage_dir, &bundle, &meta) {
        cleanup_stage(&stage_dir);
        return Err(e);
    }

    // 5. Атомарная смена каталогов с сохранением previous/ для отката
    let act = active_dir(db_root);
    let prev = previous_dir(db_root);
    let prev_old = db_root.join(format!("previous_old_{}", Uuid::new_v4()));

    if prev.exists() {
        if let Err(e) = fs::rename(&prev, &prev_old) {
            cleanup_stage(&stage_dir);
            return Err(UpdateError::StagingSwapError(format!(
                "Ошибка архивации предыдущего резерва: {}",
                e
            )));
        }
    }

    let mut moved_active_to_prev = false;
    if act.exists() {
        if let Err(e) = fs::rename(&act, &prev) {
            if prev_old.exists() {
                let _ = fs::rename(&prev_old, &prev);
            }
            cleanup_stage(&stage_dir);
            return Err(UpdateError::StagingSwapError(format!(
                "Ошибка переноса active -> previous для отката: {}",
                e
            )));
        }
        moved_active_to_prev = true;
    }

    if let Err(e) = fs::rename(&stage_dir, &act) {
        if moved_active_to_prev && prev.exists() {
            let _ = fs::rename(&prev, &act);
        }
        if prev_old.exists() && !prev.exists() {
            let _ = fs::rename(&prev_old, &prev);
        }
        cleanup_stage(&stage_dir);
        return Err(UpdateError::StagingSwapError(format!(
            "Ошибка атомарной активации нового каталога баз: {}",
            e
        )));
    }

    if prev_old.exists() {
        let _ = fs::remove_dir_all(&prev_old);
    }

    Ok(UpdateOutcome::Updated {
        sha256_db,
        yara,
        meta,
        previous_preserved: moved_active_to_prev,
    })
}

fn write_staged_artifacts(
    stage_dir: &Path,
    bundle: &SignatureBundle,
    meta: &ActiveBundleMeta,
) -> Result<(), UpdateError> {
    let meta_json = serde_json::to_vec_pretty(meta)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка сериализации meta.json: {}", e)))?;
    fs::write(stage_dir.join("meta.json"), meta_json)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка записи meta.json: {}", e)))?;

    let sha_json = serde_json::to_vec_pretty(&bundle.sha256_entries)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка сериализации sha256_db.json: {}", e)))?;
    fs::write(stage_dir.join("sha256_db.json"), sha_json)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка записи sha256_db.json: {}", e)))?;

    let yara_json = serde_json::to_vec_pretty(&bundle.yara_rules)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка сериализации yara_rules.json: {}", e)))?;
    fs::write(stage_dir.join("yara_rules.json"), yara_json)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка записи yara_rules.json: {}", e)))?;

    if let Some(src) = &bundle.yara_source {
        fs::write(stage_dir.join("rules.yar"), src.as_bytes())
            .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка записи rules.yar: {}", e)))?;
    }
    Ok(())
}

/// Выполняет откат к предыдущей сохранённой версии баз (previous/ -> active/).
pub fn rollback_to_previous(
    db_root: &Path,
) -> Result<(Sha256Database, YaraEngine, ActiveBundleMeta), UpdateError> {
    let act = active_dir(db_root);
    let prev = previous_dir(db_root);
    let prev_bundle_path = prev.join("signatures.bundle.json");
    let prev_meta_path = prev.join("meta.json");

    if !prev_bundle_path.exists() || !prev_meta_path.exists() {
        return Err(UpdateError::RollbackUnavailable(
            "Предыдущая версия баз для отката отсутствует".into(),
        ));
    }

    let meta_bytes = fs::read(&prev_meta_path)
        .map_err(|e| UpdateError::StagingSwapError(format!("Ошибка чтения previous/meta.json: {}", e)))?;
    let meta: ActiveBundleMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|e| UpdateError::InvalidBundle(format!("Некорректный previous/meta.json: {}", e)))?;
    let bundle_bytes = fs::read(&prev_bundle_path).map_err(|e| {
        UpdateError::StagingSwapError(format!("Ошибка чтения previous/signatures.bundle.json: {}", e))
    })?;

    // Валидируем и компилируем резервную копию ДО подмены
    let (_, sha256_db, yara) =
        validate_and_compile_bundle(&bundle_bytes, &meta.version, meta.sequence)?;

    let temp_swap = db_root.join(format!("rollback_tmp_{}", Uuid::new_v4()));
    let had_active = act.exists();
    if had_active {
        fs::rename(&act, &temp_swap).map_err(|e| {
            UpdateError::StagingSwapError(format!("Ошибка перемещения active при откате: {}", e))
        })?;
    }
    if let Err(e) = fs::rename(&prev, &act) {
        if had_active && temp_swap.exists() {
            let _ = fs::rename(&temp_swap, &act);
        }
        return Err(UpdateError::StagingSwapError(format!(
            "Ошибка восстановления previous -> active: {}",
            e
        )));
    }
    if had_active && temp_swap.exists() {
        let _ = fs::rename(&temp_swap, &prev);
    }

    Ok((sha256_db, yara, meta))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(out)
}
