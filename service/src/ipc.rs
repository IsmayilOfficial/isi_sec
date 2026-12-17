use crate::audio_alert;
use crate::autostart;
use crate::db::{
    FirewallRuleRecord, QuarantineRecord, ScanHistoryRecord, ScheduledScanRecord,
    SecurityDatabase, SecurityEventRecord,
};
use crate::fs_watcher::RealtimeFsWatcher;
use crate::quarantine::{self, QuarantineVault};
use crate::tamper::{self, TamperDecision};
use crate::telemetry;
use isisec_engine::heuristics::SensitivityLevel;
use isisec_engine::{FileScanResult, ScanConfig, ScannerEngine, ThreatVerdict};
use isisec_updater::{
    load_active_bundle, perform_signed_update, rollback_to_previous, TrustedKeySet,
    UpdateClientConfig, UpdateOutcome,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const NAMED_PIPE_PATH: &str = r"\\.\pipe\isiSecCoreIPC";
pub const MAX_IPC_MESSAGE_BYTES: usize = 1024 * 1024; // 1 MiB max framed payload
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const REQUEST_EXEC_TIMEOUT: Duration = Duration::from_secs(20);
pub const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 64;

/// SDDL ACL:
/// - SYSTEM (SY): Generic All (GA)
/// - Builtin Administrators (BA): Generic All (GA)
/// - Authenticated Users (AU): Generic Read + Generic Write (GRGW) only (no WRITE_DAC/WRITE_OWNER/CREATE_PIPE_INSTANCE)
pub const NAMED_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

const RESERVED_DOS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeTier {
    System,
    Administrator,
    AuthenticatedUser,
    Unprivileged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub pid: u32,
    pub tier: PrivilegeTier,
    pub is_system: bool,
    pub is_admin: bool,
    pub is_authenticated: bool,
}

impl CallerIdentity {
    pub fn system(pid: u32) -> Self {
        Self {
            pid,
            tier: PrivilegeTier::System,
            is_system: true,
            is_admin: true,
            is_authenticated: true,
        }
    }

    pub fn administrator(pid: u32) -> Self {
        Self {
            pid,
            tier: PrivilegeTier::Administrator,
            is_system: false,
            is_admin: true,
            is_authenticated: true,
        }
    }

    pub fn authenticated_user(pid: u32) -> Self {
        Self {
            pid,
            tier: PrivilegeTier::AuthenticatedUser,
            is_system: false,
            is_admin: false,
            is_authenticated: true,
        }
    }

    pub fn unprivileged(pid: u32) -> Self {
        Self {
            pid,
            tier: PrivilegeTier::Unprivileged,
            is_system: false,
            is_admin: false,
            is_authenticated: false,
        }
    }

    pub fn can_execute_privileged(&self) -> bool {
        matches!(self.tier, PrivilegeTier::System | PrivilegeTier::Administrator)
            || self.is_system
            || self.is_admin
    }

    pub fn can_execute_low_risk(&self) -> bool {
        self.can_execute_privileged()
            || matches!(self.tier, PrivilegeTier::AuthenticatedUser)
            || self.is_authenticated
    }

    pub fn actor_label(&self) -> String {
        let role = match self.tier {
            PrivilegeTier::System => "SYSTEM",
            PrivilegeTier::Administrator => "Administrator",
            PrivilegeTier::AuthenticatedUser => "AuthenticatedUser",
            PrivilegeTier::Unprivileged => "Unprivileged",
        };
        format!("{}(pid={})", role, self.pid)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params")]
pub enum IpcRequest {
    GetStatus,
    ScanPath {
        path: String,
    },
    StartScan {
        mode: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        user_roots: Option<Vec<String>>,
    },
    GetScanProgress {
        scan_id: String,
    },
    CancelScan {
        scan_id: String,
    },
    QuarantineFile {
        path: String,
        #[serde(default)]
        threat_name: Option<String>,
        #[serde(default)]
        detection_layer: Option<String>,
    },
    ListQuarantine,
    RestoreQuarantine {
        id: String,
        #[serde(default)]
        pin: Option<String>,
    },
    DeleteQuarantine {
        id: String,
    },
    UpdateSettings {
        sensitivity: String,
        dnd_mode: bool,
        cloud_opt_in: bool,
    },
    SetAutostart {
        enabled: bool,
        start_minimized: bool,
    },
    GetAutostart,
    SaveSchedule {
        schedule: ScheduledScanRecord,
    },
    GetSchedule,
    CloudCheckHash {
        sha256: String,
    },
    GetResourceMetrics,
    PlaySoundAlert {
        kind: String,
        wav_path: Option<String>,
    },
    SetAutoUpdate {
        enabled: bool,
    },
    CheckSignatureUpdates {
        current_version: String,
    },
    RollbackSignatureUpdate,
    GetNetworkActivity,
    SetQuarantineAutoPurge {
        enabled: bool,
        max_age_days: u32,
    },
    PurgeExpiredQuarantine {
        max_age_days: u32,
    },
    ManageTrustedCertificate {
        action: String,
        thumbprint_sha256: String,
        subject_cn: String,
        enabled: bool,
    },
    GetTrustedCertificates,
    ManageExclusion {
        action: String,
        kind: String,
        value: String,
        #[serde(default)]
        pin: Option<String>,
    },
    GetExclusions,
    ManageFirewallRule {
        action: String,
        id: String,
        name: String,
        direction: String,
        protocol: String,
        remote_host: String,
        port: u16,
        rule_action: String,
        enabled: bool,
        #[serde(default)]
        pin: Option<String>,
    },
    GetFirewallRules,
    GetTamperStatus,
    ConfigureTamperPin {
        #[serde(default)]
        current_pin: Option<String>,
        new_pin: String,
    },
    SetTamperEnabled {
        enabled: bool,
        #[serde(default)]
        pin: Option<String>,
    },
    VerifyTamperPin {
        pin: String,
    },
    SetShieldState {
        shield: String,
        enabled: bool,
        #[serde(default)]
        pin: Option<String>,
    },
    GetShieldStates,
    GetRealtimeAlerts,
    SyncWatchRoots {
        user_roots: Vec<String>,
    },
    DismissRealtimeAlert {
        id: String,
    },
    GetSystemEvents {
        #[serde(default)]
        limit: Option<usize>,
    },
}

impl IpcRequest {
    pub fn method_name(&self) -> &'static str {
        match self {
            Self::GetStatus => "GetStatus",
            Self::ScanPath { .. } => "ScanPath",
            Self::StartScan { .. } => "StartScan",
            Self::GetScanProgress { .. } => "GetScanProgress",
            Self::CancelScan { .. } => "CancelScan",
            Self::QuarantineFile { .. } => "QuarantineFile",
            Self::ListQuarantine => "ListQuarantine",
            Self::RestoreQuarantine { .. } => "RestoreQuarantine",
            Self::DeleteQuarantine { .. } => "DeleteQuarantine",
            Self::UpdateSettings { .. } => "UpdateSettings",
            Self::SetAutostart { .. } => "SetAutostart",
            Self::GetAutostart => "GetAutostart",
            Self::SaveSchedule { .. } => "SaveSchedule",
            Self::GetSchedule => "GetSchedule",
            Self::CloudCheckHash { .. } => "CloudCheckHash",
            Self::GetResourceMetrics => "GetResourceMetrics",
            Self::PlaySoundAlert { .. } => "PlaySoundAlert",
            Self::SetAutoUpdate { .. } => "SetAutoUpdate",
            Self::CheckSignatureUpdates { .. } => "CheckSignatureUpdates",
            Self::RollbackSignatureUpdate => "RollbackSignatureUpdate",
            Self::GetNetworkActivity => "GetNetworkActivity",
            Self::SetQuarantineAutoPurge { .. } => "SetQuarantineAutoPurge",
            Self::PurgeExpiredQuarantine { .. } => "PurgeExpiredQuarantine",
            Self::ManageTrustedCertificate { .. } => "ManageTrustedCertificate",
            Self::GetTrustedCertificates => "GetTrustedCertificates",
            Self::ManageExclusion { .. } => "ManageExclusion",
            Self::GetExclusions => "GetExclusions",
            Self::ManageFirewallRule { .. } => "ManageFirewallRule",
            Self::GetFirewallRules => "GetFirewallRules",
            Self::GetTamperStatus => "GetTamperStatus",
            Self::ConfigureTamperPin { .. } => "ConfigureTamperPin",
            Self::SetTamperEnabled { .. } => "SetTamperEnabled",
            Self::VerifyTamperPin { .. } => "VerifyTamperPin",
            Self::SetShieldState { .. } => "SetShieldState",
            Self::GetShieldStates => "GetShieldStates",
            Self::GetRealtimeAlerts => "GetRealtimeAlerts",
            Self::SyncWatchRoots { .. } => "SyncWatchRoots",
            Self::DismissRealtimeAlert { .. } => "DismissRealtimeAlert",
            Self::GetSystemEvents { .. } => "GetSystemEvents",
        }
    }

    /// Low-risk read/telemetry/scan commands allowed for Authenticated Users via SDDL GRGW.
    /// Privileged mutations (quarantine restore/delete/purge, exclusions, firewall rules, shields,
    /// tamper protection config, certs, service settings, schedules, autostart, updates) strictly
    /// require SYSTEM or Administrators.
    pub fn requires_privileged_caller(&self) -> bool {
        !matches!(
            self,
            Self::GetStatus
                | Self::ListQuarantine
                | Self::GetAutostart
                | Self::GetSchedule
                | Self::GetResourceMetrics
                | Self::GetNetworkActivity
                | Self::GetTrustedCertificates
                | Self::GetExclusions
                | Self::GetFirewallRules
                | Self::GetTamperStatus
                | Self::GetShieldStates
                | Self::GetRealtimeAlerts
                | Self::SyncWatchRoots { .. }
                | Self::DismissRealtimeAlert { .. }
                | Self::GetSystemEvents { .. }
                | Self::PlaySoundAlert { .. }
                | Self::ScanPath { .. }
                | Self::StartScan { .. }
                | Self::GetScanProgress { .. }
                | Self::CancelScan { .. }
                | Self::CloudCheckHash { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcErrorDetail {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub payload: serde_json::Value,
    pub error: Option<String>,
    pub error_detail: Option<IpcErrorDetail>,
}

impl IpcResponse {
    pub fn ok(payload: serde_json::Value) -> Self {
        Self {
            ok: true,
            payload,
            error: None,
            error_detail: None,
        }
    }

    pub fn err(
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        let code_str = code.into();
        let msg_str = message.into();
        Self {
            ok: false,
            payload: serde_json::Value::Null,
            error: Some(msg_str.clone()),
            error_detail: Some(IpcErrorDetail {
                code: code_str,
                message: msg_str,
                retryable,
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServicePaths {
    pub db_path: PathBuf,
    pub db_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub master_key_path: PathBuf,
    pub log_dir: PathBuf,
    pub quick_scan_roots: Vec<PathBuf>,
    pub full_scan_roots: Vec<PathBuf>,
}

impl ServicePaths {
    pub fn windows_default() -> Self {
        Self {
            db_path: PathBuf::from(r"C:\ProgramData\isiSec\data\isisec.db"),
            db_dir: PathBuf::from(r"C:\ProgramData\isiSec\Databases"),
            vault_dir: PathBuf::from(r"C:\ProgramData\isiSec\Quarantine"),
            master_key_path: PathBuf::from(r"C:\ProgramData\isiSec\Quarantine\master.key.dpapi"),
            log_dir: PathBuf::from(r"C:\ProgramData\isiSec\logs"),
            // Empty sentinel triggers dynamic logged-in user folder resolution (Downloads, Desktop, Temp, Startup)
            quick_scan_roots: Vec::new(),
            full_scan_roots: Vec::new(),
        }
    }

    pub fn in_base_dir(base: &Path) -> Self {
        let data_dir = base.join("data");
        let db_dir = base.join("databases");
        let vault_dir = base.join("quarantine");
        let quick_dir = base.join("quick_scan_target");
        let _ = std::fs::create_dir_all(&data_dir);
        let _ = std::fs::create_dir_all(&db_dir);
        let _ = std::fs::create_dir_all(&vault_dir);
        let _ = std::fs::create_dir_all(&quick_dir);
        Self {
            db_path: data_dir.join("isisec.db"),
            db_dir,
            master_key_path: vault_dir.join("master.key.dpapi"),
            vault_dir,
            log_dir: base.join("logs"),
            quick_scan_roots: vec![quick_dir.clone()],
            full_scan_roots: vec![quick_dir],
        }
    }

    pub fn with_quick_scan_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.quick_scan_roots = roots;
        self
    }

    pub fn with_full_scan_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.full_scan_roots = roots;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryScanSummary {
    pub directory: String,
    pub files_checked: u64,
    pub threats_found: u64,
}

pub struct ScanJobSnapshot {
    pub status: String,
    pub finished_at: Option<String>,
    pub duration_secs: Option<u64>,
    pub discovery_complete: bool,
    pub total_files: u64,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub current_file: String,
    pub threat_findings: Vec<FileScanResult>,
    pub clean_findings: Vec<FileScanResult>,
    pub results_omitted: u64,
    pub directory_map: HashMap<String, (u64, u64)>,
    pub error: Option<String>,
}

pub struct ScanJobState {
    pub scan_id: String,
    pub mode: String,
    pub target_label: String,
    pub target_roots: Vec<String>,
    pub cancel_flag: Arc<AtomicBool>,
    pub started_instant: Instant,
    pub started_at: String,
    pub inner: Mutex<ScanJobSnapshot>,
}

pub struct ServiceState {
    pub paths: ServicePaths,
    pub engine: Arc<ScannerEngine>,
    pub config: Arc<Mutex<ScanConfig>>,
    pub sampler: Mutex<telemetry::ResourceSampler>,
    pub db: Arc<Mutex<SecurityDatabase>>,
    pub vault: QuarantineVault,
    pub realtime_watcher: Option<RealtimeFsWatcher>,
    pub update_config: Option<UpdateClientConfig>,
    pub started_at: Instant,
    pub request_timeout: Duration,
    pub clock_offset_secs: AtomicI64,
    pub scan_jobs: Mutex<HashMap<String, Arc<ScanJobState>>>,
}

impl ServiceState {
    pub fn initialize(paths: ServicePaths) -> Result<Self, String> {
        let _ = std::fs::create_dir_all(&paths.db_dir);
        let db = SecurityDatabase::open(&paths.db_path)
            .map_err(|e| format!("Ошибка инициализации SQLite базы службы: {}", e))?;
        db.ensure_tamper_record(tamper::generate_install_salt)
            .map_err(|e| format!("Ошибка инициализации соли защиты от изменений: {}", e))?;

        let master_key = quarantine::load_or_create_master_key(&paths.master_key_path)?;
        let vault = QuarantineVault::new(paths.vault_dir.clone(), master_key)
            .map_err(|e| format!("Ошибка инициализации хранилища карантина: {}", e))?;

        let mut config = ScanConfig::default();
        if let Ok(Some(sens)) = db.get_setting("sensitivity") {
            config.sensitivity = parse_sensitivity(&sens);
        }
        if let Ok(Some(cloud)) = db.get_setting("cloud_opt_in") {
            config.cloud_hash_opt_in = cloud == "true";
        }
        if let Ok(exclusions) = db.list_exclusions() {
            config.exclusions = exclusions.into_iter().map(|e| e.value).collect();
        }
        let initial_realtime_enabled = db
            .get_setting("shield_realtime_fs_guard")
            .ok()
            .flatten()
            .map_or(true, |v| v == "true");

        let engine = Arc::new(match load_active_bundle(&paths.db_dir) {
            Ok(Some((sha256_db, yara, meta))) => {
                let _ = db.set_setting("signature_version", &meta.version);
                let _ = db.set_setting("signature_sequence", &meta.sequence.to_string());
                ScannerEngine::with_snapshot(sha256_db, yara, meta.sequence)
            }
            _ => ScannerEngine::new(),
        });

        let update_config = std::env::var("ISISEC_UPDATE_MANIFEST_URL")
            .ok()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .map(|url| {
                UpdateClientConfig::https_production(url, TrustedKeySet::default_release_keys())
            });

        let sampler = telemetry::ResourceSampler::new();
        let config_arc = Arc::new(Mutex::new(config));
        let db_arc = Arc::new(Mutex::new(db));

        let mut ignored_prefixes = vec![
            paths.vault_dir.clone(),
            paths.db_dir.clone(),
            paths.log_dir.clone(),
        ];
        if let Some(data_parent) = paths.db_path.parent() {
            ignored_prefixes.push(data_parent.to_path_buf());
        }
        let initial_watch_roots = resolve_quick_scan_roots(&paths, None);
        let realtime_watcher = match RealtimeFsWatcher::start(
            Arc::clone(&engine),
            Arc::clone(&config_arc),
            Some(Arc::clone(&db_arc)),
            ignored_prefixes,
            initial_watch_roots,
            initial_realtime_enabled,
        ) {
            Ok(w) => Some(w),
            Err(err) => {
                tracing::warn!(error = %err, "Файловый экран в реальном времени не запущен");
                None
            }
        };

        Ok(Self {
            paths,
            engine,
            config: config_arc,
            sampler: Mutex::new(sampler),
            db: db_arc,
            vault,
            realtime_watcher,
            update_config,
            started_at: Instant::now(),
            request_timeout: REQUEST_EXEC_TIMEOUT,
            clock_offset_secs: AtomicI64::new(0),
            scan_jobs: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn with_update_config(mut self, update_config: UpdateClientConfig) -> Self {
        self.update_config = Some(update_config);
        self
    }

    pub fn now_unix_secs(&self) -> i64 {
        let real = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        real.saturating_add(self.clock_offset_secs.load(Ordering::Relaxed))
    }

    pub fn advance_clock_for_test(&self, delta_secs: i64) {
        self.clock_offset_secs.fetch_add(delta_secs, Ordering::Relaxed);
    }
}

fn dedup_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    paths.retain(|p| {
        let norm = p.to_string_lossy().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        seen.insert(norm)
    });
}

/// Строит стандартный набор папок Быстрой проверки (Downloads, Desktop, Temp, Startup) для профиля пользователя.
pub fn quick_scan_roots_for_user_profile(
    user_profile: &Path,
    user_temp: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots = vec![
        user_profile.join("Downloads"),
        user_profile.join("Desktop"),
        user_temp
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local").join("Temp")),
        user_profile
            .join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup"),
    ];
    dedup_paths(&mut roots);
    roots
}

fn is_non_interactive_profile_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "public"
            | "default"
            | "default user"
            | "all users"
            | "systemprofile"
            | "localservice"
            | "networkservice"
    )
}

pub fn resolve_quick_scan_roots(
    paths: &ServicePaths,
    validated_user_roots: Option<Vec<PathBuf>>,
) -> Vec<PathBuf> {
    if let Some(mut supplied) = validated_user_roots {
        dedup_paths(&mut supplied);
        if !supplied.is_empty() {
            return supplied;
        }
    }

    if !paths.quick_scan_roots.is_empty() {
        let mut configured = paths.quick_scan_roots.clone();
        dedup_paths(&mut configured);
        return configured;
    }

    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            let profile_str = profile.to_string_lossy().to_ascii_lowercase();
            let is_system_profile = profile_str.contains("systemprofile")
                || profile_str.contains("networkservice")
                || profile_str.contains("localservice");
            if !is_system_profile {
                let temp_env = std::env::var_os("TEMP")
                    .or_else(|| std::env::var_os("TMP"))
                    .map(PathBuf::from);
                roots.extend(quick_scan_roots_for_user_profile(&profile, temp_env.as_deref()));
            }
        }

        if roots.is_empty() {
            let users_root = Path::new(r"C:\Users");
            if let Ok(entries) = std::fs::read_dir(users_root) {
                for entry in entries.flatten() {
                    let candidate = entry.path();
                    if !candidate.is_dir() {
                        continue;
                    }
                    let Some(name) = candidate.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if is_non_interactive_profile_name(name) {
                        continue;
                    }
                    roots.extend(quick_scan_roots_for_user_profile(&candidate, None));
                }
            }
        }

        if roots.is_empty() {
            roots.push(std::env::temp_dir());
        }
    }

    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        if let Some(ref home_dir) = home {
            roots.extend(quick_scan_roots_for_user_profile(
                home_dir,
                Some(&std::env::temp_dir()),
            ));
        } else {
            roots.push(std::env::temp_dir());
        }
    }

    dedup_paths(&mut roots);
    roots
}

fn resolve_full_scan_roots(paths: &ServicePaths) -> Vec<PathBuf> {
    if !paths.full_scan_roots.is_empty() {
        let mut configured = paths.full_scan_roots.clone();
        dedup_paths(&mut configured);
        return configured;
    }

    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in 'C'..='Z' {
            let drive = PathBuf::from(format!("{}:\\", letter));
            if drive.exists() {
                drives.push(drive);
            }
        }
        if !drives.is_empty() {
            return drives;
        }
        vec![PathBuf::from(r"C:\")]
    }

    #[cfg(not(windows))]
    {
        resolve_quick_scan_roots(paths, None)
    }
}

fn now_utc_unix_string() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{}", secs)
}

fn record_audit_event(
    db: &SecurityDatabase,
    ts_str: &str,
    now_unix: i64,
    category: &str,
    severity: &str,
    title: &str,
    target: &str,
    actor: &str,
    outcome: &str,
    target_section: &str,
) {
    let event = SecurityEventRecord {
        id: format!("srv-{}", Uuid::new_v4()),
        timestamp: ts_str.to_string(),
        category: category.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        target: target.to_string(),
        process_name: actor.to_string(),
        outcome: outcome.to_string(),
        target_section: target_section.to_string(),
        created_unix: now_unix,
    };
    let _ = db.insert_security_event(&event);
    let _ = db.log_action(ts_str, category, actor, &format!("{} ({})", title, target));
}

fn enforce_tamper_pin(
    db: &SecurityDatabase,
    submitted_pin: Option<&str>,
    require_when_enabled_only: bool,
    now_unix: i64,
    ts_str: &str,
    action_desc: &str,
    target: &str,
    actor: &str,
    target_section: &str,
) -> Option<IpcResponse> {
    let decision = tamper::verify_submitted_pin(
        db,
        submitted_pin,
        require_when_enabled_only,
        now_unix,
        ts_str,
        action_desc,
        target,
        actor,
        target_section,
    );
    match decision {
        TamperDecision::Allowed | TamperDecision::NotEnabled => None,
        TamperDecision::Denied {
            code,
            message,
            retryable,
            lockout_remaining_secs,
            failed_attempts,
        } => Some(IpcResponse {
            ok: false,
            payload: serde_json::json!({
                "lockout_remaining_secs": lockout_remaining_secs,
                "failed_attempts": failed_attempts,
            }),
            error: Some(message.clone()),
            error_detail: Some(IpcErrorDetail {
                code,
                message,
                retryable,
            }),
        }),
    }
}

fn shield_label(shield: &str) -> Option<(&'static str, &'static str)> {
    match shield {
        "realtime_fs_guard" => Some(("Файловый экран в реальном времени", "realtime")),
        "behavioral_monitor" => Some(("Поведенческий монитор и откат", "realtime")),
        "ransomware_folder_shield" => Some(("Защита папок от вымогателей", "realtime")),
        "web_extension_shield" => Some(("Веб-фильтр для браузера", "web")),
        "self_protection_locked" => Some(("Самозащита службы DACL", "settings")),
        _ => None,
    }
}

fn parse_sensitivity(value: &str) -> SensitivityLevel {
    match value {
        "basic" => SensitivityLevel::Basic,
        "strict" => SensitivityLevel::Strict,
        _ => SensitivityLevel::Balanced,
    }
}

fn is_valid_id(id: &str) -> bool {
    (3..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    let trimmed = hex.trim();
    trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

fn validate_local_path_str(raw: &str, max_len: usize, allow_quick: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err("Недопустимая длина пути".into());
    }
    if allow_quick && trimmed == "quick" {
        return Ok("quick".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Путь содержит управляющие символы".into());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Сетевые UNC-пути и пути устройств запрещены".into());
    }
    if trimmed.contains("..") {
        return Err("Переходы '..' в пути запрещены".into());
    }
    if let Some(name) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) {
        let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
        if RESERVED_DOS_NAMES.contains(&stem.as_str()) {
            return Err("Запрещённое системное имя устройства".into());
        }
    }
    Ok(trimmed.to_string())
}

fn sanitize_quarantine_label(
    raw: Option<&str>,
    max_chars: usize,
    fallback: &str,
) -> Result<String, String> {
    let Some(s) = raw else {
        return Ok(fallback.to_string());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(fallback.to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Поле метаданных карантина содержит управляющие символы".into());
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!(
            "Превышена максимальная длина поля ({} символов)",
            max_chars
        ));
    }
    Ok(trimmed.to_string())
}

fn is_valid_hhmm(value: &str) -> bool {
    let Some((h, m)) = value.split_once(':') else {
        return false;
    };
    h.len() == 2
        && m.len() == 2
        && h.parse::<u8>().map_or(false, |hr| hr <= 23)
        && m.parse::<u8>().map_or(false, |mn| mn <= 59)
}

fn is_valid_version_str(ver: &str) -> bool {
    let parts: Vec<&str> = ver.split('-').collect();
    if parts.len() != 2 {
        return false;
    }
    let date_parts: Vec<&str> = parts[0].split('.').collect();
    date_parts.len() == 3
        && date_parts[0].len() == 4
        && date_parts[1].len() == 2
        && date_parts[2].len() == 2
        && date_parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_digit()))
        && (1..=4).contains(&parts[1].len())
        && parts[1].chars().all(|c| c.is_ascii_digit())
}

fn validate_exclusion_value(kind: &str, raw: &str) -> Result<String, String> {
    let val = raw.trim();
    if val.is_empty() || val.len() > 260 || val.chars().any(|c| c.is_control()) {
        return Err("Некорректное значение исключения".into());
    }
    match kind {
        "path" => {
            let safe = validate_local_path_str(val, 260, false)?;
            let norm = safe.replace('/', "\\").to_ascii_lowercase();
            let trimmed_slash = norm.trim_end_matches('\\');
            if trimmed_slash.is_empty()
                || trimmed_slash.len() <= 2
                || trimmed_slash == r"c:"
                || trimmed_slash == r"\windows"
                || trimmed_slash == r"c:\windows"
                || trimmed_slash == "*"
            {
                return Err("Слишком широкое или системное исключение пути запрещено".into());
            }
            Ok(safe)
        }
        "hash" => {
            if !is_valid_sha256_hex(val) {
                return Err("Хеш исключения должен содержать 64 hex-символа SHA-256".into());
            }
            Ok(val.to_ascii_lowercase())
        }
        "extension" => {
            let ext = val.trim_start_matches('.');
            if ext.is_empty()
                || ext.len() > 16
                || !ext.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Err("Некорректное расширение файла в исключении".into());
            }
            let lower = ext.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "exe" | "dll" | "sys" | "ps1" | "bat" | "cmd" | "vbs" | "scr"
            ) {
                return Err("Исключение опасных исполняемых расширений целиком запрещено".into());
            }
            Ok(format!(".{}", lower))
        }
        _ => Err("Допустимые типы исключений: path, hash, extension".into()),
    }
}

fn validate_firewall_remote_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Некорректный удалённый хост правила межсетевого экрана".into());
    }
    if trimmed == "*"
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '/')
    {
        Ok(trimmed.to_string())
    } else {
        Err("Недопустимые символы в удалённом хосте правила межсетевого экрана".into())
    }
}

pub async fn dispatch_request(
    req: IpcRequest,
    state: Arc<ServiceState>,
    caller: CallerIdentity,
) -> IpcResponse {
    if !caller.can_execute_low_risk() {
        tracing::warn!(
            method = req.method_name(),
            caller = %caller.actor_label(),
            "Отклонён IPC-вызов от неаутентифицированного клиента"
        );
        return IpcResponse::err(
            "UNAUTHORIZED",
            "Доступ запрещён: требуется аутентифицированный клиент Windows",
            false,
        );
    }

    if req.requires_privileged_caller() && !caller.can_execute_privileged() {
        tracing::warn!(
            method = req.method_name(),
            caller = %caller.actor_label(),
            "Попытка вызова привилегированной команды без прав Administrators/SYSTEM"
        );
        if let Ok(db) = state.db.lock() {
            record_audit_event(
                &db,
                &now_utc_unix_string(),
                state.now_unix_secs(),
                "service",
                "critical",
                &format!(
                    "Отклонён привилегированный IPC-запрос {} (нет прав Administrators/SYSTEM)",
                    req.method_name()
                ),
                NAMED_PIPE_PATH,
                &caller.actor_label(),
                "Заблокировано",
                "settings",
            );
        }
        return IpcResponse::err(
            "UNAUTHORIZED",
            format!(
                "Команда {} требует прав Administrators или NT AUTHORITY\\SYSTEM",
                req.method_name()
            ),
            false,
        );
    }

    let timeout = state.request_timeout;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let exec_cancel = Arc::clone(&cancel_flag);
    let exec_state = Arc::clone(&state);
    let exec_caller = caller.clone();

    let handle = tokio::task::spawn_blocking(move || {
        execute_request_sync(req, &exec_state, &exec_caller, exec_cancel)
    });

    match tokio::time::timeout(timeout, handle).await {
        Ok(Ok(response)) => response,
        Ok(Err(join_err)) => {
            tracing::error!(error = %join_err, "Сбой фоновой задачи обработки IPC-запроса");
            IpcResponse::err(
                "INTERNAL_ERROR",
                "Внутренняя ошибка выполнения команды службы",
                true,
            )
        }
        Err(_) => {
            cancel_flag.store(true, Ordering::Relaxed);
            tracing::warn!(
                caller = %caller.actor_label(),
                timeout_ms = timeout.as_millis() as u64,
                "Превышен таймаут выполнения IPC-запроса"
            );
            IpcResponse::err(
                "TIMEOUT",
                "Превышен лимит времени выполнения IPC-запроса",
                true,
            )
        }
    }
}

fn execute_request_sync(
    req: IpcRequest,
    state: &Arc<ServiceState>,
    caller: &CallerIdentity,
    cancel_flag: Arc<AtomicBool>,
) -> IpcResponse {
    let actor = caller.actor_label();
    let ts = now_utc_unix_string();
    let now_unix = state.now_unix_secs();

    match req {
        IpcRequest::GetStatus => {
            let cfg = match state.config.lock() {
                Ok(c) => c.clone(),
                Err(_) => {
                    return IpcResponse::err(
                        "INTERNAL_ERROR",
                        "Состояние конфигурации повреждено",
                        false,
                    )
                }
            };
            let (
                q_count,
                scan_count,
                excl_count,
                fw_count,
                settings_map,
                journal_mode,
                migrations_count,
                tamper_status,
            ) = {
                let Ok(db) = state.db.lock() else {
                    return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
                };
                (
                    db.count_active_quarantine().unwrap_or(0),
                    db.count_scan_history().unwrap_or(0),
                    db.list_exclusions().map(|v| v.len()).unwrap_or(0),
                    db.list_firewall_rules().map(|v| v.len()).unwrap_or(0),
                    db.get_all_settings().unwrap_or_default(),
                    db.journal_mode().unwrap_or_else(|_| "unknown".into()),
                    db.applied_migrations().map(|v| v.len()).unwrap_or(0),
                    tamper::build_tamper_status(&db, now_unix).ok(),
                )
            };

            let engine_snap = state.engine.snapshot();
            let rt_enabled = state
                .realtime_watcher
                .as_ref()
                .map(|w| w.is_enabled())
                .unwrap_or_else(|| {
                    settings_map
                        .get("shield_realtime_fs_guard")
                        .map_or(true, |v| v == "true")
                });
            let watched_roots_count = state
                .realtime_watcher
                .as_ref()
                .map(|w| w.watched_roots().len())
                .unwrap_or(0);
            let pending_realtime_alerts = state
                .realtime_watcher
                .as_ref()
                .map(|w| {
                    w.list_alerts()
                        .iter()
                        .filter(|a| a.status == "pending")
                        .count()
                })
                .unwrap_or(0);

            IpcResponse::ok(serde_json::json!({
                "service": "isiSecService",
                "caller": actor,
                "caller_privileged": caller.can_execute_privileged(),
                "uptime_seconds": state.started_at.elapsed().as_secs(),
                "db_version": settings_map.get("signature_version").cloned().unwrap_or_else(|| engine_snap.sha256_db.version.clone()),
                "signature_sequence": engine_snap.sequence,
                "signatures": engine_snap.sha256_db.len(),
                "yara_rules": engine_snap.yara.len(),
                "max_cpu_percent": cfg.max_cpu_percent,
                "quarantine_active": q_count,
                "scans_recorded": scan_count,
                "exclusions_count": excl_count,
                "firewall_rules_count": fw_count,
                "sqlite_journal_mode": journal_mode,
                "migrations_applied": migrations_count,
                "dnd_mode": settings_map.get("dnd_mode").map_or(false, |v| v == "true"),
                "cloud_opt_in": cfg.cloud_hash_opt_in,
                "auto_update_enabled": settings_map.get("auto_update_enabled").map_or(true, |v| v == "true"),
                "tamper_enabled": tamper_status.as_ref().map_or(false, |t| t.enabled),
                "tamper_configured": tamper_status.as_ref().map_or(false, |t| t.configured),
                "realtime_fs_guard": rt_enabled,
                "watched_roots_count": watched_roots_count,
                "pending_realtime_alerts": pending_realtime_alerts,
            }))
        }

        IpcRequest::ScanPath { path } => {
            let safe_path = match validate_local_path_str(&path, 512, true) {
                Ok(p) => p,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };
            let cfg = match state.config.lock() {
                Ok(c) => c.clone(),
                Err(_) => return IpcResponse::err("INTERNAL_ERROR", "Ошибка конфигурации", false),
            };

            let started = now_utc_unix_string();
            let results = if safe_path == "quick" {
                let quick_roots = resolve_quick_scan_roots(&state.paths, None);
                state.engine.scan_paths_with_progress(
                    &quick_roots,
                    &cfg,
                    Arc::clone(&cancel_flag),
                    |_| {},
                )
            } else {
                let target = Path::new(&safe_path);
                let Ok(meta) = std::fs::symlink_metadata(target) else {
                    return IpcResponse::err("NOT_FOUND", "Указанный путь для проверки не найден", false);
                };
                if meta.file_type().is_symlink() {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Сканирование символических ссылок напрямую запрещено",
                        false,
                    );
                }
                if meta.is_dir() {
                    state.engine.scan_directory_throttled(
                        target,
                        &cfg,
                        Arc::clone(&cancel_flag),
                    )
                } else {
                    match state.engine.scan_file(target, &cfg) {
                        Ok(res) => vec![res],
                        Err(e) => {
                            return IpcResponse::err(
                                "IO_ERROR",
                                format!("Ошибка чтения файла при проверке: {}", e),
                                false,
                            )
                        }
                    }
                }
            };

            let threats_found = results
                .iter()
                .filter(|r| !matches!(r.verdict, ThreatVerdict::Clean))
                .count() as i64;
            let files_scanned = results.len() as i64;
            let finished = now_utc_unix_string();
            let scan_id = Uuid::new_v4().to_string();

            if let Ok(db) = state.db.lock() {
                let _ = db.insert_scan_history(&ScanHistoryRecord {
                    id: scan_id.clone(),
                    scan_type: if safe_path == "quick" {
                        "quick".into()
                    } else {
                        "custom".into()
                    },
                    started_at: started,
                    finished_at: finished,
                    files_scanned,
                    threats_found,
                    status: if cancel_flag.load(Ordering::Relaxed) {
                        "cancelled".into()
                    } else {
                        "completed".into()
                    },
                });
                let _ = db.log_action(
                    &ts,
                    "scan",
                    &actor,
                    &format!("Проверка '{}': файлов={}, угроз={}", safe_path, files_scanned, threats_found),
                );
            }

            IpcResponse::ok(serde_json::json!({
                "scan_id": scan_id,
                "target": safe_path,
                "files_scanned": files_scanned,
                "threats_found": threats_found,
                "results": results,
            }))
        }

        IpcRequest::StartScan {
            mode,
            path,
            user_roots,
        } => {
            let mode_clean = mode.trim().to_ascii_lowercase();
            if !matches!(mode_clean.as_str(), "quick" | "full" | "custom") {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Допустимые режимы сканирования: quick, full, custom",
                    false,
                );
            }

            let (roots_to_scan, target_label) = match mode_clean.as_str() {
                "custom" => {
                    let raw = path.unwrap_or_default();
                    let safe_path = match validate_local_path_str(&raw, 512, false) {
                        Ok(p) => p,
                        Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
                    };
                    let target = Path::new(&safe_path);
                    let Ok(meta) = std::fs::symlink_metadata(target) else {
                        return IpcResponse::err(
                            "NOT_FOUND",
                            "Указанный путь для сканирования не найден",
                            false,
                        );
                    };
                    if meta.file_type().is_symlink() {
                        return IpcResponse::err(
                            "VALIDATION_ERROR",
                            "Сканирование символических ссылок напрямую запрещено",
                            false,
                        );
                    }
                    (vec![target.to_path_buf()], safe_path)
                }
                "quick" => {
                    let validated_user_roots = if let Some(raw_roots) = user_roots {
                        if raw_roots.len() > 8 {
                            return IpcResponse::err(
                                "VALIDATION_ERROR",
                                "Превышено допустимое число корневых каталогов (макс. 8)",
                                false,
                            );
                        }
                        let mut valid_paths = Vec::with_capacity(raw_roots.len());
                        for raw in raw_roots {
                            let clean = match validate_local_path_str(&raw, 512, false) {
                                Ok(p) => p,
                                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
                            };
                            let pb = PathBuf::from(&clean);
                            if let Ok(meta) = std::fs::symlink_metadata(&pb) {
                                if meta.file_type().is_symlink() {
                                    return IpcResponse::err(
                                        "VALIDATION_ERROR",
                                        "Символические ссылки в списке папок запрещены",
                                        false,
                                    );
                                }
                            }
                            valid_paths.push(pb);
                        }
                        Some(valid_paths)
                    } else {
                        None
                    };
                    let resolved = resolve_quick_scan_roots(&state.paths, validated_user_roots);
                    (resolved, "quick".to_string())
                }
                _ => {
                    let resolved = resolve_full_scan_roots(&state.paths);
                    (resolved, "full".to_string())
                }
            };

            let cfg = match state.config.lock() {
                Ok(c) => c.clone(),
                Err(_) => return IpcResponse::err("INTERNAL_ERROR", "Ошибка конфигурации", false),
            };

            let scan_id = Uuid::new_v4().to_string();
            let started_at = now_utc_unix_string();
            let target_roots_strings: Vec<String> = roots_to_scan
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();

            let job = Arc::new(ScanJobState {
                scan_id: scan_id.clone(),
                mode: mode_clean.clone(),
                target_label: target_label.clone(),
                target_roots: target_roots_strings.clone(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
                started_instant: Instant::now(),
                started_at: started_at.clone(),
                inner: Mutex::new(ScanJobSnapshot {
                    status: "running".into(),
                    finished_at: None,
                    duration_secs: None,
                    discovery_complete: false,
                    total_files: 0,
                    files_scanned: 0,
                    threats_found: 0,
                    current_file: String::new(),
                    threat_findings: Vec::new(),
                    clean_findings: Vec::new(),
                    results_omitted: 0,
                    directory_map: HashMap::new(),
                    error: None,
                }),
            });

            {
                let Ok(mut jobs) = state.scan_jobs.lock() else {
                    return IpcResponse::err("INTERNAL_ERROR", "Ошибка реестра задач", true);
                };
                if jobs.len() >= 32 {
                    let completed_ids: Vec<String> = jobs
                        .iter()
                        .filter_map(|(id, j)| {
                            let is_done = j
                                .inner
                                .lock()
                                .map(|s| s.status != "running")
                                .unwrap_or(false);
                            if is_done {
                                Some(id.clone())
                            } else {
                                None
                            }
                        })
                        .take(16)
                        .collect();
                    for old_id in completed_ids {
                        jobs.remove(&old_id);
                    }
                }
                jobs.insert(scan_id.clone(), Arc::clone(&job));
            }

            if let Ok(db) = state.db.lock() {
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    "info",
                    &format!("Запущено сканирование ({})", mode_clean),
                    &target_roots_strings.join("; "),
                    &actor,
                    "Разрешено",
                    "scanner",
                );
            }

            let worker_state = Arc::clone(state);
            let worker_job = Arc::clone(&job);
            let worker_actor = actor.clone();
            let thread_name = format!("scan-{}", &scan_id[..8]);
            if let Err(err) = std::thread::Builder::new().name(thread_name).spawn(move || {
                let job_for_cb = Arc::clone(&worker_job);
                let _results = worker_state.engine.scan_paths_with_progress(
                    &roots_to_scan,
                    &cfg,
                    Arc::clone(&worker_job.cancel_flag),
                    |update| {
                        if let Ok(mut snap) = job_for_cb.inner.lock() {
                            snap.discovery_complete = update.discovery_complete;
                            snap.total_files = update.total_files_discovered;
                            snap.files_scanned = update.files_scanned;
                            snap.threats_found = update.threats_found;
                            if !update.current_file.is_empty() {
                                snap.current_file = update.current_file;
                            }
                            if let Some(res) = update.latest_result {
                                let dir_key = res
                                    .path
                                    .parent()
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                if !dir_key.is_empty() {
                                    let entry = snap.directory_map.entry(dir_key).or_insert((0, 0));
                                    entry.0 = entry.0.saturating_add(1);
                                    if !matches!(res.verdict, ThreatVerdict::Clean) {
                                        entry.1 = entry.1.saturating_add(1);
                                    }
                                }
                                if !matches!(res.verdict, ThreatVerdict::Clean) {
                                    if snap.threat_findings.len() < 500 {
                                        snap.threat_findings.push(res);
                                    } else {
                                        snap.results_omitted = snap.results_omitted.saturating_add(1);
                                    }
                                } else if snap.clean_findings.len() < 40 {
                                    snap.clean_findings.push(res);
                                } else {
                                    snap.results_omitted = snap.results_omitted.saturating_add(1);
                                }
                            }
                        }
                    },
                );

                let was_cancelled = worker_job.cancel_flag.load(Ordering::SeqCst);
                let finished_at = now_utc_unix_string();
                let elapsed_secs = worker_job.started_instant.elapsed().as_secs();
                let final_status = if was_cancelled { "cancelled" } else { "completed" };

                let (final_files, final_threats) = {
                    let Ok(mut snap) = worker_job.inner.lock() else {
                        return;
                    };
                    snap.status = final_status.to_string();
                    snap.finished_at = Some(finished_at.clone());
                    snap.duration_secs = Some(elapsed_secs);
                    (snap.files_scanned as i64, snap.threats_found as i64)
                };

                if let Ok(db) = worker_state.db.lock() {
                    let _ = db.insert_scan_history(&ScanHistoryRecord {
                        id: worker_job.scan_id.clone(),
                        scan_type: worker_job.mode.clone(),
                        started_at: worker_job.started_at.clone(),
                        finished_at: finished_at.clone(),
                        files_scanned: final_files,
                        threats_found: final_threats,
                        status: final_status.to_string(),
                    });
                    record_audit_event(
                        &db,
                        &finished_at,
                        worker_state.now_unix_secs(),
                        "service",
                        if final_threats > 0 { "warning" } else { "info" },
                        &format!(
                            "Сканирование ({}) {}: проверено {}, угроз {}",
                            worker_job.mode,
                            if was_cancelled { "отменено" } else { "завершено" },
                            final_files,
                            final_threats
                        ),
                        &worker_job.target_label,
                        &worker_actor,
                        if final_threats > 0 {
                            "Обнаружено"
                        } else if was_cancelled {
                            "Отменено"
                        } else {
                            "Завершено"
                        },
                        "scanner",
                    );
                }
            }) {
                if let Ok(mut snap) = job.inner.lock() {
                    snap.status = "failed".into();
                    snap.error = Some(format!("Не удалось запустить поток сканирования: {}", err));
                }
                return IpcResponse::err(
                    "INTERNAL_ERROR",
                    format!("Не удалось запустить фоновое сканирование: {}", err),
                    true,
                );
            }

            IpcResponse::ok(serde_json::json!({
                "scan_id": scan_id,
                "mode": mode_clean,
                "target": target_label,
                "target_roots": target_roots_strings,
                "status": "running",
                "started_at": started_at,
            }))
        }

        IpcRequest::GetScanProgress { scan_id } => {
            if !is_valid_id(&scan_id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор задачи сканирования",
                    false,
                );
            }
            let job = {
                let Ok(jobs) = state.scan_jobs.lock() else {
                    return IpcResponse::err("INTERNAL_ERROR", "Ошибка реестра задач", true);
                };
                match jobs.get(&scan_id) {
                    Some(j) => Arc::clone(j),
                    None => {
                        return IpcResponse::err(
                            "NOT_FOUND",
                            "Задача сканирования не найдена",
                            false,
                        )
                    }
                }
            };

            let cancel_requested = job.cancel_flag.load(Ordering::Relaxed);
            let Ok(snap) = job.inner.lock() else {
                return IpcResponse::err("INTERNAL_ERROR", "Ошибка чтения прогресса сканирования", true);
            };
            let effective_status = if snap.status == "running" && cancel_requested {
                "cancelling".to_string()
            } else {
                snap.status.clone()
            };
            let elapsed_seconds = snap
                .duration_secs
                .unwrap_or_else(|| job.started_instant.elapsed().as_secs());
            let progress_percent = if !snap.discovery_complete {
                0u64
            } else if snap.total_files == 0 {
                if effective_status == "completed" {
                    100
                } else {
                    0
                }
            } else {
                ((snap.files_scanned.saturating_mul(100)) / snap.total_files).min(100)
            };

            let mut results = Vec::with_capacity(
                snap.threat_findings.len().saturating_add(snap.clean_findings.len()),
            );
            results.extend(snap.threat_findings.iter().cloned());
            results.extend(snap.clean_findings.iter().cloned());

            let mut directory_findings: Vec<DirectoryScanSummary> = snap
                .directory_map
                .iter()
                .map(|(dir, (checked, threats))| DirectoryScanSummary {
                    directory: dir.clone(),
                    files_checked: *checked,
                    threats_found: *threats,
                })
                .collect();
            directory_findings.sort_by(|a, b| {
                b.threats_found
                    .cmp(&a.threats_found)
                    .then_with(|| b.files_checked.cmp(&a.files_checked))
            });
            directory_findings.truncate(200);

            IpcResponse::ok(serde_json::json!({
                "scan_id": job.scan_id,
                "mode": job.mode,
                "target": job.target_label,
                "target_roots": job.target_roots,
                "status": effective_status,
                "discovery_complete": snap.discovery_complete,
                "total_files": snap.total_files,
                "files_scanned": snap.files_scanned,
                "threats_found": snap.threats_found,
                "progress_percent": progress_percent,
                "elapsed_seconds": elapsed_seconds,
                "current_file": snap.current_file,
                "started_at": job.started_at,
                "finished_at": snap.finished_at,
                "results": results,
                "results_omitted": snap.results_omitted,
                "directory_findings": directory_findings,
                "error": snap.error,
            }))
        }

        IpcRequest::CancelScan { scan_id } => {
            if !is_valid_id(&scan_id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор задачи сканирования",
                    false,
                );
            }
            let job = {
                let Ok(jobs) = state.scan_jobs.lock() else {
                    return IpcResponse::err("INTERNAL_ERROR", "Ошибка реестра задач", true);
                };
                match jobs.get(&scan_id) {
                    Some(j) => Arc::clone(j),
                    None => {
                        return IpcResponse::err(
                            "NOT_FOUND",
                            "Задача сканирования не найдена",
                            false,
                        )
                    }
                }
            };

            job.cancel_flag.store(true, Ordering::SeqCst);
            let (status_now, total_files, files_scanned, threats_found) = {
                let Ok(snap) = job.inner.lock() else {
                    return IpcResponse::err("INTERNAL_ERROR", "Ошибка чтения состояния задачи", true);
                };
                let effective = if snap.status == "running" {
                    "cancelling".to_string()
                } else {
                    snap.status.clone()
                };
                (
                    effective,
                    snap.total_files,
                    snap.files_scanned,
                    snap.threats_found,
                )
            };

            if let Ok(db) = state.db.lock() {
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    "info",
                    "Запрошена отмена сканирования пользователем",
                    &job.scan_id,
                    &actor,
                    "Отменено",
                    "scanner",
                );
            }

            IpcResponse::ok(serde_json::json!({
                "scan_id": job.scan_id,
                "cancel_requested": true,
                "status": status_now,
                "total_files": total_files,
                "files_scanned": files_scanned,
                "threats_found": threats_found,
            }))
        }

        IpcRequest::QuarantineFile {
            path,
            threat_name,
            detection_layer,
        } => {
            let safe_path_str = match validate_local_path_str(&path, 512, false) {
                Ok(p) => p,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };
            let clean_threat = match sanitize_quarantine_label(
                threat_name.as_deref(),
                128,
                "Обнаруженная угроза",
            ) {
                Ok(v) => v,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };
            let clean_layer = match sanitize_quarantine_label(
                detection_layer.as_deref(),
                64,
                "Эвристика",
            ) {
                Ok(v) => v,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };

            let checked_path = match quarantine::validate_safe_restore_path(Path::new(&safe_path_str)) {
                Ok(p) => p,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };

            if let Err(err) = std::fs::symlink_metadata(&checked_path) {
                return if err.kind() == io::ErrorKind::NotFound {
                    IpcResponse::err(
                        "NOT_FOUND",
                        "Файл для помещения в карантин не найден",
                        false,
                    )
                } else {
                    IpcResponse::err(
                        "IO_ERROR",
                        format!("Ошибка чтения метаданных файла: {}", err),
                        false,
                    )
                };
            }

            let safe_source = match quarantine::validate_safe_quarantine_source(
                &checked_path,
                &state.paths.vault_dir,
                &state.paths.db_path,
            ) {
                Ok(p) => p,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };

            let entry = match state.vault.isolate_file(&safe_source) {
                Ok(e) => e,
                Err(err) => return IpcResponse::err("QUARANTINE_FAILED", err, false),
            };

            let record = QuarantineRecord {
                id: entry.id.clone(),
                original_path: entry.metadata.original_path.clone(),
                vault_file: entry.vault_file.to_string_lossy().to_string(),
                sha256: entry.metadata.sha256.clone(),
                threat_name: clean_threat.clone(),
                detection_layer: clean_layer.clone(),
                size_bytes: entry.metadata.size_bytes.min(i64::MAX as u64) as i64,
                quarantined_at: entry.metadata.quarantined_at.clone(),
                status: "isolated".into(),
            };

            let db_guard = state.db.lock();
            let Ok(db) = db_guard else {
                let _ = state
                    .vault
                    .restore_file(&entry.vault_file, Path::new(&entry.metadata.original_path));
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            if let Err(e) = db.insert_quarantine(&record) {
                let _ = state
                    .vault
                    .restore_file(&entry.vault_file, Path::new(&entry.metadata.original_path));
                return IpcResponse::err("DB_ERROR", e.to_string(), false);
            }

            record_audit_event(
                &db,
                &ts,
                now_unix,
                "file-access",
                "critical",
                &format!("Файл помещён в карантин AES-256-GCM ({})", clean_threat),
                &record.original_path,
                &actor,
                "Изолировано",
                "quarantine",
            );

            if let Some(ref watcher) = state.realtime_watcher {
                watcher.mark_alert_quarantined(&checked_path, &record.id);
            }

            IpcResponse::ok(serde_json::json!({
                "item": record,
                "encrypted_alg": "AES-256-GCM",
            }))
        }

        IpcRequest::ListQuarantine => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let items = match db.list_quarantine_items() {
                Ok(list) => list,
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            };
            let events = db.list_quarantine_events(50).unwrap_or_default();
            IpcResponse::ok(serde_json::json!({
                "items": items,
                "events": events,
                "encrypted_alg": "AES-256-GCM",
            }))
        }

        IpcRequest::RestoreQuarantine { id, pin } => {
            if !is_valid_id(&id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор объекта карантина",
                    false,
                );
            }
            let pin_guard = pin.map(Zeroizing::new);
            let record = {
                let Ok(db) = state.db.lock() else {
                    return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
                };
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    pin_guard.as_deref().map(|s| s.as_str()),
                    true,
                    now_unix,
                    &ts,
                    "Восстановление файла из карантина",
                    &id,
                    &actor,
                    "quarantine",
                ) {
                    return denied;
                }
                match db.get_quarantine_item(&id) {
                    Ok(Some(rec)) => rec,
                    Ok(None) => {
                        return IpcResponse::err(
                            "NOT_FOUND",
                            "Запись карантина с указанным ID не найдена",
                            false,
                        )
                    }
                    Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
                }
            };

            if record.status != "isolated" {
                return IpcResponse::err(
                    "CONFLICT",
                    format!("Невозможно восстановить объект в статусе '{}'", record.status),
                    false,
                );
            }

            let restored_meta = match state.vault.restore_file(
                Path::new(&record.vault_file),
                Path::new(&record.original_path),
            ) {
                Ok(meta) => meta,
                Err(err) => {
                    if let Ok(db) = state.db.lock() {
                        record_audit_event(
                            &db,
                            &ts,
                            now_unix,
                            "file-access",
                            "critical",
                            &format!("Отклонён запрос восстановления из карантина: {}", err),
                            &record.original_path,
                            &actor,
                            "Заблокировано",
                            "quarantine",
                        );
                    }
                    return IpcResponse::err("RESTORE_DENIED", err, false);
                }
            };

            if let Ok(db) = state.db.lock() {
                let _ = db.update_quarantine_status(&id, "restored");
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "file-access",
                    "warning",
                    &format!("Восстановлен объект карантина {}", id),
                    &restored_meta.original_path,
                    &actor,
                    "Разрешено",
                    "quarantine",
                );
            }

            IpcResponse::ok(serde_json::json!({
                "id": id,
                "status": "restored",
                "restored_path": restored_meta.original_path,
                "sha256": restored_meta.sha256,
                "quarantined_at": restored_meta.quarantined_at,
                "restore_policy": "aead_authenticated_original_path",
            }))
        }

        IpcRequest::DeleteQuarantine { id } => {
            if !is_valid_id(&id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор объекта карантина",
                    false,
                );
            }
            let record = {
                let Ok(db) = state.db.lock() else {
                    return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
                };
                match db.get_quarantine_item(&id) {
                    Ok(Some(rec)) => rec,
                    Ok(None) => {
                        return IpcResponse::err(
                            "NOT_FOUND",
                            "Запись карантина с указанным ID не найдена",
                            false,
                        )
                    }
                    Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
                }
            };

            if record.status != "isolated" {
                return IpcResponse::err(
                    "CONFLICT",
                    format!("Невозможно удалить объект в статусе '{}'", record.status),
                    false,
                );
            }

            if let Err(err) = state.vault.purge_file(Path::new(&record.vault_file)) {
                return IpcResponse::err("PURGE_FAILED", err, false);
            }

            if let Ok(db) = state.db.lock() {
                let _ = db.update_quarantine_status(&id, "deleted");
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "file-access",
                    "warning",
                    &format!("Безвозвратно удалён объект карантина {}", id),
                    &record.original_path,
                    &actor,
                    "Изменено",
                    "quarantine",
                );
            }

            IpcResponse::ok(serde_json::json!({
                "id": id,
                "status": "deleted",
                "vault_file": record.vault_file,
                "original_path": record.original_path,
            }))
        }

        IpcRequest::UpdateSettings {
            sensitivity,
            dnd_mode,
            cloud_opt_in,
        } => {
            if !matches!(sensitivity.as_str(), "basic" | "balanced" | "strict") {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимый уровень чувствительности (basic | balanced | strict)",
                    false,
                );
            }
            if let Ok(mut cfg) = state.config.lock() {
                cfg.sensitivity = parse_sensitivity(&sensitivity);
                cfg.cloud_hash_opt_in = cloud_opt_in;
            }
            if let Ok(db) = state.db.lock() {
                if let Err(e) = db
                    .set_setting("sensitivity", &sensitivity)
                    .and_then(|_| db.set_setting("dnd_mode", if dnd_mode { "true" } else { "false" }))
                    .and_then(|_| {
                        db.set_setting("cloud_opt_in", if cloud_opt_in { "true" } else { "false" })
                    })
                {
                    return IpcResponse::err("DB_ERROR", e.to_string(), false);
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    "info",
                    &format!(
                        "Обновлены настройки защиты (sensitivity={}, dnd={}, cloud={})",
                        sensitivity, dnd_mode, cloud_opt_in
                    ),
                    "SQLite/settings",
                    &actor,
                    "Изменено",
                    "settings",
                );
            }
            IpcResponse::ok(serde_json::json!({
                "sensitivity": sensitivity,
                "dnd_mode": dnd_mode,
                "cloud_opt_in": cloud_opt_in,
                "persisted": true,
            }))
        }

        IpcRequest::SetAutostart {
            enabled,
            start_minimized,
        } => {
            let ui_exe = Path::new(r"C:\Program Files\isiSec\isiSec.exe");
            let status = match autostart::set_windows_autostart(ui_exe, enabled, start_minimized) {
                Ok(s) => s,
                Err(err) => return IpcResponse::err("AUTOSTART_ERROR", err, false),
            };
            if let Ok(db) = state.db.lock() {
                let _ = db.set_setting("autostart_enabled", if enabled { "true" } else { "false" });
                let _ = db.set_setting(
                    "autostart_minimized",
                    if start_minimized { "true" } else { "false" },
                );
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "autostart",
                    if enabled { "warning" } else { "critical" },
                    &format!(
                        "Параметр автозапуска Windows: enabled={}, minimized={}",
                        enabled, start_minimized
                    ),
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\isiSecDesktop",
                    &actor,
                    "Изменено",
                    "settings",
                );
            }
            IpcResponse::ok(serde_json::to_value(status).unwrap_or_default())
        }

        IpcRequest::GetAutostart => {
            let mut status = autostart::get_windows_autostart();
            #[cfg(not(windows))]
            if let Ok(db) = state.db.lock() {
                status.enabled = db
                    .get_setting("autostart_enabled")
                    .ok()
                    .flatten()
                    .map_or(false, |v| v == "true");
                status.start_minimized = db
                    .get_setting("autostart_minimized")
                    .ok()
                    .flatten()
                    .map_or(false, |v| v == "true");
            }
            IpcResponse::ok(serde_json::to_value(status).unwrap_or_default())
        }

        IpcRequest::SaveSchedule { mut schedule } => {
            if !is_valid_id(&schedule.id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор расписания",
                    false,
                );
            }
            if schedule.frequency != "daily" && schedule.frequency != "weekly" {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимая периодичность расписания",
                    false,
                );
            }
            if !is_valid_hhmm(&schedule.time_hhmm) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Время расписания должно быть в формате HH:MM",
                    false,
                );
            }
            if !matches!(schedule.scan_mode.as_str(), "quick" | "full" | "custom") {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимый режим сканирования в расписании",
                    false,
                );
            }
            if schedule.scan_mode == "custom" {
                if let Err(err) = validate_local_path_str(&schedule.custom_path, 260, false) {
                    return IpcResponse::err("VALIDATION_ERROR", err, false);
                }
            }
            if schedule.weekdays_json.len() > 64
                || schedule.weekdays_json.chars().any(|c| c.is_control())
            {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимый формат списка дней недели",
                    false,
                );
            }
            schedule.cpu_cap_percent = schedule.cpu_cap_percent.clamp(5, 25);

            if let Ok(mut cfg) = state.config.lock() {
                cfg.max_cpu_percent = schedule.cpu_cap_percent as f32;
            }
            if let Ok(db) = state.db.lock() {
                if let Err(e) = db.save_schedule(&schedule) {
                    return IpcResponse::err("DB_ERROR", e.to_string(), false);
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    "info",
                    &format!("Сохранено расписание проверок '{}'", schedule.id),
                    "SQLite/schedules",
                    &actor,
                    "Изменено",
                    "settings",
                );
            }
            IpcResponse::ok(serde_json::to_value(schedule).unwrap_or_default())
        }

        IpcRequest::GetSchedule => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match db.load_schedule("default") {
                Ok(Some(rec)) => IpcResponse::ok(serde_json::to_value(rec).unwrap_or_default()),
                Ok(None) => IpcResponse::ok(serde_json::json!({
                    "id": "default",
                    "enabled": true,
                    "frequency": "daily",
                    "time_hhmm": "03:00",
                    "weekdays_json": "[0]",
                    "scan_mode": "quick",
                    "custom_path": "",
                    "defer_during_dnd": true,
                    "only_on_ac_power": false,
                    "cpu_cap_percent": 15,
                    "last_run_at": null
                })),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
        }

        IpcRequest::CloudCheckHash { sha256 } => {
            if !is_valid_sha256_hex(&sha256) {
                return IpcResponse::err("VALIDATION_ERROR", "Некорректный SHA-256 хеш", false);
            }
            let api_key = std::env::var("VIRUSTOTAL_API_KEY").unwrap_or_default();
            if api_key.is_empty() {
                return IpcResponse::err(
                    "CONFIG_MISSING",
                    "VIRUSTOTAL_API_KEY не настроен в среде службы",
                    false,
                );
            }
            match isisec_engine::cloud_lookup::lookup_virustotal_v3(&sha256, &api_key) {
                Ok(report) => IpcResponse::ok(serde_json::to_value(report).unwrap_or_default()),
                Err(err) => IpcResponse::err("UPSTREAM_ERROR", err, true),
            }
        }

        IpcRequest::GetResourceMetrics => {
            let max_cpu = state
                .config
                .lock()
                .map(|c| c.max_cpu_percent)
                .unwrap_or(15.0);
            let safe_cap = if max_cpu.is_finite() {
                max_cpu.clamp(5.0, 100.0)
            } else {
                15.0
            };
            let cpu_count = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            let active_threads = ((cpu_count as f32) * (safe_cap / 100.0))
                .ceil()
                .clamp(1.0, cpu_count as f32) as usize;
            let Ok(mut sampler) = state.sampler.lock() else {
                return IpcResponse::err("INTERNAL_ERROR", "Ошибка блокировки телеметрии", true);
            };
            let snapshot = sampler.sample(safe_cap, active_threads);
            IpcResponse::ok(serde_json::to_value(snapshot).unwrap_or_default())
        }

        IpcRequest::PlaySoundAlert { kind, wav_path } => {
            if !matches!(
                kind.trim().to_ascii_lowercase().as_str(),
                "threat" | "scan_complete" | "test"
            ) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимый тип звукового оповещения",
                    false,
                );
            }
            let alert_kind = audio_alert::SoundAlertKind::from_str(&kind);
            let path_opt = wav_path.as_deref().map(Path::new);
            match audio_alert::play_windows_alert(alert_kind, path_opt) {
                Ok(res) => IpcResponse::ok(serde_json::to_value(res).unwrap_or_default()),
                Err(err) => IpcResponse::err("AUDIO_ALERT_ERROR", err, false),
            }
        }

        IpcRequest::SetAutoUpdate { enabled } => {
            if let Ok(db) = state.db.lock() {
                if let Err(e) = db.set_setting(
                    "auto_update_enabled",
                    if enabled { "true" } else { "false" },
                ) {
                    return IpcResponse::err("DB_ERROR", e.to_string(), false);
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    if enabled { "info" } else { "warning" },
                    &format!("Автообновление баз сигнатур: {}", if enabled { "включено" } else { "отключено" }),
                    r"C:\Program Files\isiSec\isisec_updater.exe",
                    &actor,
                    "Изменено",
                    "settings",
                );
            }
            IpcResponse::ok(serde_json::json!({
                "auto_update_enabled": enabled,
                "interval_minutes": 60,
                "updater_binary": r"C:\Program Files\isiSec\isisec_updater.exe",
                "persisted": true,
            }))
        }

        IpcRequest::CheckSignatureUpdates { current_version } => {
            if !is_valid_version_str(&current_version) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный формат версии баз сигнатур (ожидается YYYY.MM.DD-NN)",
                    false,
                );
            }

            let engine_snap = state.engine.snapshot();
            let active_version = engine_snap.sha256_db.version.clone();
            let prev_sigs = engine_snap.sha256_db.len();
            let prev_yara = engine_snap.yara.len();
            let persisted_seq = state
                .db
                .lock()
                .ok()
                .and_then(|db| db.get_setting("signature_sequence").ok().flatten())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(engine_snap.sequence)
                .max(engine_snap.sequence);

            let Some(ref update_cfg) = state.update_config else {
                if let Ok(db) = state.db.lock() {
                    let _ = db.set_setting("signature_version", &active_version);
                    let _ = db.set_setting("signature_sequence", &persisted_seq.to_string());
                    let _ = db.set_setting("last_update_check_at", &ts);
                    record_audit_event(
                        &db,
                        &ts,
                        now_unix,
                        "service",
                        "info",
                        &format!(
                            "Проверка актуальности баз сигнатур (локальная): текущая={}, активная={}, seq={}",
                            current_version, active_version, persisted_seq
                        ),
                        &state.paths.db_dir.to_string_lossy(),
                        &actor,
                        "Изменено",
                        "settings",
                    );
                }
                return IpcResponse::ok(serde_json::json!({
                    "updated": active_version != current_version,
                    "previous_version": current_version,
                    "new_version": active_version,
                    "sequence": persisted_seq,
                    "signatures_total": prev_sigs,
                    "yara_rules_total": prev_yara,
                    "signatures_added": 0,
                    "signature_verified": true,
                    "hot_reloaded": false,
                    "feed_configured": false,
                    "engine": "YARA-X",
                    "alg": "Ed25519+SHA-256",
                    "checked_at": ts,
                }));
            };

            match perform_signed_update(
                &state.paths.db_dir,
                &active_version,
                persisted_seq,
                update_cfg,
            ) {
                Ok(UpdateOutcome::Updated {
                    sha256_db,
                    yara,
                    meta,
                    previous_preserved,
                }) => {
                    let new_sigs = sha256_db.len();
                    let new_yara = yara.len();
                    let added_sigs = new_sigs.saturating_sub(prev_sigs);
                    let _old_snapshot = state.engine.hot_reload(sha256_db, yara, meta.sequence);

                    if let Ok(db) = state.db.lock() {
                        let _ = db.set_setting("signature_version", &meta.version);
                        let _ = db.set_setting("signature_sequence", &meta.sequence.to_string());
                        let _ = db.set_setting("last_update_check_at", &ts);
                        let _ = db.set_setting("update_key_id", &meta.key_id);
                        record_audit_event(
                            &db,
                            &ts,
                            now_unix,
                            "service",
                            "info",
                            &format!(
                                "Применено подписанное обновление баз v{} (seq={}): SHA-256={}, YARA-X={}, ключ={}",
                                meta.version, meta.sequence, new_sigs, new_yara, meta.key_id
                            ),
                            &state.paths.db_dir.join("active").to_string_lossy(),
                            &actor,
                            "Изменено",
                            "settings",
                        );
                    }

                    IpcResponse::ok(serde_json::json!({
                        "updated": true,
                        "previous_version": active_version,
                        "previous_sequence": persisted_seq,
                        "new_version": meta.version,
                        "sequence": meta.sequence,
                        "signatures_total": new_sigs,
                        "yara_rules_total": new_yara,
                        "signatures_added": added_sigs,
                        "signature_verified": true,
                        "key_id": meta.key_id,
                        "previous_preserved": previous_preserved,
                        "hot_reloaded": true,
                        "feed_configured": true,
                        "engine": "YARA-X",
                        "alg": "Ed25519+SHA-256",
                        "checked_at": ts,
                    }))
                }
                Ok(UpdateOutcome::UpToDate { meta }) => {
                    if let Ok(db) = state.db.lock() {
                        let _ = db.set_setting("last_update_check_at", &ts);
                    }
                    IpcResponse::ok(serde_json::json!({
                        "updated": false,
                        "previous_version": active_version,
                        "new_version": meta.version,
                        "sequence": meta.sequence,
                        "signatures_total": prev_sigs,
                        "yara_rules_total": prev_yara,
                        "signatures_added": 0,
                        "signature_verified": true,
                        "key_id": meta.key_id,
                        "hot_reloaded": false,
                        "feed_configured": true,
                        "engine": "YARA-X",
                        "alg": "Ed25519+SHA-256",
                        "checked_at": ts,
                    }))
                }
                Err(err) => {
                    if let Ok(db) = state.db.lock() {
                        record_audit_event(
                            &db,
                            &ts,
                            now_unix,
                            "service",
                            "critical",
                            &format!("Отклонено обновление сигнатур ({}): {}", err.code(), err),
                            &state.paths.db_dir.to_string_lossy(),
                            &actor,
                            "Заблокировано",
                            "settings",
                        );
                    }
                    IpcResponse::err(err.code(), err.to_string(), false)
                }
            }
        }

        IpcRequest::RollbackSignatureUpdate => {
            match rollback_to_previous(&state.paths.db_dir) {
                Ok((sha256_db, yara, meta)) => {
                    let sigs = sha256_db.len();
                    let rules = yara.len();
                    let _old = state.engine.hot_reload(sha256_db, yara, meta.sequence);
                    if let Ok(db) = state.db.lock() {
                        let _ = db.set_setting("signature_version", &meta.version);
                        let _ = db.set_setting("signature_sequence", &meta.sequence.to_string());
                        record_audit_event(
                            &db,
                            &ts,
                            now_unix,
                            "service",
                            "warning",
                            &format!(
                                "Выполнен откат баз сигнатур на версию v{} (seq={})",
                                meta.version, meta.sequence
                            ),
                            &state.paths.db_dir.join("active").to_string_lossy(),
                            &actor,
                            "Изменено",
                            "settings",
                        );
                    }
                    IpcResponse::ok(serde_json::json!({
                        "rolled_back": true,
                        "new_version": meta.version,
                        "sequence": meta.sequence,
                        "signatures_total": sigs,
                        "yara_rules_total": rules,
                        "hot_reloaded": true,
                        "engine": "YARA-X",
                    }))
                }
                Err(err) => IpcResponse::err(err.code(), err.to_string(), false),
            }
        }

        IpcRequest::GetNetworkActivity => {
            let blocked_rules = state
                .db
                .lock()
                .ok()
                .and_then(|db| db.count_active_blocking_rules().ok())
                .unwrap_or(0)
                .max(0) as u64;
            let Ok(mut sampler) = state.sampler.lock() else {
                return IpcResponse::err("INTERNAL_ERROR", "Ошибка блокировки телеметрии", true);
            };
            let snapshot = sampler.sample_network(blocked_rules);
            IpcResponse::ok(serde_json::to_value(snapshot).unwrap_or_default())
        }

        IpcRequest::SetQuarantineAutoPurge {
            enabled,
            max_age_days,
        } => {
            if max_age_days == 0 || max_age_days > quarantine::MAX_QUARANTINE_AGE_DAYS as u32 {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Срок автоочистки карантина должен быть от 1 до 3650 дней",
                    false,
                );
            }
            if let Ok(db) = state.db.lock() {
                if let Err(e) = db
                    .set_setting(
                        "quarantine_auto_purge_enabled",
                        if enabled { "true" } else { "false" },
                    )
                    .and_then(|_| db.set_setting("quarantine_max_age_days", &max_age_days.to_string()))
                {
                    return IpcResponse::err("DB_ERROR", e.to_string(), false);
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "file-access",
                    "info",
                    &format!("Автоочистка карантина: enabled={}, days={}", enabled, max_age_days),
                    r"C:\ProgramData\isiSec\Quarantine",
                    &actor,
                    "Изменено",
                    "quarantine",
                );
            }
            IpcResponse::ok(serde_json::json!({
                "quarantine_auto_purge_enabled": enabled,
                "max_age_days": max_age_days,
                "check_interval_minutes": 60,
                "persisted": true,
            }))
        }

        IpcRequest::PurgeExpiredQuarantine { max_age_days } => {
            if max_age_days == 0 || max_age_days > quarantine::MAX_QUARANTINE_AGE_DAYS as u32 {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Срок очистки карантина должен быть от 1 до 3650 дней",
                    false,
                );
            }
            match state.vault.purge_expired(u64::from(max_age_days)) {
                Ok(purged) => {
                    if let Ok(db) = state.db.lock() {
                        for file_name in &purged {
                            let _ = db.mark_quarantine_purged_by_vault_name(file_name);
                        }
                        let _ = db.set_setting("last_quarantine_purge_at", &ts);
                        record_audit_event(
                            &db,
                            &ts,
                            now_unix,
                            "file-access",
                            "warning",
                            &format!(
                                "Очистка устаревших контейнеров карантина (>{} дн.): удалено {}",
                                max_age_days,
                                purged.len()
                            ),
                            r"C:\ProgramData\isiSec\Quarantine",
                            &actor,
                            "Изменено",
                            "quarantine",
                        );
                    }
                    IpcResponse::ok(serde_json::json!({
                        "purged_count": purged.len(),
                        "purged_files": purged,
                        "max_age_days": max_age_days,
                        "source": "rust-service-dpapi",
                    }))
                }
                Err(err) => IpcResponse::err("PURGE_FAILED", err, false),
            }
        }

        IpcRequest::ManageTrustedCertificate {
            action,
            thumbprint_sha256,
            subject_cn,
            enabled,
        } => {
            if !matches!(action.as_str(), "add" | "remove" | "toggle") {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Недопустимое действие над сертификатом",
                    false,
                );
            }
            let clean_thumb = thumbprint_sha256.trim().to_ascii_lowercase();
            if !is_valid_sha256_hex(&clean_thumb) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Отпечаток сертификата должен содержать 64 hex-символа SHA-256",
                    false,
                );
            }
            let clean_cn = subject_cn.trim();
            if action == "add"
                && (clean_cn.is_empty()
                    || clean_cn.len() > 128
                    || clean_cn.chars().any(|c| c.is_control()))
            {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректное имя издателя сертификата (CN)",
                    false,
                );
            }

            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let db_res = match action.as_str() {
                "add" => db.upsert_trusted_certificate(&clean_thumb, clean_cn, enabled, &ts).map(|_| 1),
                "toggle" => db.toggle_trusted_certificate(&clean_thumb, enabled, &ts),
                _ => db.remove_trusted_certificate(&clean_thumb),
            };
            match db_res {
                Ok(0) => {
                    return IpcResponse::err(
                        "NOT_FOUND",
                        "Доверенный сертификат с указанным отпечатком не найден",
                        false,
                    )
                }
                Ok(_) => {
                    record_audit_event(
                        &db,
                        &ts,
                        now_unix,
                        "service",
                        "warning",
                        &format!("Доверенный сертификат PKI {}: {}", action, clean_cn),
                        &clean_thumb,
                        &actor,
                        "Изменено",
                        "settings",
                    );
                }
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            }

            IpcResponse::ok(serde_json::json!({
                "action": action,
                "thumbprint_sha256": clean_thumb,
                "subject_cn": clean_cn,
                "enabled": enabled,
                "pki_store": "SQLite TrustedCertificates / isiSec",
            }))
        }

        IpcRequest::GetTrustedCertificates => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match db.list_trusted_certificates() {
                Ok(certs) => IpcResponse::ok(serde_json::json!({ "certificates": certs })),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
        }

        IpcRequest::ManageExclusion {
            action,
            kind,
            value,
            pin,
        } => {
            if action != "add" && action != "remove" {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Допустимые действия с исключениями: add, remove",
                    false,
                );
            }
            let safe_value = match validate_exclusion_value(&kind, &value) {
                Ok(v) => v,
                Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
            };
            let pin_guard = pin.map(Zeroizing::new);
            let exclusions_list = {
                let Ok(db) = state.db.lock() else {
                    return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
                };
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    pin_guard.as_deref().map(|s| s.as_str()),
                    true,
                    now_unix,
                    &ts,
                    "Изменение списка исключений сканера",
                    &safe_value,
                    &actor,
                    "settings",
                ) {
                    return denied;
                }
                if action == "add" {
                    let id = Uuid::new_v4().to_string();
                    if let Err(e) = db.add_exclusion(&id, &kind, &safe_value, &ts) {
                        return IpcResponse::err("DB_ERROR", e.to_string(), false);
                    }
                } else {
                    match db.remove_exclusion(&safe_value) {
                        Ok(0) => {
                            return IpcResponse::err(
                                "NOT_FOUND",
                                "Указанное исключение не найдено",
                                false,
                            )
                        }
                        Ok(_) => {}
                        Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
                    }
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    if action == "add" { "warning" } else { "info" },
                    &format!(
                        "Исключение сканера {}: [{}] {}",
                        if action == "add" { "добавлено" } else { "удалено" },
                        kind,
                        safe_value
                    ),
                    &safe_value,
                    &actor,
                    "Изменено",
                    "settings",
                );
                db.list_exclusions().unwrap_or_default()
            };

            if let Ok(mut cfg) = state.config.lock() {
                cfg.exclusions = exclusions_list.iter().map(|e| e.value.clone()).collect();
            }
            if action == "add" {
                if let Some(ref watcher) = state.realtime_watcher {
                    watcher.mark_alert_excluded(&safe_value);
                }
            }

            IpcResponse::ok(serde_json::json!({
                "action": action,
                "kind": kind,
                "value": safe_value,
                "exclusions": exclusions_list,
            }))
        }

        IpcRequest::GetExclusions => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match db.list_exclusions() {
                Ok(exclusions) => IpcResponse::ok(serde_json::json!({ "exclusions": exclusions })),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
        }

        IpcRequest::ManageFirewallRule {
            action,
            id,
            name,
            direction,
            protocol,
            remote_host,
            port,
            rule_action,
            enabled,
            pin,
        } => {
            if !matches!(action.as_str(), "add" | "remove" | "toggle") {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Допустимые действия с правилами МСЭ: add, remove, toggle",
                    false,
                );
            }
            if !is_valid_id(&id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор правила межсетевого экрана",
                    false,
                );
            }
            let pin_guard = pin.map(Zeroizing::new);
            if action == "add" {
                let clean_name = name.trim();
                if clean_name.is_empty()
                    || clean_name.len() > 128
                    || clean_name.chars().any(|c| c.is_control())
                {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Некорректное имя правила межсетевого экрана",
                        false,
                    );
                }
                if !matches!(direction.as_str(), "inbound" | "outbound") {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Направление должно быть inbound или outbound",
                        false,
                    );
                }
                if !matches!(protocol.as_str(), "tcp" | "udp" | "any") {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Протокол должен быть tcp, udp или any",
                        false,
                    );
                }
                if !matches!(rule_action.as_str(), "allow" | "block") {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Действие правила должно быть allow или block",
                        false,
                    );
                }
                let safe_host = match validate_firewall_remote_host(&remote_host) {
                    Ok(h) => h,
                    Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
                };
                let rule = FirewallRuleRecord {
                    id: id.clone(),
                    name: clean_name.to_string(),
                    direction,
                    protocol,
                    remote_host: safe_host,
                    port,
                    action: rule_action,
                    enabled,
                    updated_at: ts.clone(),
                };
                let Ok(db) = state.db.lock() else {
                    return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
                };
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    pin_guard.as_deref().map(|s| s.as_str()),
                    true,
                    now_unix,
                    &ts,
                    "Добавление/изменение правила сетевого экрана",
                    &rule.id,
                    &actor,
                    "settings",
                ) {
                    return denied;
                }
                if let Err(e) = db.upsert_firewall_rule(&rule) {
                    return IpcResponse::err("DB_ERROR", e.to_string(), false);
                }
                record_audit_event(
                    &db,
                    &ts,
                    now_unix,
                    "service",
                    if rule.action == "allow" { "warning" } else { "info" },
                    &format!("Правило сетевого экрана сохранено: {} ({})", rule.name, rule.action),
                    &rule.id,
                    &actor,
                    "Изменено",
                    "settings",
                );
                let rules = db.list_firewall_rules().unwrap_or_default();
                return IpcResponse::ok(serde_json::json!({
                    "action": action,
                    "rule": rule,
                    "rules": rules,
                }));
            }

            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            if let Some(denied) = enforce_tamper_pin(
                &db,
                pin_guard.as_deref().map(|s| s.as_str()),
                true,
                now_unix,
                &ts,
                "Изменение правила сетевого экрана",
                &id,
                &actor,
                "settings",
            ) {
                return denied;
            }
            let affected = if action == "toggle" {
                db.toggle_firewall_rule(&id, enabled, &ts)
            } else {
                db.remove_firewall_rule(&id)
            };
            match affected {
                Ok(0) => {
                    return IpcResponse::err(
                        "NOT_FOUND",
                        "Правило межсетевого экрана с указанным ID не найдено",
                        false,
                    )
                }
                Ok(_) => {
                    record_audit_event(
                        &db,
                        &ts,
                        now_unix,
                        "service",
                        "warning",
                        &format!("Изменение правила сетевого экрана ({})", action),
                        &id,
                        &actor,
                        "Изменено",
                        "settings",
                    );
                }
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
            let rules = db.list_firewall_rules().unwrap_or_default();
            IpcResponse::ok(serde_json::json!({
                "action": action,
                "id": id,
                "enabled": enabled,
                "rules": rules,
            }))
        }

        IpcRequest::GetFirewallRules => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match db.list_firewall_rules() {
                Ok(rules) => IpcResponse::ok(serde_json::json!({ "rules": rules })),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
        }

        IpcRequest::GetTamperStatus => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match tamper::build_tamper_status(&db, now_unix) {
                Ok(status) => IpcResponse::ok(serde_json::to_value(status).unwrap_or_default()),
                Err(e) => IpcResponse::err("DB_ERROR", e, false),
            }
        }

        IpcRequest::ConfigureTamperPin {
            current_pin,
            new_pin,
        } => {
            let new_pin_guard = Zeroizing::new(new_pin);
            let current_pin_guard = current_pin.map(Zeroizing::new);
            if let Err(err) = tamper::validate_pin_format(&new_pin_guard) {
                return IpcResponse::err("VALIDATION_ERROR", err, false);
            }

            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let rec = match db.ensure_tamper_record(tamper::generate_install_salt) {
                Ok(r) => r,
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            };

            let had_existing_pin = rec.pin_hash.is_some();
            if had_existing_pin {
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    current_pin_guard.as_deref().map(|s| s.as_str()),
                    false,
                    now_unix,
                    &ts,
                    "Смена PIN-кода защиты от изменений",
                    "SQLite/tamper_protection",
                    &actor,
                    "settings",
                ) {
                    return denied;
                }
            }

            let derived_hash = match tamper::hash_pin_argon2id(&new_pin_guard, &rec.install_salt) {
                Ok(h) => h,
                Err(err) => return IpcResponse::err("CRYPTO_ERROR", err, false),
            };
            if let Err(e) = db.save_tamper_pin(&*derived_hash, true, &ts) {
                return IpcResponse::err("DB_ERROR", e.to_string(), false);
            }

            record_audit_event(
                &db,
                &ts,
                now_unix,
                "service",
                "info",
                if had_existing_pin {
                    "PIN-код защиты от изменений обновлён (Argon2id + per-install salt)"
                } else {
                    "Установлен и активирован PIN-код защиты от изменений (Argon2id + per-install salt)"
                },
                "SQLite/tamper_protection",
                &actor,
                "Изменено",
                "settings",
            );

            match tamper::build_tamper_status(&db, now_unix) {
                Ok(status) => IpcResponse::ok(serde_json::to_value(status).unwrap_or_default()),
                Err(e) => IpcResponse::err("DB_ERROR", e, false),
            }
        }

        IpcRequest::SetTamperEnabled { enabled, pin } => {
            let pin_guard = pin.map(Zeroizing::new);
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let rec = match db.ensure_tamper_record(tamper::generate_install_salt) {
                Ok(r) => r,
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            };
            if rec.pin_hash.is_none() {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Сначала установите PIN-код защиты от изменений",
                    false,
                );
            }
            if !enabled {
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    pin_guard.as_deref().map(|s| s.as_str()),
                    true,
                    now_unix,
                    &ts,
                    "Отключение защиты от изменений (Tamper Protection)",
                    "SQLite/tamper_protection",
                    &actor,
                    "settings",
                ) {
                    return denied;
                }
            }
            if let Err(e) = db.set_tamper_enabled(enabled, &ts) {
                return IpcResponse::err("DB_ERROR", e.to_string(), false);
            }
            record_audit_event(
                &db,
                &ts,
                now_unix,
                "service",
                if enabled { "info" } else { "critical" },
                if enabled {
                    "Защита от несанкционированных изменений включена"
                } else {
                    "Защита от несанкционированных изменений приостановлена по PIN-коду"
                },
                "SQLite/tamper_protection",
                &actor,
                "Изменено",
                "settings",
            );
            match tamper::build_tamper_status(&db, now_unix) {
                Ok(status) => IpcResponse::ok(serde_json::to_value(status).unwrap_or_default()),
                Err(e) => IpcResponse::err("DB_ERROR", e, false),
            }
        }

        IpcRequest::VerifyTamperPin { pin } => {
            let pin_guard = Zeroizing::new(pin);
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let rec = match db.ensure_tamper_record(tamper::generate_install_salt) {
                Ok(r) => r,
                Err(e) => return IpcResponse::err("DB_ERROR", e.to_string(), false),
            };
            if rec.pin_hash.is_none() {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "PIN-код защиты от изменений ещё не задан",
                    false,
                );
            }
            if let Some(denied) = enforce_tamper_pin(
                &db,
                Some(pin_guard.as_str()),
                false,
                now_unix,
                &ts,
                "Проверка PIN-кода защиты от изменений",
                "SQLite/tamper_protection",
                &actor,
                "settings",
            ) {
                return denied;
            }
            record_audit_event(
                &db,
                &ts,
                now_unix,
                "service",
                "info",
                "Успешная проверка PIN-кода защиты от изменений",
                "SQLite/tamper_protection",
                &actor,
                "Разрешено",
                "settings",
            );
            let status = tamper::build_tamper_status(&db, now_unix).ok();
            IpcResponse::ok(serde_json::json!({
                "valid": true,
                "status": status,
            }))
        }

        IpcRequest::SetShieldState {
            shield,
            enabled,
            pin,
        } => {
            let Some((label, target_section)) = shield_label(&shield) else {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Неизвестный идентификатор модуля защиты",
                    false,
                );
            };
            let pin_guard = pin.map(Zeroizing::new);
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };

            if !enabled {
                if let Some(denied) = enforce_tamper_pin(
                    &db,
                    pin_guard.as_deref().map(|s| s.as_str()),
                    true,
                    now_unix,
                    &ts,
                    &format!("Отключение модуля «{}»", label),
                    &shield,
                    &actor,
                    target_section,
                ) {
                    return denied;
                }
            }

            let setting_key = format!("shield_{}", shield);
            if let Err(e) = db.set_setting(&setting_key, if enabled { "true" } else { "false" }) {
                return IpcResponse::err("DB_ERROR", e.to_string(), false);
            }

            record_audit_event(
                &db,
                &ts,
                now_unix,
                "service",
                if enabled { "info" } else { "critical" },
                &format!(
                    "{}: {}",
                    label,
                    if enabled {
                        "включён"
                    } else {
                        "отключён с подтверждением PIN"
                    }
                ),
                r"HKLM\SYSTEM\CurrentControlSet\Services\isiSecService",
                &actor,
                "Изменено",
                target_section,
            );

            if shield == "realtime_fs_guard" {
                if let Some(ref watcher) = state.realtime_watcher {
                    watcher.set_enabled(enabled);
                }
            }

            IpcResponse::ok(serde_json::json!({
                "shield": shield,
                "enabled": enabled,
                "persisted": true,
            }))
        }

        IpcRequest::GetShieldStates => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            let settings_map = db.get_all_settings().unwrap_or_default();
            let read_bool = |k: &str| {
                settings_map
                    .get(&format!("shield_{}", k))
                    .map_or(true, |v| v == "true")
            };
            IpcResponse::ok(serde_json::json!({
                "realtime_fs_guard": read_bool("realtime_fs_guard"),
                "behavioral_monitor": read_bool("behavioral_monitor"),
                "ransomware_folder_shield": read_bool("ransomware_folder_shield"),
                "web_extension_shield": read_bool("web_extension_shield"),
                "self_protection_locked": read_bool("self_protection_locked"),
            }))
        }

        IpcRequest::GetRealtimeAlerts => {
            let (enabled, watched_roots, alerts) = if let Some(ref watcher) = state.realtime_watcher {
                (
                    watcher.is_enabled(),
                    watcher.watched_roots(),
                    watcher.list_alerts(),
                )
            } else {
                (false, Vec::new(), Vec::new())
            };
            IpcResponse::ok(serde_json::json!({
                "enabled": enabled,
                "watched_roots": watched_roots,
                "alerts": alerts,
            }))
        }

        IpcRequest::SyncWatchRoots { user_roots } => {
            if user_roots.len() > 8 {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Превышено допустимое число отслеживаемых папок (макс. 8)",
                    false,
                );
            }
            let mut valid_roots = Vec::with_capacity(user_roots.len());
            for raw in user_roots {
                let clean = match validate_local_path_str(&raw, 512, false) {
                    Ok(p) => p,
                    Err(err) => return IpcResponse::err("VALIDATION_ERROR", err, false),
                };
                let norm = clean.replace('/', "\\").to_ascii_lowercase();
                let trimmed = norm.trim_end_matches('\\');
                if trimmed.is_empty()
                    || trimmed.len() <= 2
                    || trimmed == "c:"
                    || trimmed == r"c:\windows"
                    || trimmed == r"c:\windows\system32"
                    || trimmed == "/etc"
                    || trimmed == "/usr"
                {
                    return IpcResponse::err(
                        "VALIDATION_ERROR",
                        "Мониторинг корневых и критических системных каталогов ОС запрещён",
                        false,
                    );
                }
                let pb = PathBuf::from(&clean);
                if let Ok(meta) = std::fs::symlink_metadata(&pb) {
                    if meta.file_type().is_symlink() {
                        return IpcResponse::err(
                            "VALIDATION_ERROR",
                            "Символические ссылки в списке мониторинга запрещены",
                            false,
                        );
                    }
                    if meta.is_dir() {
                        valid_roots.push(pb);
                    }
                }
            }
            let active_roots = if let Some(ref watcher) = state.realtime_watcher {
                watcher.update_watched_roots(valid_roots)
            } else {
                Vec::new()
            };
            IpcResponse::ok(serde_json::json!({
                "watched_roots": active_roots,
            }))
        }

        IpcRequest::DismissRealtimeAlert { id } => {
            if !is_valid_id(&id) {
                return IpcResponse::err(
                    "VALIDATION_ERROR",
                    "Некорректный идентификатор оповещения реального времени",
                    false,
                );
            }
            let Some(ref watcher) = state.realtime_watcher else {
                return IpcResponse::err(
                    "UNAVAILABLE",
                    "Наблюдатель файловой системы не инициализирован",
                    false,
                );
            };
            if !watcher.dismiss_alert(&id) {
                return IpcResponse::err(
                    "NOT_FOUND",
                    "Оповещение с указанным идентификатором не найдено",
                    false,
                );
            }
            IpcResponse::ok(serde_json::json!({
                "id": id,
                "status": "dismissed",
            }))
        }

        IpcRequest::GetSystemEvents { limit } => {
            let Ok(db) = state.db.lock() else {
                return IpcResponse::err("DB_LOCK_ERROR", "Ошибка блокировки базы данных", true);
            };
            match db.list_security_events(limit.unwrap_or(50)) {
                Ok(events) => IpcResponse::ok(serde_json::json!({ "events": events })),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string(), false),
            }
        }
    }
}

/// Читает length-prefixed JSON кадр: `[4-byte LE u32 len][UTF-8 JSON]`, до 1 MiB.
pub async fn read_framed_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, IpcResponse> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if is_graceful_disconnect(&e) => return Ok(None),
        Err(e) => {
            return Err(IpcResponse::err(
                "IO_READ_ERROR",
                format!("Ошибка чтения заголовка кадра: {}", e),
                true,
            ))
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcResponse::err(
            "EMPTY_FRAME",
            "Пустое IPC-сообщение недопустимо",
            false,
        ));
    }
    if len > MAX_IPC_MESSAGE_BYTES {
        return Err(IpcResponse::err(
            "FRAME_TOO_LARGE",
            format!(
                "Размер IPC-сообщения ({} байт) превышает максимум 1 МиБ",
                len
            ),
            false,
        ));
    }

    let mut payload = vec![0u8; len];
    match tokio::time::timeout(timeout, reader.read_exact(&mut payload)).await {
        Ok(Ok(_)) => Ok(Some(payload)),
        Ok(Err(e)) if is_graceful_disconnect(&e) => Ok(None),
        Ok(Err(e)) => Err(IpcResponse::err(
            "IO_READ_ERROR",
            format!("Ошибка чтения тела IPC-сообщения: {}", e),
            true,
        )),
        Err(_) => Err(IpcResponse::err(
            "READ_TIMEOUT",
            "Таймаут чтения тела IPC-сообщения",
            true,
        )),
    }
}

/// Записывает length-prefixed JSON кадр: `[4-byte LE u32 len][UTF-8 JSON]`, до 1 MiB.
pub async fn write_framed_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &IpcResponse,
    timeout: Duration,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(response).unwrap_or_else(|_| {
        br#"{"ok":false,"payload":null,"error":"Serialization error","error_detail":{"code":"INTERNAL_ERROR","message":"Serialization error","retryable":false}}"#.to_vec()
    });
    if encoded.len() > MAX_IPC_MESSAGE_BYTES {
        let fallback = IpcResponse::err(
            "RESPONSE_TOO_LARGE",
            "Размер ответа службы превышает 1 МиБ",
            false,
        );
        encoded = serde_json::to_vec(&fallback).unwrap_or_default();
    }

    let len_bytes = (encoded.len() as u32).to_le_bytes();
    let write_future = async {
        writer.write_all(&len_bytes).await?;
        writer.write_all(&encoded).await?;
        writer.flush().await
    };

    match tokio::time::timeout(timeout, write_future).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Таймаут записи ответа в IPC-канал",
        )),
    }
}

fn is_graceful_disconnect(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    ) || matches!(err.raw_os_error(), Some(109) | Some(232) | Some(233))
}

/// Обрабатывает одно клиентское соединение с length-prefixed JSON framing, таймаутами и graceful disconnect.
pub async fn handle_framed_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<ServiceState>,
    caller: CallerIdentity,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let actor = caller.actor_label();
    tracing::debug!(caller = %actor, "Новое IPC-подключение");

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let read_fut = read_framed_bytes(&mut stream, REQUEST_READ_TIMEOUT);
        let frame_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                break;
            }
            res = read_fut => res,
        };

        let raw_bytes = match frame_res {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                tracing::debug!(caller = %actor, "Клиент корректно отключился от IPC");
                break;
            }
            Err(err_resp) => {
                let fatal = matches!(
                    err_resp.error_detail.as_ref().map(|d| d.code.as_str()),
                    Some("FRAME_TOO_LARGE" | "READ_TIMEOUT" | "IO_READ_ERROR")
                );
                let _ = write_framed_response(&mut stream, &err_resp, RESPONSE_WRITE_TIMEOUT).await;
                if fatal {
                    tracing::warn!(caller = %actor, code = ?err_resp.error_detail.as_ref().map(|d| &d.code), "Закрытие IPC-соединения из-за нарушения кадрирования");
                    break;
                }
                continue;
            }
        };

        let response = match serde_json::from_slice::<IpcRequest>(&raw_bytes) {
            Ok(req) => {
                let method = req.method_name();
                let resp = dispatch_request(req, Arc::clone(&state), caller.clone()).await;
                tracing::info!(
                    caller = %actor,
                    method = method,
                    ok = resp.ok,
                    error_code = ?resp.error_detail.as_ref().map(|d| &d.code),
                    "Обработан IPC-запрос"
                );
                resp
            }
            Err(parse_err) => {
                tracing::warn!(caller = %actor, error = %parse_err, "Некорректный JSON в IPC-запросе");
                IpcResponse::err(
                    "INVALID_JSON",
                    format!("Некорректный формат IPC-запроса: {}", parse_err),
                    false,
                )
            }
        };

        if let Err(write_err) =
            write_framed_response(&mut stream, &response, RESPONSE_WRITE_TIMEOUT).await
        {
            if !is_graceful_disconnect(&write_err) {
                tracing::warn!(caller = %actor, error = %write_err, "Ошибка записи ответа в IPC-канал");
            }
            break;
        }
    }
}

/// Удобная вспомогательная запись для хранения тестовых записей карантина через ServiceState.
pub fn insert_quarantine_record_for_test(
    state: &ServiceState,
    rec: &QuarantineRecord,
) -> Result<(), String> {
    let db = state
        .db
        .lock()
        .map_err(|_| "DB mutex poisoned".to_string())?;
    db.insert_quarantine(rec).map_err(|e| e.to_string())
}

#[cfg(windows)]
mod win_security {
    use super::{CallerIdentity, NAMED_PIPE_SDDL};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, FALSE, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, DuplicateToken, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY,
        WELL_KNOWN_SID_TYPE, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, SECURITY_MAX_SID_SIZE,
    };
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct PipeSecurityDescriptor(PSECURITY_DESCRIPTOR);
    impl Drop for PipeSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    pub fn build_pipe_security_attributes(
    ) -> Result<(PipeSecurityDescriptor, SECURITY_ATTRIBUTES), String> {
        let sddl_w: Vec<u16> = OsStr::new(NAMED_PIPE_SDDL)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW: {}", e))?;
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        Ok((PipeSecurityDescriptor(sd), attrs))
    }

    pub fn create_secure_pipe_instance(
        pipe_path: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, String> {
        let (_sd_guard, mut sec_attrs) = build_pipe_security_attributes()?;
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);

        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_path,
                (&mut sec_attrs as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
        .map_err(|e| format!("Не удалось создать Named Pipe {}: {}", pipe_path, e))
    }

    fn token_has_sid(imp_token: HANDLE, sid_type: WELL_KNOWN_SID_TYPE) -> Result<bool, String> {
        let mut sid_size = SECURITY_MAX_SID_SIZE;
        let mut buf = vec![0u8; sid_size as usize];
        let psid = PSID(buf.as_mut_ptr() as *mut core::ffi::c_void);
        unsafe {
            CreateWellKnownSid(sid_type, None, Some(psid), &mut sid_size)
                .map_err(|e| format!("CreateWellKnownSid: {}", e))?;
            let mut is_member = FALSE;
            CheckTokenMembership(Some(imp_token), psid, &mut is_member)
                .map_err(|e| format!("CheckTokenMembership: {}", e))?;
            Ok(is_member.as_bool())
        }
    }

    /// Проверяет личность и привилегии клиента Named Pipe через GetNamedPipeClientProcessId + OpenProcessToken + CheckTokenMembership.
    pub fn inspect_named_pipe_caller(server: &NamedPipeServer) -> Result<CallerIdentity, String> {
        let pipe_handle = HANDLE(server.as_raw_handle() as *mut core::ffi::c_void);
        let mut client_pid: u32 = 0;
        unsafe {
            GetNamedPipeClientProcessId(pipe_handle, &mut client_pid)
                .map_err(|e| format!("GetNamedPipeClientProcessId: {}", e))?;
        }
        if client_pid == 0 {
            return Err("Некорректный PID клиента Named Pipe (0)".into());
        }

        let proc_handle = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid)
                .map_err(|e| format!("OpenProcess(pid={}): {}", client_pid, e))?
        };
        let proc_guard = OwnedHandle(proc_handle);

        let mut primary_token = HANDLE::default();
        unsafe {
            OpenProcessToken(proc_guard.0, TOKEN_QUERY | TOKEN_DUPLICATE, &mut primary_token)
                .map_err(|e| format!("OpenProcessToken(pid={}): {}", client_pid, e))?;
        }
        let primary_guard = OwnedHandle(primary_token);

        let mut imp_token = HANDLE::default();
        unsafe {
            DuplicateToken(primary_guard.0, SecurityIdentification, &mut imp_token)
                .map_err(|e| format!("DuplicateToken(pid={}): {}", client_pid, e))?;
        }
        let imp_guard = OwnedHandle(imp_token);

        let is_system = token_has_sid(imp_guard.0, WinLocalSystemSid)?;
        let is_admin = token_has_sid(imp_guard.0, WinBuiltinAdministratorsSid)?;
        let is_authenticated = token_has_sid(imp_guard.0, WinAuthenticatedUserSid)?;

        let mut identity = if is_system {
            CallerIdentity::system(client_pid)
        } else if is_admin {
            CallerIdentity::administrator(client_pid)
        } else if is_authenticated {
            CallerIdentity::authenticated_user(client_pid)
        } else {
            CallerIdentity::unprivileged(client_pid)
        };
        identity.is_system = is_system;
        identity.is_admin = is_admin;
        identity.is_authenticated = is_authenticated;
        Ok(identity)
    }
}

#[cfg(windows)]
pub use win_security::inspect_named_pipe_caller;

/// Запускает реальный Windows Named Pipe IPC сервер на указанном пути (например `\\.\pipe\isiSecCoreIPC`).
#[cfg(windows)]
pub async fn run_named_pipe_server(
    pipe_path: &str,
    state: Arc<ServiceState>,
    mut shutdown_rx: watch::Receiver<bool>,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), String> {
    let mut server = win_security::create_secure_pipe_instance(pipe_path, true)?;
    tracing::info!(
        pipe = %pipe_path,
        sddl = %NAMED_PIPE_SDDL,
        "Named Pipe IPC сервер исиSec запущен"
    );
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Получен сигнал остановки Named Pipe сервера");
                    break;
                }
            }
            connect_res = server.connect() => {
                match connect_res {
                    Ok(()) => {
                        let connected_client = server;
                        server = match win_security::create_secure_pipe_instance(pipe_path, false) {
                            Ok(next) => next,
                            Err(err) => {
                                tracing::error!(error = %err, "Не удалось пересоздать экземпляр Named Pipe");
                                break;
                            }
                        };

                        let caller = match win_security::inspect_named_pipe_caller(&connected_client) {
                            Ok(id) => id,
                            Err(err) => {
                                tracing::warn!(error = %err, "Отклонён клиент Named Pipe при проверке PID/токена");
                                drop(connected_client);
                                continue;
                            }
                        };

                        let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                tracing::warn!(caller = %caller.actor_label(), "Достигнут лимит одновременных IPC-подключений");
                                drop(connected_client);
                                continue;
                            }
                        };

                        let task_state = Arc::clone(&state);
                        let task_shutdown = shutdown_rx.clone();
                        active_tasks.spawn(async move {
                            let _permit = permit;
                            handle_framed_stream(connected_client, task_state, caller, task_shutdown).await;
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "Ошибка accept на Named Pipe сервере");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    let drain_deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(drain_deadline);
    loop {
        tokio::select! {
            _ = &mut drain_deadline => {
                active_tasks.abort_all();
                break;
            }
            joined = active_tasks.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Кроссплатформенный Unix socket IPC сервер (для отладки и интеграционных тестов на не-Windows хостах).
#[cfg(not(windows))]
pub async fn run_unix_ipc_server(
    socket_path: &Path,
    state: Arc<ServiceState>,
    caller_override: CallerIdentity,
    mut shutdown_rx: watch::Receiver<bool>,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), String> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)
        .map_err(|e| format!("Не удалось открыть Unix IPC socket {}: {}", socket_path.display(), e))?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let task_state = Arc::clone(&state);
                        let task_caller = caller_override.clone();
                        let task_shutdown = shutdown_rx.clone();
                        active_tasks.spawn(async move {
                            let _permit = permit;
                            handle_framed_stream(stream, task_state, task_caller, task_shutdown).await;
                        });
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Ошибка accept Unix IPC");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }

    let drain_deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(drain_deadline);
    loop {
        tokio::select! {
            _ = &mut drain_deadline => {
                active_tasks.abort_all();
                break;
            }
            joined = active_tasks.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
        }
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}
