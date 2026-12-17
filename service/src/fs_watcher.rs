use isisec_engine::heuristics::calculate_shannon_entropy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_SHADOW_SINGLE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SHADOW_ENTRIES: usize = 64;
const MAX_SHADOW_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_TRACKED_PIDS: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEvent {
    pub process_name: String,
    pub pid: u32,
    pub reason: String,
    pub restored_files: Vec<PathBuf>,
}

/// Поведенческий монитор защиты от вымогателей с ограниченным по памяти теневым буфером отката.
/// Отслеживает массовые модификации/шифрование файлов, удаление теневых копий и правки автозапуска.
pub struct BehavioralRollbackGuard {
    protected_folders: Vec<PathBuf>,
    trusted_executables: Vec<PathBuf>,
    shadow_backups: HashMap<PathBuf, Vec<u8>>,
    shadow_order: VecDeque<PathBuf>,
    shadow_total_bytes: usize,
    recent_high_entropy_writes: HashMap<u32, VecDeque<(Instant, PathBuf)>>,
}

impl BehavioralRollbackGuard {
    pub fn new(protected_folders: Vec<PathBuf>, trusted_executables: Vec<PathBuf>) -> Self {
        Self {
            protected_folders,
            trusted_executables,
            shadow_backups: HashMap::new(),
            shadow_order: VecDeque::new(),
            shadow_total_bytes: 0,
            recent_high_entropy_writes: HashMap::new(),
        }
    }

    pub fn is_in_protected_folder(&self, path: &Path) -> bool {
        self.protected_folders.iter().any(|dir| path.starts_with(dir))
    }

    pub fn is_trusted_process(&self, exe_path: &Path) -> bool {
        self.trusted_executables.iter().any(|t| t == exe_path)
    }

    fn evict_oldest_shadow(&mut self) -> bool {
        while let Some(oldest_path) = self.shadow_order.pop_front() {
            if let Some(removed) = self.shadow_backups.remove(&oldest_path) {
                self.shadow_total_bytes = self.shadow_total_bytes.saturating_sub(removed.len());
                return true;
            }
        }
        false
    }

    /// Создает мгновенную резервную копию файла до перезаписи подозрительным процессом.
    pub fn snapshot_before_write(&mut self, path: &Path) {
        if !self.is_in_protected_folder(path) || self.shadow_backups.contains_key(path) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SHADOW_SINGLE_FILE_BYTES {
            return;
        }
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        if bytes.len() > MAX_SHADOW_SINGLE_FILE_BYTES as usize {
            return;
        }

        while self.shadow_backups.len() >= MAX_SHADOW_ENTRIES
            || self.shadow_total_bytes.saturating_add(bytes.len()) > MAX_SHADOW_TOTAL_BYTES
        {
            if !self.evict_oldest_shadow() {
                break;
            }
        }

        if self.shadow_total_bytes.saturating_add(bytes.len()) <= MAX_SHADOW_TOTAL_BYTES {
            self.shadow_total_bytes += bytes.len();
            self.shadow_order.push_back(path.to_path_buf());
            self.shadow_backups.insert(path.to_path_buf(), bytes);
        }
    }

    /// Проверяет всплеск записи высокоэнтропийных блоков в защищенных папках (>= 5 файлов за 3 сек).
    pub fn inspect_write_burst(
        &mut self,
        pid: u32,
        process_name: &str,
        exe_path: &Path,
        target_file: &Path,
        written_sample: &[u8],
    ) -> Option<RollbackEvent> {
        if self.is_trusted_process(exe_path) {
            return None;
        }

        let entropy = calculate_shannon_entropy(written_sample);
        if entropy < 7.2 && !self.is_in_protected_folder(target_file) {
            return None;
        }

        let now = Instant::now();
        if !self.recent_high_entropy_writes.contains_key(&pid)
            && self.recent_high_entropy_writes.len() >= MAX_TRACKED_PIDS
        {
            self.recent_high_entropy_writes.retain(|_, q| {
                q.back()
                    .map_or(false, |(ts, _)| now.duration_since(*ts) <= Duration::from_secs(3))
            });
            if self.recent_high_entropy_writes.len() >= MAX_TRACKED_PIDS {
                if let Some(&evict_pid) = self.recent_high_entropy_writes.keys().next() {
                    self.recent_high_entropy_writes.remove(&evict_pid);
                }
            }
        }

        let queue = self.recent_high_entropy_writes.entry(pid).or_default();
        queue.push_back((now, target_file.to_path_buf()));

        while let Some((ts, _)) = queue.front() {
            if now.duration_since(*ts) > Duration::from_secs(3) {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= 5 {
            let mut restored = Vec::new();
            for (_, modified_path) in queue.drain(..) {
                if let Some(original_bytes) = self.shadow_backups.remove(&modified_path) {
                    self.shadow_total_bytes =
                        self.shadow_total_bytes.saturating_sub(original_bytes.len());
                    let is_symlink = fs::symlink_metadata(&modified_path)
                        .map_or(false, |m| m.file_type().is_symlink());
                    if !is_symlink && fs::write(&modified_path, original_bytes).is_ok() {
                        restored.push(modified_path);
                    }
                }
            }
            return Some(RollbackEvent {
                process_name: process_name.to_string(),
                pid,
                reason: "Массовое шифрование/модификация файлов в защищённых папках".into(),
                restored_files: restored,
            });
        }

        None
    }

    /// Проверяет командную строку процесса на попытку удаления теневых копий или скрытого изменения автозапуска.
    pub fn inspect_command_line(cmdline: &str) -> Option<&'static str> {
        let lower = cmdline.to_ascii_lowercase();
        if (lower.contains("vssadmin") && lower.contains("delete") && lower.contains("shadows"))
            || (lower.contains("wmic") && lower.contains("shadowcopy") && lower.contains("delete"))
            || (lower.contains("bcdedit") && lower.contains("recoveryenabled") && lower.contains("no"))
        {
            return Some("Блокирована попытка удаления теневых копий Windows");
        }
        if lower.contains("\\currentversion\\run") && (lower.contains("reg add") || lower.contains("powershell")) {
            return Some("Блокировано несанкционированное изменение автозапуска Windows");
        }
        None
    }
}

use crate::db::{SecurityDatabase, SecurityEventRecord};
use isisec_engine::{ScanConfig, ScannerEngine, ThreatVerdict};
use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_REALTIME_ALERTS: usize = 100;
const REALTIME_EVENT_DEBOUNCE: Duration = Duration::from_millis(350);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealtimeDetectionAlert {
    pub id: String,
    pub path: String,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub verdict: String,
    pub threat_name: String,
    pub detection_layer: String,
    pub event_kind: String,
    pub detected_at: String,
    pub status: String, // "pending" | "quarantined" | "dismissed" | "excluded"
    pub quarantine_id: Option<String>,
}

struct WatchQueueItem {
    path: PathBuf,
    event_kind: &'static str,
}

pub struct RealtimeFsWatcher {
    enabled: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    watched_roots: Arc<Mutex<Vec<PathBuf>>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
    alerts: Arc<Mutex<Vec<RealtimeDetectionAlert>>>,
    sender: Option<mpsc::Sender<WatchQueueItem>>,
    worker_handle: Option<JoinHandle<()>>,
}

impl RealtimeFsWatcher {
    pub fn start(
        engine: Arc<ScannerEngine>,
        config: Arc<Mutex<ScanConfig>>,
        db: Option<Arc<Mutex<SecurityDatabase>>>,
        ignored_prefixes: Vec<PathBuf>,
        initial_roots: Vec<PathBuf>,
        initial_enabled: bool,
    ) -> Result<Self, String> {
        let enabled = Arc::new(AtomicBool::new(initial_enabled));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let alerts = Arc::new(Mutex::new(Vec::<RealtimeDetectionAlert>::new()));
        let watched_roots = Arc::new(Mutex::new(Vec::<PathBuf>::new()));

        let (tx, rx) = mpsc::channel::<WatchQueueItem>();
        let cb_tx = tx.clone();
        let cb_enabled = Arc::clone(&enabled);
        let cb_stop = Arc::clone(&stop_flag);

        let notify_watcher = RecommendedWatcher::new(
            move |event_res: notify::Result<Event>| {
                if cb_stop.load(Ordering::Relaxed) || !cb_enabled.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(event) = event_res else {
                    return;
                };
                let kind_label = match event.kind {
                    EventKind::Create(_) => "created",
                    EventKind::Modify(_) => "modified",
                    EventKind::Any => "modified",
                    _ => return,
                };
                for path in event.paths {
                    let _ = cb_tx.send(WatchQueueItem {
                        path,
                        event_kind: kind_label,
                    });
                }
            },
            NotifyConfig::default(),
        )
        .map_err(|e| format!("Не удалось инициализировать системный наблюдатель ФС: {}", e))?;

        let worker_enabled = Arc::clone(&enabled);
        let worker_stop = Arc::clone(&stop_flag);
        let worker_alerts = Arc::clone(&alerts);
        let worker_handle = thread::Builder::new()
            .name("isisec-fs-watcher".into())
            .spawn(move || {
                let mut recent_scans: HashMap<PathBuf, Instant> = HashMap::new();
                while let Ok(item) = rx.recv() {
                    if worker_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if !worker_enabled.load(Ordering::Relaxed) {
                        continue;
                    }

                    // Короткий debounce повторных событий Create/Modify для одного файла
                    let now_inst = Instant::now();
                    if let Some(prev) = recent_scans.get(&item.path) {
                        if now_inst.duration_since(*prev) < REALTIME_EVENT_DEBOUNCE {
                            continue;
                        }
                    }
                    recent_scans.insert(item.path.clone(), now_inst);
                    if recent_scans.len() > 2048 {
                        recent_scans.retain(|_, ts| now_inst.duration_since(*ts) < Duration::from_secs(10));
                    }

                    // Игнорируем служебные каталоги (карантин, БД, логи) для предотвращения циклов
                    let lower_path = item.path.to_string_lossy().to_ascii_lowercase();
                    if ignored_prefixes.iter().any(|pref| {
                        let p = pref.to_string_lossy().to_ascii_lowercase();
                        !p.is_empty() && lower_path.starts_with(&p)
                    }) {
                        continue;
                    }
                    if lower_path.ends_with(".isq") {
                        continue;
                    }

                    let Ok(meta) = fs::symlink_metadata(&item.path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }

                    let cfg_snapshot = match config.lock() {
                        Ok(c) => c.clone(),
                        Err(_) => continue,
                    };

                    if cfg_snapshot.exclusions.iter().any(|ex| {
                        let ex_l = ex.trim().to_ascii_lowercase();
                        if ex_l.is_empty() {
                            return false;
                        }
                        if ex_l.starts_with('.') {
                            lower_path.ends_with(&ex_l)
                        } else {
                            lower_path.starts_with(&ex_l)
                        }
                    }) {
                        continue;
                    }

                    // Файлы, только что созданные в ФС, могут кратковременно удерживаться процессом записи
                    let scan_result = match engine.scan_file(&item.path, &cfg_snapshot) {
                        Ok(r) => r,
                        Err(_) => {
                            thread::sleep(Duration::from_millis(60));
                            match engine.scan_file(&item.path, &cfg_snapshot) {
                                Ok(r) => r,
                                Err(_) => continue,
                            }
                        }
                    };

                    if matches!(scan_result.verdict, ThreatVerdict::Clean) {
                        continue;
                    }

                    let threat_name = scan_result
                        .threat_name
                        .clone()
                        .unwrap_or_else(|| "Обнаружена подозрительная активность".into());
                    let detection_layer = scan_result
                        .detection_layer
                        .clone()
                        .unwrap_or_else(|| "Heuristics".into());
                    let verdict_str = match scan_result.verdict {
                        ThreatVerdict::Malicious => "Malicious",
                        ThreatVerdict::Suspicious => "Suspicious",
                        ThreatVerdict::Clean => "Clean",
                    };
                    let file_name = item
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let detected_at = format!("unix:{}", now_secs);
                    let path_str = item.path.to_string_lossy().to_string();

                    let mut inserted_new = false;
                    if let Ok(mut list) = worker_alerts.lock() {
                        if let Some(existing) = list.iter_mut().find(|a| {
                            a.path.eq_ignore_ascii_case(&path_str)
                                && a.sha256 == scan_result.sha256
                                && a.status == "pending"
                        }) {
                            existing.detected_at = detected_at.clone();
                            existing.event_kind = item.event_kind.to_string();
                        } else {
                            let alert = RealtimeDetectionAlert {
                                id: format!("rt-{}", Uuid::new_v4()),
                                path: path_str.clone(),
                                file_name: file_name.clone(),
                                sha256: scan_result.sha256.clone(),
                                size_bytes: scan_result.size_bytes,
                                verdict: verdict_str.to_string(),
                                threat_name: threat_name.clone(),
                                detection_layer: detection_layer.clone(),
                                event_kind: item.event_kind.to_string(),
                                detected_at: detected_at.clone(),
                                status: "pending".to_string(),
                                quarantine_id: None,
                            };
                            list.insert(0, alert);
                            if list.len() > MAX_REALTIME_ALERTS {
                                list.truncate(MAX_REALTIME_ALERTS);
                            }
                            inserted_new = true;
                        }
                    }

                    // Записываем событие аудита (файл НЕ удаляется автоматически, карантин требует решения или обратимой изоляции)
                    if inserted_new {
                        if let Some(ref db_arc) = db {
                            if let Ok(db_guard) = db_arc.lock() {
                                let sec_event = SecurityEventRecord {
                                    id: format!("srv-{}", Uuid::new_v4()),
                                    timestamp: detected_at.clone(),
                                    category: "file-access".to_string(),
                                    severity: "critical".to_string(),
                                    title: format!(
                                        "Файловый экран обнаружил угрозу «{}» (ожидает помещения в карантин)",
                                        threat_name
                                    ),
                                    target: path_str,
                                    process_name: "isiSecFsWatcher".to_string(),
                                    outcome: "Обнаружено".to_string(),
                                    target_section: "realtime".to_string(),
                                    created_unix: now_secs as i64,
                                };
                                let _ = db_guard.insert_security_event(&sec_event);
                                let _ = db_guard.log_action(
                                    &detected_at,
                                    "realtime",
                                    "isiSecFsWatcher",
                                    &format!("Угроза '{}' в '{}' ({})", threat_name, file_name, item.event_kind),
                                );
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("Не удалось запустить поток файлового экрана: {}", e))?;

        let instance = Self {
            enabled,
            stop_flag,
            watched_roots,
            watcher: Mutex::new(Some(notify_watcher)),
            alerts,
            sender: Some(tx),
            worker_handle: Some(worker_handle),
        };
        instance.update_watched_roots(initial_roots);
        Ok(instance)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn update_watched_roots(&self, candidate_roots: Vec<PathBuf>) -> Vec<String> {
        let mut desired: Vec<PathBuf> = Vec::new();
        let mut seen = HashSet::new();
        for root in candidate_roots {
            let Ok(meta) = fs::symlink_metadata(&root) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let key = root.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                desired.push(root);
            }
        }

        let Ok(mut current_guard) = self.watched_roots.lock() else {
            return Vec::new();
        };
        let Ok(mut watcher_opt) = self.watcher.lock() else {
            return current_guard
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
        };

        if let Some(ref mut w) = *watcher_opt {
            for old in current_guard.iter() {
                if !desired.iter().any(|d| d == old) {
                    let _ = w.unwatch(old);
                }
            }
            let mut active = Vec::new();
            for next_dir in desired {
                if current_guard.iter().any(|old| old == &next_dir) {
                    active.push(next_dir);
                } else if w.watch(&next_dir, RecursiveMode::Recursive).is_ok() {
                    active.push(next_dir);
                }
            }
            *current_guard = active;
        } else {
            *current_guard = desired;
        }

        current_guard
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect()
    }

    pub fn watched_roots(&self) -> Vec<String> {
        self.watched_roots
            .lock()
            .map(|g| g.iter().map(|p| p.to_string_lossy().to_string()).collect())
            .unwrap_or_default()
    }

    pub fn list_alerts(&self) -> Vec<RealtimeDetectionAlert> {
        self.alerts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn mark_alert_quarantined(&self, file_path: &Path, quarantine_id: &str) {
        let target_norm = file_path.to_string_lossy().to_ascii_lowercase();
        if let Ok(mut alerts) = self.alerts.lock() {
            for alert in alerts.iter_mut() {
                if alert.path.to_ascii_lowercase() == target_norm && alert.status == "pending" {
                    alert.status = "quarantined".to_string();
                    alert.quarantine_id = Some(quarantine_id.to_string());
                }
            }
        }
    }

    pub fn mark_alert_excluded(&self, exclusion_value: &str) {
        let ex_l = exclusion_value.trim().to_ascii_lowercase();
        if ex_l.is_empty() {
            return;
        }
        if let Ok(mut alerts) = self.alerts.lock() {
            for alert in alerts.iter_mut() {
                if alert.status == "pending"
                    && (alert.path.to_ascii_lowercase().starts_with(&ex_l)
                        || alert.sha256.to_ascii_lowercase() == ex_l)
                {
                    alert.status = "excluded".to_string();
                }
            }
        }
    }

    pub fn dismiss_alert(&self, alert_id: &str) -> bool {
        if let Ok(mut alerts) = self.alerts.lock() {
            if let Some(target) = alerts.iter_mut().find(|a| a.id == alert_id) {
                if target.status == "pending" {
                    target.status = "dismissed".to_string();
                }
                return true;
            }
        }
        false
    }

    pub fn trigger_scan_event_for_test(&self, path: PathBuf, event_kind: &'static str) {
        if let Some(ref tx) = self.sender {
            let _ = tx.send(WatchQueueItem { path, event_kind });
        }
    }
}

impl Drop for RealtimeFsWatcher {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Закрываем RecommendedWatcher (освобождает cb_tx) и наш основной sender — после этого rx.recv() завершится без блокировки
        if let Ok(mut w) = self.watcher.lock() {
            *w = None;
        }
        self.sender.take();
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "isisec_fswatch_test_{}_{}_{}",
            name,
            std::process::id(),
            ts
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn realtime_watcher_scans_new_and_modified_files_without_auto_deleting() {
        let base = temp_dir("create_modify");
        let downloads = base.join("Downloads");
        let desktop = base.join("Desktop");
        fs::create_dir_all(&downloads).unwrap();
        fs::create_dir_all(&desktop).unwrap();

        let engine = Arc::new(ScannerEngine::new());
        let config = Arc::new(Mutex::new(ScanConfig::default()));
        let watcher = RealtimeFsWatcher::start(
            engine,
            config,
            None,
            Vec::new(),
            vec![downloads.clone(), desktop.clone()],
            true,
        )
        .expect("start watcher");

        // 1. Чистый файл не должен вызывать угрозу
        let clean_file = downloads.join("notes.txt");
        fs::write(&clean_file, b"Harmless user notes.").unwrap();

        // 2. Новый файл с EICAR в Downloads -> обнаруживается и остаётся на месте до карантина
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let dl_eicar = downloads.join("drop_eicar.txt");
        fs::write(&dl_eicar, eicar).unwrap();

        // Небольшая пауза на доставку события notify
        let mut found_created = false;
        for _ in 0..40 {
            let alerts = watcher.list_alerts();
            if alerts.iter().any(|a| a.path.ends_with("drop_eicar.txt")) {
                found_created = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(found_created, "Expected alert for newly created EICAR file");
        assert!(dl_eicar.exists(), "Watcher must never auto-delete user file");

        // 3. Модификация чистого файла в Desktop на EICAR -> обнаруживается
        let mod_target = desktop.join("edited.txt");
        fs::write(&mod_target, b"initial benign content").unwrap();
        thread::sleep(Duration::from_millis(450)); // > debounce
        fs::write(&mod_target, eicar).unwrap();

        let mut found_modified = false;
        for _ in 0..40 {
            let alerts = watcher.list_alerts();
            if alerts.iter().any(|a| a.path.ends_with("edited.txt")) {
                found_modified = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(found_modified, "Expected alert when existing file was modified to EICAR");
        assert!(
            !watcher.list_alerts().iter().any(|a| a.path.ends_with("notes.txt")),
            "Clean file must not trigger alert"
        );

        drop(watcher);
        let _ = fs::remove_dir_all(&base);
    }
}

