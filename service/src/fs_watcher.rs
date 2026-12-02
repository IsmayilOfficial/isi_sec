use isisec_engine::heuristics::calculate_shannon_entropy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEvent {
    pub process_name: String,
    pub pid: u32,
    pub reason: String,
    pub restored_files: Vec<PathBuf>,
}

/// Поведенческий монитор защиты от вымогателей с теневым буфером отката.
/// Отслеживает массовые модификации/шифрование файлов, удаление теневых копий и правки автозапуска.
pub struct BehavioralRollbackGuard {
    protected_folders: Vec<PathBuf>,
    trusted_executables: Vec<PathBuf>,
    shadow_backups: HashMap<PathBuf, Vec<u8>>,
    recent_high_entropy_writes: HashMap<u32, VecDeque<(Instant, PathBuf)>>,
}

impl BehavioralRollbackGuard {
    pub fn new(protected_folders: Vec<PathBuf>, trusted_executables: Vec<PathBuf>) -> Self {
        Self {
            protected_folders,
            trusted_executables,
            shadow_backups: HashMap::new(),
            recent_high_entropy_writes: HashMap::new(),
        }
    }

    pub fn is_in_protected_folder(&self, path: &Path) -> bool {
        self.protected_folders.iter().any(|dir| path.starts_with(dir))
    }

    pub fn is_trusted_process(&self, exe_path: &Path) -> bool {
        self.trusted_executables.iter().any(|t| t == exe_path)
    }

    /// Создает мгновенную резервную копию файла до перезаписи подозрительным процессом.
    pub fn snapshot_before_write(&mut self, path: &Path) {
        if self.is_in_protected_folder(path) && !self.shadow_backups.contains_key(path) {
            if let Ok(bytes) = fs::read(path) {
                if bytes.len() <= 32 * 1024 * 1024 {
                    self.shadow_backups.insert(path.to_path_buf(), bytes);
                }
            }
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
                    if fs::write(&modified_path, original_bytes).is_ok() {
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
