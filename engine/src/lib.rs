pub mod cloud_lookup;
pub mod heuristics;
pub mod sha256_db;
pub mod yara_engine;

use heuristics::{analyze_heuristics, HeuristicReport, SensitivityLevel};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha256_db::{compute_file_sha256_chunked, Sha256Database, CHUNK_SIZE_BYTES};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::System;
use walkdir::WalkDir;
use yara_engine::{YaraEngine, YaraMatch};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub sensitivity: SensitivityLevel,
    pub max_cpu_percent: f32, // По умолчанию <= 15.0% в фоне
    pub cloud_hash_opt_in: bool,
    pub cloud_endpoint: String,
    pub exclusions: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            sensitivity: SensitivityLevel::Balanced,
            max_cpu_percent: 15.0,
            cloud_hash_opt_in: false,
            cloud_endpoint: "https://reputation.isisec.local/v1/hash".into(),
            exclusions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatVerdict {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanResult {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub verdict: ThreatVerdict,
    pub detection_layer: Option<String>,
    pub threat_name: Option<String>,
    pub yara_matches: Vec<YaraMatch>,
    pub heuristic: HeuristicReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressUpdate {
    pub total_files_discovered: u64,
    pub discovery_complete: bool,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub current_file: String,
    pub latest_result: Option<FileScanResult>,
    pub cancelled: bool,
}

/// Неизменяемый снимок баз сигнатур и правил YARA.
/// Позволяет уже запущенным сканированиям завершаться без блокировок и потерь при горячей замене.
#[derive(Debug, Clone)]
pub struct ScannerSnapshot {
    pub sha256_db: Sha256Database,
    pub yara: YaraEngine,
    pub sequence: u64,
}

pub struct ScannerEngine {
    snapshot: RwLock<Arc<ScannerSnapshot>>,
}

impl ScannerEngine {
    pub fn new() -> Self {
        Self::with_snapshot(
            Sha256Database::with_builtin_signatures(),
            YaraEngine::with_default_rules(),
            1,
        )
    }

    pub fn with_snapshot(sha256_db: Sha256Database, yara: YaraEngine, sequence: u64) -> Self {
        let initial = Arc::new(ScannerSnapshot {
            sha256_db,
            yara,
            sequence,
        });
        Self {
            snapshot: RwLock::new(initial),
        }
    }

    /// Возвращает текущую ссылку Arc на снимок баз для безопасного чтения без блокировок во время скана.
    pub fn snapshot(&self) -> Arc<ScannerSnapshot> {
        let guard = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&*guard)
    }

    pub fn version(&self) -> String {
        self.snapshot().sha256_db.version.clone()
    }

    pub fn sequence(&self) -> u64 {
        self.snapshot().sequence
    }

    pub fn signature_count(&self) -> usize {
        self.snapshot().sha256_db.len()
    }

    pub fn yara_rule_count(&self) -> usize {
        self.snapshot().yara.len()
    }

    /// Атомарно заменяет снимок Sha256Database и YaraEngine.
    /// Активные сканирования продолжают работу со своим прежним Arc<ScannerSnapshot> и не прерываются.
    pub fn hot_reload(
        &self,
        sha256_db: Sha256Database,
        yara: YaraEngine,
        sequence: u64,
    ) -> Arc<ScannerSnapshot> {
        let next = Arc::new(ScannerSnapshot {
            sha256_db,
            yara,
            sequence,
        });
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = std::mem::replace(&mut *guard, next);
        prev
    }

    /// Проверяет один файл по всем 4 слоям обнаружения с блочным чтением.
    pub fn scan_file(&self, path: &Path, config: &ScanConfig) -> std::io::Result<FileScanResult> {
        let snap = self.snapshot();
        Self::scan_file_with_snapshot(&snap, path, config)
    }

    /// Проверяет файл против зафиксированного снимка (гарантирует консистентность в потоках).
    pub fn scan_file_with_snapshot(
        snap: &ScannerSnapshot,
        path: &Path,
        config: &ScanConfig,
    ) -> std::io::Result<FileScanResult> {
        // 1. Слой SHA-256 (потоковое чтение блоками по 64 КиБ)
        let (digest, sha256_hex, size_bytes) = compute_file_sha256_chunked(path)?;
        if let Some(entry) = snap.sha256_db.lookup(&digest) {
            return Ok(FileScanResult {
                path: path.to_path_buf(),
                sha256: sha256_hex,
                size_bytes,
                verdict: ThreatVerdict::Malicious,
                detection_layer: Some("SHA-256".into()),
                threat_name: Some(entry.family.clone()),
                yara_matches: Vec::new(),
                heuristic: HeuristicReport {
                    score: 100,
                    shannon_entropy: 0.0,
                    packer_detected: None,
                    suspicious_apis: Vec::new(),
                    double_extension: false,
                    office_macro_risk: false,
                    indicators: vec!["Точное совпадение SHA-256 с базой угроз".into()],
                },
            });
        }

        // Читаем заголовочный/представительный срез файла (до 1 МиБ) блоками для YARA и эвристики
        let mut file = File::open(path)?;
        let sample_cap = (size_bytes as usize).min(1024 * 1024);
        let mut sample = Vec::with_capacity(sample_cap);
        let mut chunk = vec![0u8; CHUNK_SIZE_BYTES];
        while sample.len() < sample_cap {
            let n = file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let take = n.min(sample_cap - sample.len());
            sample.extend_from_slice(&chunk[..take]);
        }

        // 2. Слой YARA
        let yara_matches = snap.yara.scan_bytes(&sample);
        if let Some(first) = yara_matches.first() {
            return Ok(FileScanResult {
                path: path.to_path_buf(),
                sha256: sha256_hex,
                size_bytes,
                verdict: ThreatVerdict::Malicious,
                detection_layer: Some("YARA".into()),
                threat_name: Some(first.rule_name.clone()),
                yara_matches,
                heuristic: analyze_heuristics(path, &sample, config.sensitivity),
            });
        }

        // 3. Слой Эвристики
        let heuristic = analyze_heuristics(path, &sample, config.sensitivity);
        let heur_threshold = match config.sensitivity {
            SensitivityLevel::Basic => 75,
            SensitivityLevel::Balanced => 60,
            SensitivityLevel::Strict => 45,
        };
        if heuristic.score >= heur_threshold {
            return Ok(FileScanResult {
                path: path.to_path_buf(),
                sha256: sha256_hex,
                size_bytes,
                verdict: ThreatVerdict::Suspicious,
                detection_layer: Some("Heuristics".into()),
                threat_name: Some("Heur.Suspicious.Behavior".into()),
                yara_matches,
                heuristic,
            });
        }

        // 4. Слой Опциональной облачной проверки хеша (строго по явному согласию)
        if config.cloud_hash_opt_in {
            if let Ok(Some(cloud)) =
                cloud_lookup::lookup_hash_reputation(&config.cloud_endpoint, &sha256_hex, true)
            {
                if cloud.known_malicious {
                    return Ok(FileScanResult {
                        path: path.to_path_buf(),
                        sha256: sha256_hex,
                        size_bytes,
                        verdict: ThreatVerdict::Malicious,
                        detection_layer: Some("CloudHash".into()),
                        threat_name: Some(cloud.reputation_label),
                        yara_matches,
                        heuristic,
                    });
                }
            }
        }

        Ok(FileScanResult {
            path: path.to_path_buf(),
            sha256: sha256_hex,
            size_bytes,
            verdict: ThreatVerdict::Clean,
            detection_layer: None,
            threat_name: None,
            yara_matches,
            heuristic,
        })
    }

    /// Многопоточное сканирование директории с ограничением нагрузки на ЦП <= max_cpu_percent (15%).
    /// Захватывает Arc<ScannerSnapshot> в начале прохода — горячее обновление баз не роняет активный скан.
    pub fn scan_directory_throttled(
        &self,
        root: &Path,
        config: &ScanConfig,
        cancel_flag: Arc<AtomicBool>,
    ) -> Vec<FileScanResult> {
        self.scan_paths_with_progress(&[root.to_path_buf()], config, cancel_flag, |_| {})
    }

    /// Многопоточное сканирование набора корневых путей с живым прогрессом и мгновенной отменой.
    pub fn scan_paths_with_progress<F>(
        &self,
        roots: &[PathBuf],
        config: &ScanConfig,
        cancel_flag: Arc<AtomicBool>,
        on_progress: F,
    ) -> Vec<FileScanResult>
    where
        F: FnMut(ScanProgressUpdate) + Send,
    {
        let snap = self.snapshot();
        let progress_cb = Mutex::new(on_progress);

        let is_excluded = |path: &Path| -> bool {
            let s = path.to_string_lossy().to_ascii_lowercase();
            config.exclusions.iter().any(|ex| {
                let ex_lower = ex.trim().to_ascii_lowercase();
                if ex_lower.is_empty() {
                    return false;
                }
                if ex_lower.starts_with('.') {
                    s.ends_with(&ex_lower)
                } else {
                    s.starts_with(&ex_lower)
                }
            })
        };

        let mut seen_files: HashSet<PathBuf> = HashSet::new();
        let mut files: Vec<PathBuf> = Vec::new();
        let mut seen_roots: HashSet<PathBuf> = HashSet::new();

        for root in roots {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            let Ok(root_meta) = std::fs::symlink_metadata(root) else {
                continue;
            };
            if root_meta.file_type().is_symlink() {
                continue;
            }
            let canonical_or_raw = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            if !seen_roots.insert(canonical_or_raw) {
                continue;
            }

            if root_meta.is_file() {
                if !is_excluded(root) && seen_files.insert(root.to_path_buf()) {
                    files.push(root.to_path_buf());
                }
                continue;
            }

            for entry_res in WalkDir::new(root).follow_links(false) {
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.into_path();
                if is_excluded(&path) {
                    continue;
                }
                if seen_files.insert(path.clone()) {
                    files.push(path);
                    if files.len() % 32 == 0 {
                        if let Ok(mut cb) = progress_cb.lock() {
                            cb(ScanProgressUpdate {
                                total_files_discovered: files.len() as u64,
                                discovery_complete: false,
                                files_scanned: 0,
                                threats_found: 0,
                                current_file: files
                                    .last()
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_default(),
                                latest_result: None,
                                cancelled: false,
                            });
                        }
                    }
                }
            }
        }

        let total_discovered = files.len() as u64;
        if cancel_flag.load(Ordering::Relaxed) {
            if let Ok(mut cb) = progress_cb.lock() {
                cb(ScanProgressUpdate {
                    total_files_discovered: total_discovered,
                    discovery_complete: true,
                    files_scanned: 0,
                    threats_found: 0,
                    current_file: String::new(),
                    latest_result: None,
                    cancelled: true,
                });
            }
            return Vec::new();
        }

        if let Ok(mut cb) = progress_cb.lock() {
            cb(ScanProgressUpdate {
                total_files_discovered: total_discovered,
                discovery_complete: true,
                files_scanned: 0,
                threats_found: 0,
                current_file: files
                    .first()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                latest_result: None,
                cancelled: false,
            });
        }

        if files.is_empty() {
            return Vec::new();
        }

        // Ограничиваем число потоков пула для соблюдения квоты <= 15% ЦП
        let safe_max_cpu = if config.max_cpu_percent.is_finite() {
            config.max_cpu_percent.clamp(5.0, 100.0)
        } else {
            15.0
        };
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let target_threads = ((cpu_count as f32) * (safe_max_cpu / 100.0))
            .ceil()
            .clamp(1.0, cpu_count as f32) as usize;

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(target_threads)
            .build()
            .expect("Создание пула потоков исиSec");

        let files_scanned_counter = AtomicU64::new(0);
        let threats_counter = AtomicU64::new(0);
        let sys_sampler = Mutex::new(System::new());

        let collected = pool.install(|| {
            files
                .par_iter()
                .filter_map(|file_path| {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return None;
                    }
                    let start = Instant::now();
                    let scan_res = Self::scan_file_with_snapshot(&snap, file_path, config).ok();
                    let elapsed = start.elapsed();

                    if cancel_flag.load(Ordering::Relaxed) {
                        return None;
                    }

                    let scanned_now = files_scanned_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    let threats_now = if let Some(ref res) = scan_res {
                        if !matches!(res.verdict, ThreatVerdict::Clean) {
                            threats_counter.fetch_add(1, Ordering::Relaxed) + 1
                        } else {
                            threats_counter.load(Ordering::Relaxed)
                        }
                    } else {
                        threats_counter.load(Ordering::Relaxed)
                    };

                    if let Ok(mut cb) = progress_cb.lock() {
                        cb(ScanProgressUpdate {
                            total_files_discovered: total_discovered,
                            discovery_complete: true,
                            files_scanned: scanned_now,
                            threats_found: threats_now,
                            current_file: file_path.to_string_lossy().to_string(),
                            latest_result: scan_res.clone(),
                            cancelled: cancel_flag.load(Ordering::Relaxed),
                        });
                    }

                    // Программный троттлинг (duty-cycle pacing) при превышении квоты CPU
                    if scanned_now % 8 == 0 && !cancel_flag.load(Ordering::Relaxed) {
                        if let Ok(mut sys) = sys_sampler.lock() {
                            sys.refresh_cpu_usage();
                            if sys.global_cpu_usage() > safe_max_cpu {
                                let sleep_ms = (elapsed.as_millis() as u64).clamp(5, 45);
                                thread::sleep(Duration::from_millis(sleep_ms));
                            }
                        }
                    }

                    scan_res
                })
                .collect()
        });

        collected
    }
}

impl Default for ScannerEngine {
    fn default() -> Self {
        Self::new()
    }
}
