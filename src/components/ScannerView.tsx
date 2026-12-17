import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  FileCheck2,
  FileSearch,
  FolderOpen,
  FolderSearch,
  HardDrive,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Square,
  Upload,
  Zap,
} from 'lucide-react';
import type {
  FileScanResult,
  ScanDirectoryFinding,
  ScanHistoryEntry,
  ScanMode,
  SensitivityLevel,
  TrustedPkiCertificate,
} from '../types/antivirus';
import {
  analyzeBufferFourLayers,
  buildTestSampleBytes,
  formatBytes,
} from '../utils/scannerEngine';
import {
  cancelServiceScan,
  fetchQuickScanRoots,
  getServiceScanProgress,
  hasDesktopScanBridge,
  scanModeToHistoryLabel,
  startServiceScan,
  type QuickScanRootInfo,
} from '../utils/scannerService';

interface ScannerViewProps {
  sensitivity: SensitivityLevel;
  cloudOptIn: boolean;
  exclusions: string[];
  trustedCertificates?: TrustedPkiCertificate[];
  isDemoMode?: boolean;
  onQuarantineResult: (result: FileScanResult) => Promise<boolean> | boolean | void;
  onAddExclusion: (value: string) => void;
  onRecordScanSession: (
    mode: 'Быстрое' | 'Полное' | 'Выборочное' | 'Файл (Проводник)',
    filesChecked: number,
    threatsFound: number,
    durationSec: number,
    details?: Pick<ScanHistoryEntry, 'targetPath' | 'directoryFindings' | 'status'>,
  ) => void;
  autoTriggerQuick?: boolean;
  onConsumeAutoTrigger?: () => void;
}

function extractParentDirectory(filePath: string): string {
  const normalized = filePath.replaceAll('/', '\\').trim();
  const idx = normalized.lastIndexOf('\\');
  if (idx > 2) return normalized.slice(0, idx);
  return normalized || 'Неизвестный каталог';
}

function buildFindingsFromResults(results: FileScanResult[]): ScanDirectoryFinding[] {
  const map = new Map<string, ScanDirectoryFinding>();
  for (const item of results) {
    const dir = extractParentDirectory(item.filePath);
    const prev = map.get(dir) ?? { directory: dir, filesChecked: 0, threatsFound: 0 };
    map.set(dir, {
      directory: dir,
      filesChecked: prev.filesChecked + 1,
      threatsFound: prev.threatsFound + (item.verdict !== 'clean' ? 1 : 0),
    });
  }
  return Array.from(map.values());
}

const DEFAULT_QUICK_FOLDER_LABELS = [
  'Загрузки (Downloads)',
  'Рабочий стол (Desktop)',
  'Временные файлы (Temp)',
  'Автозагрузка (Startup)',
];

export function ScannerView({
  sensitivity,
  cloudOptIn,
  trustedCertificates = [],
  isDemoMode: isDemoProp,
  onQuarantineResult,
  onAddExclusion,
  onRecordScanSession,
  autoTriggerQuick = false,
  onConsumeAutoTrigger,
}: ScannerViewProps) {
  const serviceAvailable = hasDesktopScanBridge();
  const isDemoMode = isDemoProp ?? !serviceAvailable;

  const [selectedMode, setSelectedMode] = useState<ScanMode>('quick');
  const [customPath, setCustomPath] = useState('');
  const [quickRoots, setQuickRoots] = useState<QuickScanRootInfo[]>([]);
  const [activeScanRoots, setActiveScanRoots] = useState<string[]>([]);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [isCancelling, setIsCancelling] = useState(false);
  const [scanCancelled, setScanCancelled] = useState(false);
  const [discoveryComplete, setDiscoveryComplete] = useState(true);
  const [progress, setProgress] = useState(0);
  const [totalFilesCount, setTotalFilesCount] = useState(0);
  const [filesScannedCount, setFilesScannedCount] = useState(0);
  const [threatsDetectedCount, setThreatsDetectedCount] = useState(0);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [currentFile, setCurrentFile] = useState('');
  const [results, setResults] = useState<FileScanResult[]>([]);
  const [resultsOmitted, setResultsOmitted] = useState(0);
  const [scanError, setScanError] = useState<string | null>(null);
  const [quarantiningId, setQuarantiningId] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const cancelFileDropRef = useRef(false);
  const pollingTimerRef = useRef<number | null>(null);
  const isMountedRef = useRef(true);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      if (pollingTimerRef.current !== null) {
        window.clearInterval(pollingTimerRef.current);
        pollingTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!serviceAvailable) return;
    let active = true;
    void fetchQuickScanRoots().then((res) => {
      if (active && res.ok) {
        setQuickRoots(res.roots);
      }
    });
    return () => {
      active = false;
    };
  }, [serviceAvailable]);

  const stopPolling = useCallback(() => {
    if (pollingTimerRef.current !== null) {
      window.clearInterval(pollingTimerRef.current);
      pollingTimerRef.current = null;
    }
  }, []);

  const startRealServiceScan = useCallback(
    async (mode: 'quick' | 'full' | 'custom') => {
      setSelectedMode(mode);
      setScanError(null);

      if (!serviceAvailable) {
        setScanError(
          'Сканирование системных папок и дисков недоступно в браузерном режиме DEMO. Запустите настольное приложение с активной службой isiSecService или проверьте отдельный файл во вкладке «Проверка файла (Проводник)».',
        );
        return;
      }

      if (mode === 'custom' && !customPath.trim()) {
        setScanError('Укажите локальный путь к папке или файлу для выборочного сканирования.');
        return;
      }

      stopPolling();
      setIsScanning(true);
      setIsCancelling(false);
      setScanCancelled(false);
      setDiscoveryComplete(false);
      setProgress(0);
      setTotalFilesCount(0);
      setFilesScannedCount(0);
      setThreatsDetectedCount(0);
      setElapsedSeconds(0);
      setCurrentFile('');
      setResults([]);
      setResultsOmitted(0);
      setActiveScanRoots([]);

      const startResp = await startServiceScan({
        mode,
        ...(mode === 'custom' ? { path: customPath.trim() } : {}),
      });

      if (!isMountedRef.current) return;

      if (!startResp.ok || !startResp.scanId) {
        setIsScanning(false);
        setScanError(startResp.error || 'Не удалось запустить сканирование.');
        return;
      }

      const scanId = startResp.scanId;
      setActiveScanId(scanId);
      if (startResp.targetRoots && startResp.targetRoots.length > 0) {
        setActiveScanRoots(startResp.targetRoots);
      }

      let recordedTerminal = false;
      const pollOnce = async () => {
        const tick = await getServiceScanProgress(scanId);
        if (!isMountedRef.current) return;

        if (!tick.ok || !tick.progress) {
          stopPolling();
          setIsScanning(false);
          setIsCancelling(false);
          setActiveScanId(null);
          setScanError(tick.error || 'Потеряна связь со службой во время сканирования.');
          return;
        }

        const p = tick.progress;
        setDiscoveryComplete(p.discoveryComplete);
        setTotalFilesCount(p.totalFiles);
        setFilesScannedCount(p.filesScanned);
        setThreatsDetectedCount(p.threatsFound);
        setProgress(p.progressPercent);
        setElapsedSeconds(p.elapsedSeconds);
        setCurrentFile(p.currentFile);
        setResults(p.results);
        setResultsOmitted(p.resultsOmitted);
        if (p.targetRoots.length > 0) {
          setActiveScanRoots(p.targetRoots);
        }

        if (p.status === 'cancelling') {
          setIsCancelling(true);
        }

        if (p.status === 'completed' || p.status === 'cancelled' || p.status === 'failed') {
          stopPolling();
          setIsScanning(false);
          setIsCancelling(false);
          setActiveScanId(null);

          if (p.status === 'failed') {
            setScanError(p.error || 'Сбой задачи сканирования в службе.');
            return;
          }

          if (p.status === 'cancelled') {
            setScanCancelled(true);
          }

          if (!recordedTerminal) {
            recordedTerminal = true;
            const historyStatus: ScanHistoryEntry['status'] =
              p.status === 'cancelled'
                ? 'Отменено'
                : p.threatsFound > 0
                  ? 'Угрозы изолированы'
                  : 'Завершено';

            onRecordScanSession(
              scanModeToHistoryLabel(p.mode),
              p.filesScanned,
              p.threatsFound,
              Math.max(1, p.elapsedSeconds),
              {
                status: historyStatus,
                targetPath: mode === 'custom' ? customPath.trim() : p.targetRoots[0],
                directoryFindings: p.directoryFindings,
              },
            );
          }
        }
      };

      void pollOnce();
      pollingTimerRef.current = window.setInterval(() => {
        void pollOnce();
      }, 250);
    },
    [customPath, onRecordScanSession, serviceAvailable, stopPolling],
  );

  useEffect(() => {
    if (!autoTriggerQuick) return;
    onConsumeAutoTrigger?.();
    if (!isScanning) {
      void startRealServiceScan('quick');
    }
  }, [autoTriggerQuick, isScanning, onConsumeAutoTrigger, startRealServiceScan]);

  const handleStopScan = async () => {
    if (selectedMode === 'file') {
      cancelFileDropRef.current = true;
      setIsCancelling(true);
      return;
    }

    if (!activeScanId) {
      stopPolling();
      setIsScanning(false);
      setIsCancelling(false);
      setScanCancelled(true);
      return;
    }

    setIsCancelling(true);
    const res = await cancelServiceScan(activeScanId);
    if (!isMountedRef.current) return;
    if (!res.ok) {
      setScanError(res.error || 'Не удалось отправить запрос отмены в службу.');
      setIsCancelling(false);
    }
  };

  const handleRealFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setSelectedMode('file');
    setScanError(null);
    setIsScanning(true);
    setIsCancelling(false);
    setScanCancelled(false);
    setDiscoveryComplete(true);
    cancelFileDropRef.current = false;
    setProgress(0);
    setTotalFilesCount(fileList.length);
    setFilesScannedCount(0);
    setThreatsDetectedCount(0);
    setElapsedSeconds(0);
    setResultsOmitted(0);

    const start = performance.now();
    const newResults: FileScanResult[] = [];
    let liveThreats = 0;

    for (let i = 0; i < fileList.length; i++) {
      if (cancelFileDropRef.current) break;
      const file = fileList[i];
      const desktopBridge = (window as unknown as {
        isiSecBridge?: { getPathForFile?: (f: File) => string };
      }).isiSecBridge;
      const diskPath = desktopBridge?.getPathForFile?.(file) || '';
      setCurrentFile(diskPath || file.name);
      const buffer = new Uint8Array(await file.arrayBuffer());
      const res = await analyzeBufferFourLayers({
        fileName: file.name,
        filePath: diskPath || `DEMO://${file.name}`,
        bytes: buffer,
        sensitivity,
        cloudOptIn,
        trustedCertificates,
      });
      newResults.push(res);
      if (res.verdict !== 'clean') {
        liveThreats += 1;
      }
      setFilesScannedCount(i + 1);
      setThreatsDetectedCount(liveThreats);
      setProgress(Math.round(((i + 1) / fileList.length) * 100));
      setResults((prev) => [res, ...prev]);
      setElapsedSeconds(Math.max(1, Math.round((performance.now() - start) / 1000)));
    }

    const durationSec = Math.max(1, Math.round((performance.now() - start) / 1000));
    setElapsedSeconds(durationSec);
    setIsScanning(false);
    setIsCancelling(false);
    if (!cancelFileDropRef.current) {
      onRecordScanSession('Файл (Проводник)', newResults.length, liveThreats, durationSec, {
        status: liveThreats > 0 ? 'Угрозы изолированы' : 'Завершено',
        targetPath: newResults[0] ? extractParentDirectory(newResults[0].filePath) : undefined,
        directoryFindings: buildFindingsFromResults(newResults),
      });
    } else {
      setScanCancelled(true);
      onRecordScanSession('Файл (Проводник)', newResults.length, liveThreats, durationSec, {
        status: 'Отменено',
        targetPath: newResults[0] ? extractParentDirectory(newResults[0].filePath) : undefined,
        directoryFindings: buildFindingsFromResults(newResults),
      });
    }
  };

  const handleRunTestSample = async (
    kind: 'eicar' | 'double_ext' | 'macro' | 'packed' | 'clean',
  ) => {
    setSelectedMode('file');
    setScanError(null);
    setIsScanning(true);
    setIsCancelling(false);
    setScanCancelled(false);
    setDiscoveryComplete(true);
    setProgress(35);
    setTotalFilesCount(1);
    setFilesScannedCount(0);
    setThreatsDetectedCount(0);
    setElapsedSeconds(0);
    const sample = buildTestSampleBytes(kind);
    setCurrentFile(sample.filePath);

    await new Promise((r) => setTimeout(r, 120));
    const res = await analyzeBufferFourLayers({
      ...sample,
      sensitivity,
      cloudOptIn,
      trustedCertificates,
    });
    const threatFound = res.verdict === 'clean' ? 0 : 1;
    setResults((prev) => [res, ...prev]);
    setFilesScannedCount(1);
    setThreatsDetectedCount(threatFound);
    setElapsedSeconds(1);
    setProgress(100);
    setIsScanning(false);
    onRecordScanSession('Файл (Проводник)', 1, threatFound, 1, {
      status: threatFound > 0 ? 'Угрозы изолированы' : 'Завершено',
      targetPath: extractParentDirectory(res.filePath),
      directoryFindings: buildFindingsFromResults([res]),
    });
  };

  const quickRootsToShow =
    quickRoots.length > 0
      ? quickRoots
      : activeScanRoots.length > 0 && selectedMode === 'quick'
        ? activeScanRoots.map((p, idx) => ({
            label: DEFAULT_QUICK_FOLDER_LABELS[idx] || `Каталог ${idx + 1}`,
            path: p,
          }))
        : DEFAULT_QUICK_FOLDER_LABELS.map((label) => ({
            label,
            path: isDemoMode
              ? 'Недоступно в браузере (DEMO)'
              : 'Определяется службой Windows для активного пользователя',
          }));

  return (
    <div className="space-y-6">
      {isDemoMode && (
        <div className="rounded-xl border border-amber-300 dark:border-amber-800/80 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 flex items-start gap-3 text-xs text-amber-900 dark:text-amber-200">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
          <div className="space-y-1">
            <div className="font-semibold">
              DEMO · Браузерный режим без системной службы Windows (isiSecService)
            </div>
            <p className="text-amber-800/90 dark:text-amber-200/80">
              Сканирование дисков и системных папок (Быстрая / Полная / Выборочная проверка) отключено,
              пока приложение не запущено под Electron с подключённой службой. Во вкладке «Проверка файла»
              доступен локальный 4-слойный разбор загруженных файлов и тестовых образцов.
            </p>
          </div>
        </div>
      )}

      {/* Выбор режима сканирования */}
      <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          {
            id: 'quick' as const,
            title: 'Быстрое сканирование',
            subtitle: 'Downloads, Desktop, Temp и Startup текущего пользователя',
            icon: Zap,
          },
          {
            id: 'full' as const,
            title: 'Полное сканирование',
            subtitle: 'Все локальные тома Windows через службу isiSecService',
            icon: HardDrive,
          },
          {
            id: 'custom' as const,
            title: 'Выборочная папка',
            subtitle: 'Указанный локальный каталог или файл',
            icon: FolderSearch,
          },
          {
            id: 'file' as const,
            title: 'Проверка файла (Проводник)',
            subtitle: 'Drag & Drop и контрольные тесты EICAR / эвристики',
            icon: FileSearch,
          },
        ].map((card) => {
          const Icon = card.icon;
          const active = selectedMode === card.id;
          return (
            <button
              key={card.id}
              type="button"
              disabled={isScanning}
              onClick={() => {
                setScanError(null);
                setSelectedMode(card.id);
              }}
              className={`text-left rounded-xl p-4 border transition-colors disabled:opacity-70 ${
                active
                  ? 'bg-white dark:bg-[#232833] border-[#0067C0] dark:border-[#4CC2FF]'
                  : 'bg-white dark:bg-[#1C2028] border-slate-200/90 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-[#202530]'
              }`}
            >
              <Icon
                className={`w-5 h-5 mb-2.5 ${
                  active
                    ? 'text-[#0067C0] dark:text-[#4CC2FF]'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              />
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {card.title}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                {card.subtitle}
              </div>
            </button>
          );
        })}
      </section>

      {/* Панель запуска и область Drag & Drop */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        {selectedMode === 'quick' && (
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-[#151820] p-3.5 space-y-2">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              <FolderOpen className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
              <span>Области быстрой проверки (профиль вошедшего пользователя):</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
              {quickRootsToShow.map((root) => (
                <div
                  key={root.label}
                  className="rounded-md bg-white dark:bg-[#1C2028] border border-slate-200/70 dark:border-slate-800 px-3 py-1.5"
                >
                  <div className="font-medium text-slate-800 dark:text-slate-200">
                    {root.label}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {root.path}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {selectedMode === 'custom' && (
          <div className="flex flex-col sm:flex-row gap-3">
            <label className="sr-only" htmlFor="custom-scan-path">
              Путь для выборочного сканирования
            </label>
            <input
              id="custom-scan-path"
              type="text"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              disabled={isScanning}
              className="flex-1 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
              placeholder="Укажите локальный путь, например: C:\Users\User\Downloads"
            />
          </div>
        )}

        {scanError && (
          <div
            role="alert"
            className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/80 dark:bg-red-950/30 px-4 py-3 text-xs text-red-800 dark:text-red-300"
          >
            {scanError}
          </div>
        )}

        {selectedMode !== 'file' ? (
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {selectedMode === 'quick'
                  ? 'Быстрая проверка критических папок пользователя'
                  : selectedMode === 'full'
                    ? 'Полная проверка всех локальных дисков'
                    : 'Выборочная проверка указанного пути'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {serviceAvailable
                  ? 'Реальное сканирование через службу isiSecService (SHA-256, YARA, эвристика) с квотой ЦП ≤ 15%'
                  : 'Недоступно в браузерном режиме DEMO — требуется запущенная служба Windows'}
              </p>
            </div>

            {!isScanning ? (
              <button
                type="button"
                disabled={isDemoMode}
                onClick={() => void startRealServiceScan(selectedMode)}
                className="px-5 py-2.5 rounded-lg text-sm font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-2 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <Play className="w-4 h-4" />
                <span>{isDemoMode ? 'Недоступно (DEMO)' : 'Начать сканирование'}</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={isCancelling}
                onClick={() => void handleStopScan()}
                className="px-5 py-2.5 rounded-lg text-sm font-medium bg-red-600 hover:bg-red-700 text-white flex items-center gap-2 whitespace-nowrap disabled:opacity-60"
              >
                <Square className="w-4 h-4" />
                <span>{isCancelling ? 'Остановка...' : 'Остановить'}</span>
              </button>
            )}
          </div>
        ) : (
          <div className="space-y-4">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                void handleRealFiles(e.dataTransfer.files);
              }}
              className={`rounded-xl border-2 border-dashed p-6 text-center transition-colors ${
                dragActive
                  ? 'border-[#0067C0] bg-[#0067C0]/5 dark:border-[#4CC2FF]'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-[#151820]'
              }`}
            >
              <Upload className="w-7 h-7 mx-auto mb-2 text-[#0067C0] dark:text-[#4CC2FF]" />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Перетащите любой файл сюда или выберите с диска
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-4">
                Вычисляется реальный SHA-256, проверяются сигнатуры, энтропия Шеннона и эвристика
              </p>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => void handleRealFiles(e.target.files)}
              />
              <button
                type="button"
                disabled={isScanning}
                onClick={() => fileInputRef.current?.click()}
                className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white disabled:opacity-50"
              >
                Выбрать файл (контекстная проверка)
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400 mr-1">
                {isDemoMode ? 'DEMO · Контрольные образцы движка:' : 'Контрольные тесты движка:'}
              </span>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => void handleRunTestSample('eicar')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Тест EICAR (SHA-256)
              </button>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => void handleRunTestSample('double_ext')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Двойное расширение (.pdf.exe)
              </button>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => void handleRunTestSample('macro')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Макрос Office (.docm)
              </button>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => void handleRunTestSample('packed')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Упакованный PE (UPX + энтропия)
              </button>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => void handleRunTestSample('clean')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Чистый документ
              </button>
            </div>
          </div>
        )}

        {/* Живой прогресс и реальные счётчики */}
        {(isScanning || progress > 0 || filesScannedCount > 0 || scanCancelled) && (
          <div
            className="pt-4 space-y-3.5 border-t border-slate-200/80 dark:border-slate-800"
            aria-live="polite"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                {isScanning && (
                  <span
                    className="w-2 h-2 rounded-full bg-[#0067C0] dark:bg-[#4CC2FF] animate-pulse shrink-0"
                    aria-hidden="true"
                  />
                )}
                <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-xl">
                  {isCancelling
                    ? 'Отмена сканирования...'
                    : isScanning
                      ? discoveryComplete
                        ? `Проверка: ${currentFile || 'подготовка...'}`
                        : `Поиск файлов в каталогах (найдено ${totalFilesCount.toLocaleString('ru-RU')})...`
                      : scanCancelled
                        ? `Сканирование отменено пользователем (проверено ${filesScannedCount.toLocaleString('ru-RU')} из ${totalFilesCount.toLocaleString('ru-RU')})`
                        : 'Сканирование завершено'}
                </span>
              </div>
              <div className="flex items-center gap-4 tabular-nums text-slate-500 dark:text-slate-400">
                <span className="flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" />
                  {elapsedSeconds} с
                </span>
                <span className="flex items-center gap-1">
                  <Cpu className="w-3.5 h-3.5" />
                  Квота ЦП: ≤ 15%
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {!discoveryComplete && isScanning ? '…' : `${progress}%`}
                </span>
              </div>
            </div>

            <div
              role="progressbar"
              aria-label="Прогресс сканирования"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={progress}
              className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden"
            >
              <div
                className={`h-full transition-all duration-150 ${
                  scanCancelled
                    ? 'bg-amber-500 dark:bg-amber-400'
                    : threatsDetectedCount > 0
                      ? 'bg-red-600 dark:bg-red-500'
                      : !isScanning && progress === 100
                        ? 'bg-emerald-600 dark:bg-emerald-500'
                        : 'bg-[#0067C0] dark:bg-[#4CC2FF]'
                }`}
                style={{ width: `${!discoveryComplete && isScanning ? 12 : progress}%` }}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-slate-50/80 dark:bg-[#151820] px-4 py-2.5 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  <FileCheck2 className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
                  <span>Проверено файлов</span>
                </div>
                <span className="text-base font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {totalFilesCount > 0
                    ? `${filesScannedCount.toLocaleString('ru-RU')} / ${totalFilesCount.toLocaleString('ru-RU')}`
                    : filesScannedCount.toLocaleString('ru-RU')}
                </span>
              </div>

              <div
                className={`rounded-lg border px-4 py-2.5 flex items-center justify-between ${
                  threatsDetectedCount > 0
                    ? 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30'
                    : 'border-slate-200/80 dark:border-slate-800 bg-slate-50/80 dark:bg-[#151820]'
                }`}
              >
                <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  {threatsDetectedCount > 0 ? (
                    <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                  )}
                  <span>Обнаружено угроз</span>
                </div>
                <span
                  className={`text-base font-semibold tabular-nums ${
                    threatsDetectedCount > 0
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-emerald-700 dark:text-emerald-400'
                  }`}
                >
                  {threatsDetectedCount.toLocaleString('ru-RU')}
                </span>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Результаты 4-слойного анализа */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Результаты 4-слойной проверки
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Объектов в отчёте: {results.length}
            {resultsOmitted > 0
              ? ` (ещё ${resultsOmitted.toLocaleString('ru-RU')} чистых объектов скрыто)`
              : ''}
          </span>
        </div>

        {results.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400 py-6 text-center">
            {serviceAvailable
              ? 'Запустите сканирование или перетащите файл во вкладку «Проверка файла (Проводник)».'
              : 'Перейдите во вкладку «Проверка файла (Проводник)» для локальной проверки файла или тестового образца EICAR.'}
          </p>
        ) : (
          <div className="divide-y divide-slate-200/80 dark:divide-slate-800">
            {results.map((item) => {
              const isThreat = item.verdict !== 'clean';
              return (
                <div key={item.id} className="py-4 first:pt-0 last:pb-0 space-y-2.5">
                  <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2">
                        {item.verdict === 'malicious' ? (
                          <AlertOctagon className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                        ) : item.verdict === 'suspicious' ? (
                          <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
                        ) : (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        )}
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {item.fileName}
                        </span>
                        <span
                          className={`text-xs font-medium ${
                            item.verdict === 'malicious'
                              ? 'text-red-700 dark:text-red-400'
                              : item.verdict === 'suspicious'
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-emerald-700 dark:text-emerald-400'
                          }`}
                        >
                          {item.threatName || 'Угроз не обнаружено'}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                        <span className="truncate max-w-md">{item.filePath}</span>
                        <span aria-hidden="true">·</span>
                        <span>{formatBytes(item.sizeBytes)}</span>
                        <span aria-hidden="true">·</span>
                        <span>SHA-256: {item.sha256.slice(0, 16)}…</span>
                        <span aria-hidden="true">·</span>
                        <span>Энтропия: {item.heuristic.entropy.toFixed(2)}</span>
                        {item.detectionLayer && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>Слой: {item.detectionLayer}</span>
                          </>
                        )}
                      </div>
                    </div>

                    {isThreat && (
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={item.quarantined || quarantiningId === item.id}
                          onClick={async () => {
                            setQuarantiningId(item.id);
                            try {
                              const isolated = await onQuarantineResult(item);
                              if (isolated === true) {
                                setResults((prev) =>
                                  prev.map((r) =>
                                    r.id === item.id ? { ...r, quarantined: true } : r,
                                  ),
                                );
                              }
                            } finally {
                              setQuarantiningId((curr) => (curr === item.id ? null : curr));
                            }
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 disabled:opacity-50"
                        >
                          <Lock className="w-3.5 h-3.5" />
                          <span>
                            {item.quarantined
                              ? 'Изолирован'
                              : quarantiningId === item.id
                                ? 'Изоляция...'
                                : 'В карантин'}
                          </span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onAddExclusion(item.filePath)}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          В исключения
                        </button>
                      </div>
                    )}
                  </div>

                  {item.heuristic.indicators.length > 0 && (
                    <div className="text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-[#151820] rounded-lg px-3.5 py-2.5 space-y-1">
                      {item.heuristic.indicators.map((ind, idx) => (
                        <div key={idx}>• {ind}</div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
