import { useRef, useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Cpu,
  FileSearch,
  FolderSearch,
  HardDrive,
  Lock,
  Play,
  ShieldAlert,
  Square,
  Upload,
  Zap,
} from 'lucide-react';
import type {
  FileScanResult,
  ScanMode,
  SensitivityLevel,
  TrustedPkiCertificate,
} from '../types/antivirus';
import {
  analyzeBufferFourLayers,
  buildTestSampleBytes,
  formatBytes,
} from '../utils/scannerEngine';

interface ScannerViewProps {
  sensitivity: SensitivityLevel;
  cloudOptIn: boolean;
  exclusions: string[];
  trustedCertificates?: TrustedPkiCertificate[];
  onQuarantineResult: (result: FileScanResult) => void;
  onAddExclusion: (value: string) => void;
  onRecordScanSession: (
    mode: 'Быстрое' | 'Полное' | 'Выборочное' | 'Файл (Проводник)',
    filesChecked: number,
    threatsFound: number,
    durationSec: number,
  ) => void;
  autoTriggerQuick?: boolean;
  onConsumeAutoTrigger?: () => void;
}

const SAMPLE_QUICK_PATHS = [
  'C:\\Users\\Пользователь\\Downloads\\installer_update.msi',
  'C:\\Users\\Пользователь\\Desktop\\Презентация_Q4.pptx',
  'C:\\Users\\Пользователь\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\sync.lnk',
  'C:\\Users\\Пользователь\\Downloads\\eicar.com.txt',
  'C:\\Users\\Пользователь\\Downloads\\Счет_оплата_2026.pdf.exe',
];

export function ScannerView({
  sensitivity,
  cloudOptIn,
  exclusions,
  trustedCertificates = [],
  onQuarantineResult,
  onAddExclusion,
  onRecordScanSession,
}: ScannerViewProps) {
  const [selectedMode, setSelectedMode] = useState<ScanMode>('quick');
  const [customPath, setCustomPath] = useState('D:\\Проекты\\Загрузки');
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [currentFile, setCurrentFile] = useState('');
  const [cpuUsage, setCpuUsage] = useState(0);
  const [results, setResults] = useState<FileScanResult[]>([]);
  const [dragActive, setDragActive] = useState(false);
  const cancelRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const isExcluded = (path: string) =>
    exclusions.some((ex) => path.toLowerCase().includes(ex.toLowerCase()));

  const runSimulatedSystemScan = async (mode: ScanMode) => {
    setSelectedMode(mode);
    setIsScanning(true);
    cancelRef.current = false;
    setProgress(0);
    setResults([]);

    const start = performance.now();
    const totalSteps = mode === 'quick' ? 14 : mode === 'full' ? 28 : 10;
    const collected: FileScanResult[] = [];

    for (let i = 1; i <= totalSteps; i++) {
      if (cancelRef.current) break;
      const samplePath =
        mode === 'custom'
          ? `${customPath}\\объект_${i}.dll`
          : SAMPLE_QUICK_PATHS[(i - 1) % SAMPLE_QUICK_PATHS.length];

      setCurrentFile(samplePath);
      setCpuUsage(Number((8.4 + ((i * 1.3) % 5.8)).toFixed(1)));
      setProgress(Math.round((i / totalSteps) * 100));

      if (!isExcluded(samplePath)) {
        if (samplePath.endsWith('eicar.com.txt') && i === 4) {
          const sample = buildTestSampleBytes('eicar');
          const res = await analyzeBufferFourLayers({
            ...sample,
            sensitivity,
            cloudOptIn,
            trustedCertificates,
          });
          collected.push(res);
        } else if (samplePath.endsWith('.pdf.exe') && i === 5) {
          const sample = buildTestSampleBytes('double_ext');
          const res = await analyzeBufferFourLayers({
            ...sample,
            sensitivity,
            cloudOptIn,
            trustedCertificates,
          });
          collected.push(res);
        } else if (i === 1) {
          const clean = buildTestSampleBytes('clean');
          const res = await analyzeBufferFourLayers({
            fileName: samplePath.split('\\').pop() || clean.fileName,
            filePath: samplePath,
            bytes: clean.bytes,
            sensitivity,
            cloudOptIn,
            trustedCertificates,
          });
          collected.push(res);
        }
      }

      await new Promise((r) => setTimeout(r, mode === 'full' ? 140 : 120));
    }

    const durationSec = Math.max(1, Math.round((performance.now() - start) / 1000));
    const threatsCount = collected.filter((r) => r.verdict !== 'clean').length;
    setResults(collected);
    setIsScanning(false);
    setCpuUsage(0);

    if (!cancelRef.current) {
      const modeLabel =
        mode === 'quick' ? 'Быстрое' : mode === 'full' ? 'Полное' : 'Выборочное';
      const totalFiles = mode === 'quick' ? 4280 : mode === 'full' ? 118400 : 840;
      onRecordScanSession(modeLabel, totalFiles, threatsCount, durationSec);
    }
  };

  const handleRealFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setSelectedMode('file');
    setIsScanning(true);
    setProgress(15);

    const newResults: FileScanResult[] = [];
    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      setCurrentFile(`Проводник → ${file.name}`);
      setCpuUsage(11.2);
      const buffer = new Uint8Array(await file.arrayBuffer());
      const res = await analyzeBufferFourLayers({
        fileName: file.name,
        filePath: `C:\\Users\\Пользователь\\Desktop\\${file.name}`,
        bytes: buffer,
        sensitivity,
        cloudOptIn,
        trustedCertificates,
      });
      newResults.push(res);
      setProgress(Math.round(((i + 1) / fileList.length) * 100));
    }

    setResults((prev) => [...newResults, ...prev]);
    setIsScanning(false);
    setCpuUsage(0);
    const threats = newResults.filter((r) => r.verdict !== 'clean').length;
    onRecordScanSession('Файл (Проводник)', newResults.length, threats, 1);
  };

  const handleRunTestSample = async (
    kind: 'eicar' | 'double_ext' | 'macro' | 'packed' | 'clean',
  ) => {
    setSelectedMode('file');
    setIsScanning(true);
    setProgress(50);
    const sample = buildTestSampleBytes(kind);
    setCurrentFile(sample.filePath);
    setCpuUsage(9.6);

    await new Promise((r) => setTimeout(r, 220));
    const res = await analyzeBufferFourLayers({
      ...sample,
      sensitivity,
      cloudOptIn,
      trustedCertificates,
    });
    setResults((prev) => [res, ...prev]);
    setProgress(100);
    setIsScanning(false);
    setCpuUsage(0);
    onRecordScanSession('Файл (Проводник)', 1, res.verdict === 'clean' ? 0 : 1, 1);
  };

  return (
    <div className="space-y-6">
      {/* Выбор режима сканирования */}
      <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          {
            id: 'quick' as const,
            title: 'Быстрое сканирование',
            subtitle: 'Загрузки, автозапуск, Рабочий стол',
            icon: Zap,
          },
          {
            id: 'full' as const,
            title: 'Полное сканирование',
            subtitle: 'Все локальные диски и системные области',
            icon: HardDrive,
          },
          {
            id: 'custom' as const,
            title: 'Выборочная папка',
            subtitle: 'Указанный каталог или съёмный носитель',
            icon: FolderSearch,
          },
          {
            id: 'file' as const,
            title: 'Проверка файла (Проводник)',
            subtitle: 'Контекстное меню и тест EICAR / эвристики',
            icon: FileSearch,
          },
        ].map((card) => {
          const Icon = card.icon;
          const active = selectedMode === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => setSelectedMode(card.id)}
              className={`text-left rounded-xl p-4 border transition-colors ${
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
              className="flex-1 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-sm font-mono text-slate-900 dark:text-slate-100"
              placeholder="Например: D:\Архив"
            />
          </div>
        )}

        {selectedMode !== 'file' ? (
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {selectedMode === 'quick'
                  ? 'Быстрая проверка критических областей'
                  : selectedMode === 'full'
                    ? 'Глубокая проверка всех томов'
                    : 'Проверка выбранного каталога'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Многопоточное чтение блоками 64 КиБ · Ограничение нагрузки на ЦП: не выше 15%
              </p>
            </div>

            {!isScanning ? (
              <button
                type="button"
                onClick={() => runSimulatedSystemScan(selectedMode)}
                className="px-5 py-2.5 rounded-lg text-sm font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-2 whitespace-nowrap"
              >
                <Play className="w-4 h-4" />
                <span>Начать сканирование</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  cancelRef.current = true;
                  setIsScanning(false);
                }}
                className="px-5 py-2.5 rounded-lg text-sm font-medium bg-red-600 hover:bg-red-700 text-white flex items-center gap-2 whitespace-nowrap"
              >
                <Square className="w-4 h-4" />
                <span>Остановить</span>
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
                Вычисляется реальный SHA-256, проверяются YARA-сигнатуры, энтропия Шеннона и эвристика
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
                onClick={() => fileInputRef.current?.click()}
                className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white"
              >
                Выбрать файл (контекстная проверка)
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400 mr-1">
                Контрольные тесты движка:
              </span>
              <button
                type="button"
                onClick={() => void handleRunTestSample('eicar')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Тест EICAR (SHA-256)
              </button>
              <button
                type="button"
                onClick={() => void handleRunTestSample('double_ext')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Двойное расширение (.pdf.exe)
              </button>
              <button
                type="button"
                onClick={() => void handleRunTestSample('macro')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Макрос Office (.docm)
              </button>
              <button
                type="button"
                onClick={() => void handleRunTestSample('packed')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Упакованный PE (UPX + энтропия)
              </button>
              <button
                type="button"
                onClick={() => void handleRunTestSample('clean')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#232833] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Чистый документ
              </button>
            </div>
          </div>
        )}

        {/* Прогресс и ограничение нагрузки ЦП */}
        {(isScanning || progress > 0) && (
          <div className="pt-2 space-y-2 border-t border-slate-200/80 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-xl">
                {isScanning ? `Проверка: ${currentFile}` : 'Сканирование завершено'}
              </span>
              <div className="flex items-center gap-4 tabular-nums text-slate-500 dark:text-slate-400">
                <span className="flex items-center gap-1">
                  <Cpu className="w-3.5 h-3.5" />
                  ЦП: {isScanning ? `${cpuUsage}% / макс. 15%` : '0%'}
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {progress}%
                </span>
              </div>
            </div>
            <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-[#0067C0] dark:bg-[#4CC2FF] transition-all duration-150"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}
      </section>

      {/* Результаты 4-слойного анализа */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Результаты 4-слойной проверки
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Объектов в отчёте: {results.length}
          </span>
        </div>

        {results.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400 py-6 text-center">
            Запустите сканирование или выберите тестовый образец (например, EICAR) для просмотра разбора по 4 слоям.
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
                          disabled={item.quarantined}
                          onClick={() => {
                            onQuarantineResult(item);
                            setResults((prev) =>
                              prev.map((r) =>
                                r.id === item.id ? { ...r, quarantined: true } : r,
                              ),
                            );
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 disabled:opacity-50"
                        >
                          <Lock className="w-3.5 h-3.5" />
                          <span>{item.quarantined ? 'Изолирован' : 'В карантин'}</span>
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
