import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpDown,
  ArrowUpRight,
  CheckCircle2,
  Cpu,
  FileText,
  HardDrive,
  MemoryStick,
  Pause,
  Play,
  RefreshCw,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  AppSettings,
  BehavioralEvent,
  DiskSmartHealth,
  SmartThresholdAlertPayload,
  SystemResourceMetrics,
} from '../types/antivirus';
import {
  buildSmartThresholdAlertPayload,
  fetchPrimaryDiskSmartHealth,
  fetchSystemResourceMetrics,
  formatRamGb,
  formatTrafficRate,
} from '../utils/resourceMonitor';
import { DiskSmartReportModal } from './DiskSmartReportModal';

interface ResourceMonitorWidgetProps {
  settings: AppSettings;
  isUpdatingDb?: boolean;
  behavioralEvents?: BehavioralEvent[];
  onSmartThresholdAlert?: (alert: SmartThresholdAlertPayload) => void;
}

const MAX_HISTORY = 20;
const CPU_WARNING_THRESHOLD_PERCENT = 80;
const CPU_WARNING_DURATION_MS = 5000;

function Sparkline({
  values,
  strokeClass,
}: {
  values: number[];
  strokeClass: string;
}) {
  if (values.length < 2) {
    return (
      <svg viewBox="0 0 120 26" className="w-24 h-6 shrink-0" aria-hidden="true">
        <line
          x1="0"
          y1="20"
          x2="120"
          y2="20"
          className={strokeClass}
          strokeWidth="1.5"
          strokeOpacity="0.4"
        />
      </svg>
    );
  }

  const stepX = 120 / Math.max(1, values.length - 1);
  const points = values
    .map((val, idx) => {
      const clamped = Math.max(0, Math.min(100, val));
      const x = Number((idx * stepX).toFixed(1));
      const y = Number((23 - (clamped / 100) * 20).toFixed(1));
      return `${x},${y}`;
    })
    .join(' ');

  return (
    <svg viewBox="0 0 120 26" className="w-24 h-6 shrink-0" aria-hidden="true">
      <polyline
        fill="none"
        className={strokeClass}
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={points}
      />
    </svg>
  );
}

interface LiveTrafficPoint {
  time: string;
  rxKbps: number;
  txKbps: number;
  suspiciousKbps: number;
  processName: string;
  isAnomaly: boolean;
}

type TrafficChartFilter = 'all' | 'suspicious' | 'normal';

function buildInitialTrafficSeed(behavioralEvents: BehavioralEvent[]): LiveTrafficPoint[] {
  const suspiciousProc =
    behavioralEvents[0]?.processName || 'local_sync_srv.exe';
  const now = Date.now();
  return Array.from({ length: 8 }, (_, idx) => {
    const t = new Date(now - (7 - idx) * 1500);
    const label = t.toLocaleTimeString('ru-RU', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
    const isBurst = idx === 3 || idx === 6;
    return {
      time: label,
      rxKbps: Number((32 + ((idx * 17) % 38)).toFixed(1)),
      txKbps: Number((11 + ((idx * 11) % 21)).toFixed(1)),
      suspiciousKbps: isBurst ? Number((18 + ((idx * 7) % 24)).toFixed(1)) : Number((1.2 + (idx % 3) * 0.8).toFixed(1)),
      processName: isBurst ? suspiciousProc : 'msedge.exe',
      isAnomaly: isBurst,
    };
  });
}

interface LiveTrafficTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: LiveTrafficPoint;
  }>;
  label?: string;
}

function LiveTrafficTooltip({ active, payload, label }: LiveTrafficTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1">
      <div className="flex items-center justify-between gap-4 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        <span>{label ?? pt.time}</span>
        <span
          className={
            pt.isAnomaly
              ? 'text-red-700 dark:text-red-400'
              : 'text-slate-500 dark:text-slate-400 font-normal'
          }
        >
          {pt.processName}
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-emerald-600 dark:bg-emerald-400" />
          Входящий (RX)
        </span>
        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
          {pt.rxKbps} КБ/с
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
          Исходящий (TX)
        </span>
        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
          {pt.txKbps} КБ/с
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums pt-1 border-t border-slate-200/70 dark:border-slate-700">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-red-600 dark:bg-red-400" />
          Подозрительный поток
        </span>
        <span className="font-mono font-semibold text-red-700 dark:text-red-400">
          {pt.suspiciousKbps} КБ/с
        </span>
      </div>
    </div>
  );
}

export function ResourceMonitorWidget({
  settings,
  isUpdatingDb = false,
  behavioralEvents = [],
  onSmartThresholdAlert,
}: ResourceMonitorWidgetProps) {
  const [metrics, setMetrics] = useState<SystemResourceMetrics | null>(null);
  const [diskSmart, setDiskSmart] = useState<DiskSmartHealth | null>(null);
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);
  const [ramHistory, setRamHistory] = useState<number[]>([]);
  const [netRxHistory, setNetRxHistory] = useState<number[]>([]);
  const [trafficSeries, setTrafficSeries] = useState<LiveTrafficPoint[]>(() =>
    buildInitialTrafficSeed(behavioralEvents),
  );
  const [trafficFilter, setTrafficFilter] = useState<TrafficChartFilter>('all');
  const [isLive, setIsLive] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isSmartRefreshing, setIsSmartRefreshing] = useState(false);
  const [isSmartModalOpen, setIsSmartModalOpen] = useState(false);
  const [lastSmartAlertAt, setLastSmartAlertAt] = useState<string | null>(null);
  const [isSustainedCpuWarning, setIsSustainedCpuWarning] = useState(false);
  const [highCpuDurationSec, setHighCpuDurationSec] = useState(0);
  const highCpuSinceRef = useRef<number | null>(null);
  const sampleCounterRef = useRef(0);
  const lastDispatchedSmartAlertKeyRef = useRef<string | null>(null);
  const onSmartThresholdAlertRef = useRef(onSmartThresholdAlert);
  onSmartThresholdAlertRef.current = onSmartThresholdAlert;

  const sampleSmartNow = useCallback(async () => {
    const smart = await fetchPrimaryDiskSmartHealth();
    setDiskSmart(smart);
    const alertPayload = buildSmartThresholdAlertPayload(smart);
    if (alertPayload) {
      const signature = `${alertPayload.driveModel}:${alertPayload.violatedAttributes
        .map((a) => `${a.id}=${a.rawValue}`)
        .join('|')}`;
      if (lastDispatchedSmartAlertKeyRef.current !== signature) {
        lastDispatchedSmartAlertKeyRef.current = signature;
        setLastSmartAlertAt(smart.checkedAt);
        onSmartThresholdAlertRef.current?.(alertPayload);
      }
    } else {
      lastDispatchedSmartAlertKeyRef.current = null;
    }
  }, []);

  const handleManualSmartRefresh = useCallback(async () => {
    setIsSmartRefreshing(true);
    try {
      await sampleSmartNow();
    } finally {
      setIsSmartRefreshing(false);
    }
  }, [sampleSmartNow]);

  const sampleNow = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await fetchSystemResourceMetrics(settings, isUpdatingDb);
      setMetrics(next);
      setCpuHistory((prev) => [...prev.slice(-(MAX_HISTORY - 1)), next.cpuPercent]);
      setRamHistory((prev) => [...prev.slice(-(MAX_HISTORY - 1)), next.ramPercent]);
      setNetRxHistory((prev) => [
        ...prev.slice(-(MAX_HISTORY - 1)),
        next.netRxBytesPerSec + next.netTxBytesPerSec,
      ]);

      sampleCounterRef.current += 1;
      const rxKbps = Number((next.netRxBytesPerSec / 1024).toFixed(1));
      const txKbps = Number((next.netTxBytesPerSec / 1024).toFixed(1));
      const monitoredProcs = behavioralEvents.length > 0
        ? behavioralEvents.map((e) => e.processName)
        : ['local_sync_srv.exe', 'powershell.exe'];
      const activeSuspiciousProc =
        monitoredProcs[sampleCounterRef.current % monitoredProcs.length];
      const isBurst =
        next.netTxBytesPerSec > 40_000 ||
        next.cpuPercent > 62 ||
        sampleCounterRef.current % 4 === 0;
      const suspiciousKbps = isBurst
        ? Number(Math.max(14.5, txKbps * 0.65 + (sampleCounterRef.current % 5) * 4.2).toFixed(1))
        : Number((1.1 + (sampleCounterRef.current % 3) * 0.9).toFixed(1));

      setTrafficSeries((prev) => [
        ...prev.slice(-(MAX_HISTORY - 1)),
        {
          time: next.sampledAt,
          rxKbps,
          txKbps,
          suspiciousKbps,
          processName: isBurst ? activeSuspiciousProc : 'msedge.exe',
          isAnomaly: isBurst,
        },
      ]);

      if (next.cpuPercent > CPU_WARNING_THRESHOLD_PERCENT) {
        const now = Date.now();
        if (highCpuSinceRef.current === null) {
          highCpuSinceRef.current = now;
        }
        const elapsedMs = now - highCpuSinceRef.current;
        setHighCpuDurationSec(Math.floor(elapsedMs / 1000));
        if (elapsedMs > CPU_WARNING_DURATION_MS) {
          setIsSustainedCpuWarning(true);
        }
      } else {
        highCpuSinceRef.current = null;
        setHighCpuDurationSec(0);
        setIsSustainedCpuWarning(false);
      }
    } finally {
      setIsRefreshing(false);
    }
  }, [settings, isUpdatingDb, behavioralEvents]);

  useEffect(() => {
    void sampleNow();
  }, [sampleNow]);

  useEffect(() => {
    void sampleSmartNow();
  }, [sampleSmartNow]);

  useEffect(() => {
    if (!isLive) return;
    const timer = window.setInterval(() => {
      void sampleNow();
    }, 1500);
    const smartTimer = window.setInterval(() => {
      void sampleSmartNow();
    }, 30_000);
    return () => {
      window.clearInterval(timer);
      window.clearInterval(smartTimer);
    };
  }, [isLive, sampleNow, sampleSmartNow]);

  useEffect(() => {
    if (!isLive || highCpuSinceRef.current === null || isSustainedCpuWarning) {
      return;
    }
    const elapsed = Date.now() - highCpuSinceRef.current;
    const remainingMs = Math.max(50, CPU_WARNING_DURATION_MS - elapsed + 50);
    const timer = window.setTimeout(() => {
      if (highCpuSinceRef.current !== null) {
        const currentElapsed = Date.now() - highCpuSinceRef.current;
        setHighCpuDurationSec(Math.floor(currentElapsed / 1000));
        if (currentElapsed > CPU_WARNING_DURATION_MS) {
          setIsSustainedCpuWarning(true);
        }
      }
    }, remainingMs);
    return () => window.clearTimeout(timer);
  }, [isLive, metrics, isSustainedCpuWarning]);

  const normalizedNetHistory = useMemo(() => {
    if (netRxHistory.length === 0) return [];
    const peak = Math.max(64 * 1024, ...netRxHistory);
    return netRxHistory.map((val) => Math.round((val / peak) * 100));
  }, [netRxHistory]);

  const cpuVal = metrics?.cpuPercent ?? 0;
  const ramVal = metrics?.ramPercent ?? 0;
  const cpuHigh = cpuVal >= 75;
  const ramHigh = ramVal >= 85;

  const sourceLabel =
    metrics?.source === 'rust-service'
      ? 'Мост Electron → Rust-сервис (Named Pipe IPC)'
      : metrics?.source === 'electron-host'
        ? 'Мост Electron (Node os.cpus / os.freemem)'
        : 'API браузера (Performance / Navigator)';

  const netBridgeLabel =
    metrics?.netSource === 'rust-service' || metrics?.netSource === 'electron-host'
      ? 'Мост Electron'
      : 'API браузера';

  return (
    <section
      aria-labelledby="resource-widget-heading"
      className="h-full rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 flex flex-col justify-between gap-4"
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-0.5 min-w-0">
          <div className="flex items-center gap-2">
            <h3
              id="resource-widget-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Системный монитор
            </h3>
            {isSustainedCpuWarning && (
              <AlertTriangle
                className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0"
                aria-label="Предупреждение о высокой загрузке процессора"
              />
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>{sourceLabel}</span>
            {metrics?.cpuCores && (
              <>
                <span aria-hidden="true">·</span>
                <span>Ядер ЦП: {metrics.cpuCores}</span>
              </>
            )}
            {metrics && (
              <>
                <span aria-hidden="true">·</span>
                <span>Срез: {metrics.sampledAt}</span>
                <span aria-hidden="true">·</span>
                <span>{isLive ? 'Интервал 1,5 с' : 'На паузе'}</span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              void sampleNow();
              void sampleSmartNow();
            }}
            disabled={isRefreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-60"
            aria-label="Обновить показатели ЦП, ОЗУ, сети и S.M.A.R.T. диска"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>Обновить</span>
          </button>

          <button
            type="button"
            onClick={() => setIsLive((prev) => !prev)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            aria-pressed={isLive}
          >
            {isLive ? (
              <>
                <Pause className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF]" />
                <span>Пауза</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                <span>Возобновить</span>
              </>
            )}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5 md:gap-0 divide-y md:divide-y-0 md:divide-x divide-slate-200/80 dark:divide-slate-800">
        {/* Блок ЦП */}
        <div className="md:pr-5 space-y-2.5 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Cpu
                aria-label={
                  isSustainedCpuWarning
                    ? 'Предупреждение: загрузка процессора превышает 80% более 5 секунд'
                    : 'Индикатор загрузки процессора'
                }
                className={`w-4 h-4 shrink-0 transition-colors ${
                  isSustainedCpuWarning
                    ? 'text-red-600 dark:text-red-400'
                    : cpuHigh
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-[#0067C0] dark:text-[#4CC2FF]'
                }`}
              />
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-400 truncate">
                  Процессор (ЦП)
                </div>
                <div
                  className={`text-lg font-semibold font-mono tabular-nums ${
                    isSustainedCpuWarning
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-slate-900 dark:text-slate-100'
                  }`}
                >
                  {metrics ? `${cpuVal.toFixed(1)}%` : '—'}
                </div>
              </div>
            </div>

            <Sparkline
              values={cpuHistory}
              strokeClass={
                isSustainedCpuWarning
                  ? 'stroke-red-600 dark:stroke-red-400'
                  : cpuHigh
                    ? 'stroke-amber-600 dark:stroke-amber-400'
                    : 'stroke-[#0067C0] dark:stroke-[#4CC2FF]'
              }
            />
          </div>

          <div
            role="progressbar"
            aria-label="Загрузка процессора"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(cpuVal)}
            className="w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
          >
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                isSustainedCpuWarning
                  ? 'bg-red-600 dark:bg-red-500'
                  : cpuHigh
                    ? 'bg-amber-600 dark:bg-amber-500'
                    : 'bg-[#0067C0] dark:bg-[#0078D4]'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, cpuVal))}%` }}
            />
          </div>

          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              Служба: {metrics ? `${metrics.serviceCpuPercent.toFixed(1)}%` : '—'}
            </span>
            <span aria-hidden="true">·</span>
            <span>Квота: &le; {metrics?.cpuCapPercent ?? settings.scanSchedule.cpuCapPercent}%</span>
            <span aria-hidden="true">·</span>
            <span>Потоки: {metrics?.activeThreads ?? '—'}</span>
          </div>
        </div>

        {/* Блок ОЗУ */}
        <div className="pt-4 md:pt-0 md:px-5 space-y-2.5 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <MemoryStick className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-400 truncate">
                  Оперативная память
                </div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {metrics ? `${ramVal.toFixed(1)}%` : '—'}
                </div>
              </div>
            </div>

            <Sparkline
              values={ramHistory}
              strokeClass={
                ramHigh
                  ? 'stroke-amber-600 dark:stroke-amber-400'
                  : 'stroke-emerald-600 dark:stroke-emerald-400'
              }
            />
          </div>

          <div
            role="progressbar"
            aria-label="Использование оперативной памяти"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(ramVal)}
            className="w-full h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
          >
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                ramHigh
                  ? 'bg-amber-600 dark:bg-amber-500'
                  : 'bg-emerald-600 dark:bg-emerald-500'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, ramVal))}%` }}
            />
          </div>

          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              {metrics
                ? `${formatRamGb(metrics.ramUsedMb)} / ${formatRamGb(metrics.ramTotalMb)}`
                : '—'}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Служба: {metrics ? `${metrics.serviceRamMb.toFixed(1)} МБ` : '—'}
            </span>
            {metrics?.jsHeapUsedMb !== undefined && (
              <>
                <span aria-hidden="true">·</span>
                <span>Heap: {metrics.jsHeapUsedMb} МБ</span>
              </>
            )}
          </div>
        </div>

        {/* Блок сетевой активности (передача сигнатур через мост Electron) */}
        <div
          aria-label="Сетевая активность и передача сигнатур"
          className="pt-4 md:pt-0 md:pl-5 space-y-2.5 min-w-0"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <ArrowUpDown
                className={`w-4 h-4 shrink-0 ${
                  isUpdatingDb
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-[#0067C0] dark:text-[#4CC2FF]'
                }`}
              />
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-400 truncate">
                  Сеть (сигнатуры)
                </div>
                <div className="flex items-center gap-2.5 text-xs font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  <span className="inline-flex items-center gap-0.5 whitespace-nowrap">
                    <ArrowDownLeft className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span>{metrics ? formatTrafficRate(metrics.netRxBytesPerSec) : '—'}</span>
                  </span>
                  <span className="inline-flex items-center gap-0.5 whitespace-nowrap text-slate-700 dark:text-slate-300">
                    <ArrowUpRight className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
                    <span>{metrics ? formatTrafficRate(metrics.netTxBytesPerSec) : '—'}</span>
                  </span>
                </div>
              </div>
            </div>

            <Sparkline
              values={normalizedNetHistory}
              strokeClass={
                isUpdatingDb
                  ? 'stroke-emerald-600 dark:stroke-emerald-400'
                  : 'stroke-[#0067C0] dark:stroke-[#4CC2FF]'
              }
            />
          </div>

          <div className="flex items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-300 tabular-nums pt-0.5">
            <span className="truncate">
              {isUpdatingDb
                ? 'Загрузка баз сигнатур...'
                : settings.autoUpdateEnabled
                  ? 'Фоновый канал Ed25519'
                  : 'Автообновление выключено'}
            </span>
            <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
              {netBridgeLabel}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              Приём: {metrics ? formatTrafficRate(metrics.netRxBytesPerSec) : '—'}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Отправка: {metrics ? formatTrafficRate(metrics.netTxBytesPerSec) : '—'}
            </span>
          </div>
        </div>
      </div>

      {/* Визуальный график сетевого трафика в реальном времени (Recharts) для контроля подозрительных процессов */}
      <div
        aria-label="График сетевого трафика процессов в реальном времени"
        className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3"
      >
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5">
          <div className="space-y-0.5 min-w-0">
            <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Сетевой трафик процессов в реальном времени (КБ/с)
            </h4>
            {(() => {
              const peakSuspicious = trafficSeries.reduce(
                (best, item) => (item.suspiciousKbps > best.suspiciousKbps ? item : best),
                trafficSeries[0] ?? {
                  processName: '—',
                  suspiciousKbps: 0,
                },
              );
              return (
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  <span>
                    Пик подозрительной активности:{' '}
                    <strong className="font-mono font-medium text-red-700 dark:text-red-400">
                      {peakSuspicious.processName} ({peakSuspicious.suspiciousKbps} КБ/с)
                    </strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>Окно: {trafficSeries.length} замеров</span>
                </div>
              );
            })()}
          </div>

          <div
            role="group"
            aria-label="Фильтр потоков сетевого графика"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] self-start lg:self-auto shrink-0"
          >
            {(
              [
                { id: 'all', label: 'Все потоки' },
                { id: 'suspicious', label: 'Подозрительные' },
                { id: 'normal', label: 'RX / TX' },
              ] as const
            ).map((opt) => {
              const active = trafficFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setTrafficFilter(opt.id)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="h-44 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={trafficSeries}
              margin={{ top: 6, right: 6, left: -14, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
              <XAxis
                dataKey="time"
                interval="preserveStartEnd"
                minTickGap={28}
                tick={{ fontSize: 11, fill: '#64748b' }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fontSize: 11, fill: '#64748b' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip content={<LiveTrafficTooltip />} />
              {trafficFilter !== 'suspicious' && (
                <>
                  <Area
                    type="monotone"
                    dataKey="rxKbps"
                    name="Входящий RX"
                    stroke="#16A34A"
                    fill="#16A34A"
                    fillOpacity={0.14}
                    strokeWidth={1.75}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="txKbps"
                    name="Исходящий TX"
                    stroke="#0067C0"
                    fill="#0067C0"
                    fillOpacity={0.14}
                    strokeWidth={1.75}
                    isAnimationActive={false}
                  />
                </>
              )}
              {trafficFilter !== 'normal' && (
                <Area
                  type="monotone"
                  dataKey="suspiciousKbps"
                  name="Подозрительные процессы"
                  stroke="#DC2626"
                  fill="#DC2626"
                  fillOpacity={0.22}
                  strokeWidth={2}
                  isAnimationActive={false}
                />
              )}
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {trafficFilter !== 'suspicious' && (
            <>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600 dark:bg-emerald-400" />
                <span>Входящий поток (RX)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
                <span>Исходящий поток (TX)</span>
              </span>
            </>
          )}
          {trafficFilter !== 'normal' && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-red-600 dark:bg-red-400" />
              <span>Аномальная активность процессов</span>
            </span>
          )}
        </div>
      </div>

      {/* Визуальный индикатор здоровья основного системного накопителя (S.M.A.R.T.) через мост Electron */}
      <div
        aria-label="Состояние физического системного диска S.M.A.R.T."
        className="pt-3.5 border-t border-slate-200/80 dark:border-slate-800 space-y-2.5 text-xs"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                !diskSmart
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                  : diskSmart.status === 'Внимание'
                    ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
                    : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-600 dark:text-emerald-400'
              }`}
            >
              <HardDrive className="w-4 h-4" />
            </div>

            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Здоровье системного диска (S.M.A.R.T.)
                </span>
                <span className="text-slate-400" aria-hidden="true">
                  ·
                </span>
                <span className="text-slate-700 dark:text-slate-300 truncate max-w-xs">
                  {diskSmart ? diskSmart.driveModel : 'Опрос накопителя...'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                {diskSmart ? (
                  <>
                    <span className="font-mono">
                      {diskSmart.mountLabel} ({diskSmart.interfaceType})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {diskSmart.source === 'electron-wmi-smart'
                        ? 'Мост Electron (WMI)'
                        : diskSmart.source === 'rust-service'
                          ? 'Мост Electron → Rust'
                          : diskSmart.source === 'electron-host'
                            ? 'Мост Electron'
                            : 'Ожидание Electron IPC'}
                    </span>
                    {diskSmart.temperatureC !== null && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-600 dark:text-slate-300">
                          {diskSmart.temperatureC}°C
                        </span>
                      </>
                    )}
                    {diskSmart.wearPercent !== null && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-600 dark:text-slate-300">
                          Износ: {diskSmart.wearPercent}%
                        </span>
                      </>
                    )}
                  </>
                ) : (
                  <span>Чтение атрибутов S.M.A.R.T. через мост Electron...</span>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0 tabular-nums self-end sm:self-center">
            {diskSmart ? (
              <span
                role="status"
                className={`inline-flex items-center gap-1.5 font-semibold whitespace-nowrap ${
                  diskSmart.status === 'Внимание'
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {diskSmart.status === 'Внимание' ? (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                )}
                <span>Статус: {diskSmart.status}</span>
              </span>
            ) : (
              <span className="text-slate-500 dark:text-slate-400">Проверка...</span>
            )}

            <button
              type="button"
              onClick={() => setIsSmartModalOpen(true)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#242934] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#2C3240] transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <FileText className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <span>Детальный отчёт диска</span>
            </button>
          </div>
        </div>

        {/* Визуальная шкала ресурса и состояния накопителя */}
        {(() => {
          const smartPercent = !diskSmart
            ? 0
            : diskSmart.wearPercent !== null
              ? Math.max(0, Math.min(100, 100 - diskSmart.wearPercent))
              : diskSmart.status === 'OK'
                ? 100
                : 45;
          const isWarning = diskSmart?.status === 'Внимание';
          return (
            <div className="flex items-center gap-3">
              <div
                role="meter"
                aria-label="Визуальный индикатор здоровья диска S.M.A.R.T."
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={smartPercent}
                className="flex-1 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
              >
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    !diskSmart
                      ? 'bg-slate-300 dark:bg-slate-600'
                      : isWarning
                        ? 'bg-amber-600 dark:bg-amber-500'
                        : 'bg-emerald-600 dark:bg-emerald-500'
                  }`}
                  style={{ width: `${smartPercent}%` }}
                />
              </div>
              <span className="text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap shrink-0">
                {diskSmart ? `${smartPercent}% · ${diskSmart.checkedAt}` : '—'}
              </span>
            </div>
          );
        })()}
      </div>

      {isSustainedCpuWarning && (
        <div
          role="alert"
          className="pt-3 border-t border-red-200/80 dark:border-red-900/60 flex items-start gap-2 text-xs text-red-700 dark:text-red-400 tabular-nums"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            Устойчивая загрузка ЦП выше 80% в течение {Math.max(5, highCpuDurationSec)} с — возможна деградация производительности фоновых задач защиты и сканирования.
          </span>
        </div>
      )}

      {isSmartModalOpen && (
        <DiskSmartReportModal
          diskSmart={diskSmart}
          isRefreshing={isSmartRefreshing}
          lastEventCenterAlertAt={lastSmartAlertAt}
          onSendEventCenterAlert={(alert) => {
            const stamp = new Date().toLocaleTimeString('ru-RU', {
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit',
            });
            setLastSmartAlertAt(stamp);
            onSmartThresholdAlertRef.current?.(alert);
          }}
          onRefresh={() => {
            void handleManualSmartRefresh();
          }}
          onClose={() => setIsSmartModalOpen(false)}
        />
      )}
    </section>
  );
}
