import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpDown,
  ArrowUpRight,
  Cpu,
  MemoryStick,
  Pause,
  Play,
  RefreshCw,
} from 'lucide-react';
import type { AppSettings, SystemResourceMetrics } from '../types/antivirus';
import {
  fetchSystemResourceMetrics,
  formatRamGb,
  formatTrafficRate,
} from '../utils/resourceMonitor';

interface ResourceMonitorWidgetProps {
  settings: AppSettings;
  isUpdatingDb?: boolean;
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

export function ResourceMonitorWidget({
  settings,
  isUpdatingDb = false,
}: ResourceMonitorWidgetProps) {
  const [metrics, setMetrics] = useState<SystemResourceMetrics | null>(null);
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);
  const [ramHistory, setRamHistory] = useState<number[]>([]);
  const [netRxHistory, setNetRxHistory] = useState<number[]>([]);
  const [isLive, setIsLive] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isSustainedCpuWarning, setIsSustainedCpuWarning] = useState(false);
  const [highCpuDurationSec, setHighCpuDurationSec] = useState(0);
  const highCpuSinceRef = useRef<number | null>(null);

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
  }, [settings, isUpdatingDb]);

  useEffect(() => {
    void sampleNow();
  }, [sampleNow]);

  useEffect(() => {
    if (!isLive) return;
    const timer = window.setInterval(() => {
      void sampleNow();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [isLive, sampleNow]);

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
            onClick={() => void sampleNow()}
            disabled={isRefreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-60"
            aria-label="Обновить показатели ЦП, ОЗУ и сети"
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
    </section>
  );
}
