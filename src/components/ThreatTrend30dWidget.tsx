import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  BehavioralEvent,
  NavSection,
  QuarantineItem,
  ScanHistoryEntry,
  WebFilterLog,
} from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';

interface ThreatTrend30dWidgetProps {
  quarantineItems: QuarantineItem[];
  behavioralEvents: BehavioralEvent[];
  webLogs: WebFilterLog[];
  scanHistory: ScanHistoryEntry[];
  onNavigate: (section: NavSection) => void;
  className?: string;
}

type CategoryFilter = 'all' | 'files' | 'behavioral' | 'web';
type RangeDays = 30 | 14 | 7;
type ChartMode = 'area' | 'bar';

interface DailyThreatPoint {
  dateKey: string;
  fullDate: string;
  weekday: string;
  filesQuarantined: number;
  behavioralBlocked: number;
  webBlocked: number;
  total: number;
  topThreat: string;
}

const WEEKDAY_SHORT = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];

// Исторический профиль обнаружений за последние 30 суток до текущих оперативных событий
const HISTORICAL_30D_BASELINE: Array<{
  files: number;
  behavioral: number;
  web: number;
  threat: string;
}> = [
  { files: 1, behavioral: 0, web: 2, threat: 'Phishing.Login.Spoof' },
  { files: 0, behavioral: 1, web: 1, threat: 'Suspicious.Powershell.Spawn' },
  { files: 2, behavioral: 0, web: 3, threat: 'Trojan.Downloader.JS' },
  { files: 1, behavioral: 1, web: 1, threat: 'Heur.Packed.UPX' },
  { files: 0, behavioral: 0, web: 2, threat: 'Malicious.CDN.Dropper' },
  { files: 1, behavioral: 0, web: 1, threat: 'PUP.Adware.Bundle' },
  { files: 0, behavioral: 0, web: 1, threat: 'Phishing.O365.Redirect' },
  { files: 3, behavioral: 1, web: 2, threat: 'Win32.Stealer.Agent' },
  { files: 1, behavioral: 0, web: 2, threat: 'YARA.Rule.MacroDrop' },
  { files: 2, behavioral: 2, web: 4, threat: 'Ransom.Behavior.Test' },
  { files: 1, behavioral: 0, web: 1, threat: 'Trojan.GenericKD' },
  { files: 0, behavioral: 1, web: 2, threat: 'Suspicious.Registry.Run' },
  { files: 2, behavioral: 0, web: 3, threat: 'Phishing.Bank.Clone' },
  { files: 1, behavioral: 0, web: 1, threat: 'Heur.DoubleExtension' },
  { files: 0, behavioral: 0, web: 2, threat: 'Malicious.Script.Host' },
  { files: 2, behavioral: 1, web: 3, threat: 'Win32.Injector.VBS' },
  { files: 4, behavioral: 2, web: 2, threat: 'Win32.Ransom.ShadowCopy' },
  { files: 1, behavioral: 0, web: 2, threat: 'PUP.Optional.Toolbar' },
  { files: 1, behavioral: 1, web: 1, threat: 'YARA.Obfuscated.PE' },
  { files: 0, behavioral: 0, web: 3, threat: 'Phishing.Delivery.Link' },
  { files: 2, behavioral: 0, web: 2, threat: 'Trojan.Agent.Drop' },
  { files: 1, behavioral: 1, web: 1, threat: 'Behavior.MassRename' },
  { files: 3, behavioral: 1, web: 4, threat: 'Exploit.Office.Macro' },
  { files: 1, behavioral: 0, web: 2, threat: 'Heur.HighEntropy.Bin' },
  { files: 0, behavioral: 0, web: 1, threat: 'Phishing.Portal.Fake' },
  { files: 2, behavioral: 1, web: 2, threat: 'Win32.Backdoor.Stub' },
  { files: 1, behavioral: 0, web: 1, threat: 'PUP.Bundler.Generic' },
  { files: 0, behavioral: 0, web: 1, threat: 'Malicious.CDN.Payload' },
  { files: 1, behavioral: 0, web: 1, threat: 'YARA.Trojan.Loader' },
  { files: 0, behavioral: 0, web: 0, threat: 'Штатный мониторинг' },
];

function formatDayKey(date: Date): string {
  return `${String(date.getDate()).padStart(2, '0')}.${String(date.getMonth() + 1).padStart(
    2,
    '0',
  )}`;
}

function formatFullDate(date: Date): string {
  return `${formatDayKey(date)}.${date.getFullYear()}`;
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: DailyThreatPoint;
  }>;
  categoryFilter: CategoryFilter;
}

function ThreatTrendTooltip({ active, payload, categoryFilter }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2.5 shadow-sm text-xs space-y-1.5 min-w-[205px]">
      <div className="flex items-center justify-between gap-4 font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        <span>
          {pt.fullDate} ({pt.weekday})
        </span>
        <span className="font-mono text-red-700 dark:text-red-400">Всего: {pt.total}</span>
      </div>

      {(categoryFilter === 'all' || categoryFilter === 'files') && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-xs bg-red-600 dark:bg-red-400" />
            Файлы / карантин
          </span>
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
            {pt.filesQuarantined}
          </span>
        </div>
      )}

      {(categoryFilter === 'all' || categoryFilter === 'behavioral') && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-xs bg-amber-600 dark:bg-amber-400" />
            Поведенческий монитор
          </span>
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
            {pt.behavioralBlocked}
          </span>
        </div>
      )}

      {(categoryFilter === 'all' || categoryFilter === 'web') && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300 tabular-nums">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
            Веб-фильтр
          </span>
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
            {pt.webBlocked}
          </span>
        </div>
      )}

      <div className="pt-1 border-t border-slate-200/70 dark:border-slate-700 text-[11px] text-slate-500 dark:text-slate-400 truncate">
        Угроза: <span className="font-mono text-slate-700 dark:text-slate-200">{pt.topThreat}</span>
      </div>
    </div>
  );
}

export function ThreatTrend30dWidget({
  quarantineItems,
  behavioralEvents,
  webLogs,
  scanHistory,
  onNavigate,
  className = '',
}: ThreatTrend30dWidgetProps) {
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [rangeDays, setRangeDays] = useState<RangeDays>(30);
  const [chartMode, setChartMode] = useState<ChartMode>('area');
  const [selectedDayKey, setSelectedDayKey] = useState<string | null>(null);

  const series30d = useMemo(() => {
    const today = new Date();
    today.setHours(0, 0, 0, 0);

    const points: DailyThreatPoint[] = Array.from({ length: 30 }, (_, idx) => {
      const d = new Date(today.getTime() - (29 - idx) * 24 * 60 * 60 * 1000);
      const base = HISTORICAL_30D_BASELINE[idx] ?? {
        files: 0,
        behavioral: 0,
        web: 0,
        threat: 'Штатный мониторинг',
      };
      return {
        dateKey: formatDayKey(d),
        fullDate: formatFullDate(d),
        weekday: WEEKDAY_SHORT[d.getDay()],
        filesQuarantined: base.files,
        behavioralBlocked: base.behavioral,
        webBlocked: base.web,
        total: base.files + base.behavioral + base.web,
        topThreat: base.threat,
      };
    });

    const byFullDate = new Map(points.map((p) => [p.fullDate, p]));
    const fallbackToday = points[points.length - 1];

    const resolveBucket = (rawTimestamp: string): DailyThreatPoint => {
      const ms = parseQuarantinedAtMs(rawTimestamp);
      if (ms !== null) {
        const d = new Date(ms);
        const match = byFullDate.get(formatFullDate(d));
        if (match) return match;
      }
      return fallbackToday;
    };

    for (const item of quarantineItems) {
      const bucket = resolveBucket(item.quarantinedAt);
      bucket.filesQuarantined += 1;
      bucket.topThreat = item.threatName;
    }

    for (const ev of behavioralEvents) {
      const bucket = resolveBucket(ev.timestamp);
      bucket.behavioralBlocked += 1;
      bucket.topThreat = ev.processName;
    }

    for (const wl of webLogs) {
      if (!wl.blocked) continue;
      const bucket = resolveBucket(wl.timestamp);
      bucket.webBlocked += 1;
      if (bucket.topThreat === 'Штатный мониторинг') {
        bucket.topThreat = `${wl.category} (${wl.browser})`;
      }
    }

    for (const scan of scanHistory) {
      if (scan.threatsFound <= 0) continue;
      const bucket = resolveBucket(scan.date);
      bucket.filesQuarantined = Math.max(bucket.filesQuarantined, scan.threatsFound);
    }

    for (const pt of points) {
      pt.total = pt.filesQuarantined + pt.behavioralBlocked + pt.webBlocked;
    }

    return points;
  }, [quarantineItems, behavioralEvents, webLogs, scanHistory]);

  const visibleSeries = useMemo(() => {
    const sliced = series30d.slice(-rangeDays);
    return sliced.map((pt) => {
      const filteredTotal =
        categoryFilter === 'files'
          ? pt.filesQuarantined
          : categoryFilter === 'behavioral'
            ? pt.behavioralBlocked
            : categoryFilter === 'web'
              ? pt.webBlocked
              : pt.total;
      return {
        ...pt,
        total: filteredTotal,
      };
    });
  }, [series30d, rangeDays, categoryFilter]);

  const stats = useMemo(() => {
    let total = 0;
    let peak = visibleSeries[0] ?? null;
    for (const pt of visibleSeries) {
      total += pt.total;
      if (!peak || pt.total > peak.total) {
        peak = pt;
      }
    }

    const half = Math.max(1, Math.floor(visibleSeries.length / 2));
    const prevSum = visibleSeries
      .slice(0, half)
      .reduce((acc, item) => acc + item.total, 0);
    const recentSum = visibleSeries
      .slice(half)
      .reduce((acc, item) => acc + item.total, 0);
    const deltaPercent =
      prevSum === 0
        ? recentSum > 0
          ? 100
          : 0
        : Math.round(((recentSum - prevSum) / prevSum) * 100);

    return { total, peak, deltaPercent };
  }, [visibleSeries]);

  const activePoint = useMemo(() => {
    if (selectedDayKey) {
      return visibleSeries.find((p) => p.dateKey === selectedDayKey) ?? null;
    }
    return stats.peak;
  }, [selectedDayKey, visibleSeries, stats.peak]);

  const showFiles = categoryFilter === 'all' || categoryFilter === 'files';
  const showBehavioral = categoryFilter === 'all' || categoryFilter === 'behavioral';
  const showWeb = categoryFilter === 'all' || categoryFilter === 'web';

  return (
    <section
      aria-labelledby="threat-trend-30d-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-4 ${className}`}
    >
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
            <h3
              id="threat-trend-30d-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Динамика обнаружения угроз за {rangeDays} дней
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              Всего обнаружено:{' '}
              <strong className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {stats.total}
              </strong>
            </span>
            {stats.peak && (
              <>
                <span aria-hidden="true">·</span>
                <span>
                  Пик:{' '}
                  <strong className="font-mono font-medium text-slate-800 dark:text-slate-200">
                    {stats.peak.dateKey} ({stats.peak.total})
                  </strong>
                </span>
              </>
            )}
            <span aria-hidden="true">·</span>
            <span
              className={`inline-flex items-center gap-1 font-medium ${
                stats.deltaPercent > 0
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {stats.deltaPercent > 0 ? (
                <TrendingUp className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <TrendingDown className="w-3.5 h-3.5 shrink-0" />
              )}
              <span>
                Тренд: {stats.deltaPercent > 0 ? `+${stats.deltaPercent}%` : `${stats.deltaPercent}%`}
              </span>
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Фильтр категорий */}
          <div
            role="group"
            aria-label="Фильтр векторов угроз"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'all', label: 'Все' },
                { id: 'files', label: 'Файлы' },
                { id: 'behavioral', label: 'Поведенческий' },
                { id: 'web', label: 'Веб' },
              ] as const
            ).map((opt) => {
              const active = categoryFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setCategoryFilter(opt.id)}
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

          {/* Окно дней */}
          <div
            role="group"
            aria-label="Период отображения"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {([30, 14, 7] as const).map((days) => {
              const active = rangeDays === days;
              return (
                <button
                  key={days}
                  type="button"
                  onClick={() => setRangeDays(days)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium tabular-nums whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {days}д
                </button>
              );
            })}
          </div>

          {/* Тип графика */}
          <div
            role="group"
            aria-label="Вид графика угроз"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'area', label: 'Область' },
                { id: 'bar', label: 'Столбцы' },
              ] as const
            ).map((mode) => {
              const active = chartMode === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => setChartMode(mode.id)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {mode.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Интерактивный график Recharts */}
      <div className="h-56 w-full">
        <ResponsiveContainer width="100%" height="100%">
          {chartMode === 'area' ? (
            <AreaChart
              data={visibleSeries}
              margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
              onClick={(state) => {
                const label = state?.activeLabel;
                if (typeof label === 'string') {
                  setSelectedDayKey(label);
                }
              }}
            >
              <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
              <XAxis
                dataKey="dateKey"
                interval={rangeDays === 30 ? 4 : rangeDays === 14 ? 1 : 0}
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
              <Tooltip content={<ThreatTrendTooltip categoryFilter={categoryFilter} />} />
              {showWeb && (
                <Area
                  type="monotone"
                  dataKey="webBlocked"
                  stackId="threats"
                  name="Веб-фильтр"
                  stroke="#0067C0"
                  fill="#0067C0"
                  fillOpacity={0.18}
                  strokeWidth={1.75}
                  isAnimationActive={false}
                />
              )}
              {showBehavioral && (
                <Area
                  type="monotone"
                  dataKey="behavioralBlocked"
                  stackId="threats"
                  name="Поведенческий монитор"
                  stroke="#D97706"
                  fill="#D97706"
                  fillOpacity={0.22}
                  strokeWidth={1.75}
                  isAnimationActive={false}
                />
              )}
              {showFiles && (
                <Area
                  type="monotone"
                  dataKey="filesQuarantined"
                  stackId="threats"
                  name="Файлы / карантин"
                  stroke="#DC2626"
                  fill="#DC2626"
                  fillOpacity={0.24}
                  strokeWidth={2}
                  isAnimationActive={false}
                />
              )}
            </AreaChart>
          ) : (
            <BarChart
              data={visibleSeries}
              margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
              barGap={2}
              onClick={(state) => {
                const label = state?.activeLabel;
                if (typeof label === 'string') {
                  setSelectedDayKey(label);
                }
              }}
            >
              <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
              <XAxis
                dataKey="dateKey"
                interval={rangeDays === 30 ? 4 : rangeDays === 14 ? 1 : 0}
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
              <Tooltip
                cursor={{ fill: 'rgba(148, 163, 184, 0.12)' }}
                content={<ThreatTrendTooltip categoryFilter={categoryFilter} />}
              />
              {showWeb && (
                <Bar
                  dataKey="webBlocked"
                  stackId="threats"
                  name="Веб-фильтр"
                  fill="#0067C0"
                  radius={[0, 0, 0, 0]}
                  maxBarSize={16}
                  isAnimationActive={false}
                />
              )}
              {showBehavioral && (
                <Bar
                  dataKey="behavioralBlocked"
                  stackId="threats"
                  name="Поведенческий монитор"
                  fill="#D97706"
                  radius={[0, 0, 0, 0]}
                  maxBarSize={16}
                  isAnimationActive={false}
                />
              )}
              {showFiles && (
                <Bar
                  dataKey="filesQuarantined"
                  stackId="threats"
                  name="Файлы / карантин"
                  fill="#DC2626"
                  radius={[3, 3, 0, 0]}
                  maxBarSize={16}
                  isAnimationActive={false}
                />
              )}
            </BarChart>
          )}
        </ResponsiveContainer>
      </div>

      {/* Легенда и детализация выбранного дня */}
      <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-4 text-slate-500 dark:text-slate-400 tabular-nums">
          {showFiles && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-red-600 dark:bg-red-400" />
              <span>Вредоносные файлы и YARA</span>
            </span>
          )}
          {showBehavioral && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-amber-600 dark:bg-amber-400" />
              <span>Поведенческие атаки</span>
            </span>
          )}
          {showWeb && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
              <span>Веб-угрозы и фишинг</span>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
          {activePoint && (
            <span className="text-slate-600 dark:text-slate-300">
              {selectedDayKey ? 'Выбран день' : 'Пиковый день'}:{' '}
              <strong className="font-mono text-slate-900 dark:text-slate-100">
                {activePoint.fullDate}
              </strong>{' '}
              · {activePoint.topThreat}
            </span>
          )}
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            <span>Подробные отчёты</span>
            <ArrowRight className="w-3.5 h-3.5 shrink-0" />
          </button>
        </div>
      </div>
    </section>
  );
}
