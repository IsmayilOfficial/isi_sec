import { useMemo, useState } from 'react';
import { BarChart3 } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ScanHistoryEntry } from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';

interface ThreatHistogramWidgetProps {
  scanHistory: ScanHistoryEntry[];
}

type HistogramGranularity = 'day' | 'week';

interface HistogramBucket {
  key: string;
  label: string;
  rangeLabel: string;
  threats: number;
  scansCount: number;
  filesChecked: number;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const DAY_BUCKET_COUNT = 14;
const WEEK_BUCKET_COUNT = 8;

function toLocalDayStart(dt: Date): Date {
  return new Date(dt.getFullYear(), dt.getMonth(), dt.getDate());
}

function toLocalWeekStart(dt: Date): Date {
  const dayStart = toLocalDayStart(dt);
  const mondayOffset = (dayStart.getDay() + 6) % 7;
  return new Date(dayStart.getTime() - mondayOffset * MS_PER_DAY);
}

function toLocalDateKey(dt: Date): string {
  const y = dt.getFullYear();
  const m = String(dt.getMonth() + 1).padStart(2, '0');
  const d = String(dt.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function formatShortDate(dt: Date): string {
  const d = String(dt.getDate()).padStart(2, '0');
  const m = String(dt.getMonth() + 1).padStart(2, '0');
  return `${d}.${m}`;
}

function formatFullDate(dt: Date): string {
  const d = String(dt.getDate()).padStart(2, '0');
  const m = String(dt.getMonth() + 1).padStart(2, '0');
  return `${d}.${m}.${dt.getFullYear()}`;
}

function getBarColor(threats: number): string {
  if (threats <= 0) return '#CBD5E1';
  if (threats <= 2) return '#F59E0B';
  return '#DC2626';
}

interface HistogramTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: HistogramBucket;
  }>;
  granularity: HistogramGranularity;
}

function HistogramTooltip({ active, payload, granularity }: HistogramTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const bucket = payload[0]?.payload;
  if (!bucket) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1">
      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        {bucket.rangeLabel}
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
        <span className="flex items-center gap-1.5">
          <span
            className="w-2 h-2 rounded-xs"
            style={{ backgroundColor: getBarColor(bucket.threats) }}
          />
          Обнаружено угроз
        </span>
        <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
          {bucket.threats}
        </span>
      </div>
      <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 flex items-center justify-between gap-4 text-slate-500 dark:text-slate-400 tabular-nums">
        <span>{granularity === 'day' ? 'Проверок за день' : 'Проверок за неделю'}</span>
        <span className="font-mono text-slate-700 dark:text-slate-200">
          {bucket.scansCount} ({bucket.filesChecked.toLocaleString('ru-RU')} файл.)
        </span>
      </div>
    </div>
  );
}

export function ThreatHistogramWidget({ scanHistory }: ThreatHistogramWidgetProps) {
  const [granularity, setGranularity] = useState<HistogramGranularity>('day');

  const { buckets, totalThreats, totalScans, peakBucket } = useMemo(() => {
    const parsedEntries: Array<{
      date: Date;
      threatsFound: number;
      filesChecked: number;
    }> = [];

    const todayStart = toLocalDayStart(new Date());
    let anchorDayMs = todayStart.getTime();

    for (const entry of scanHistory) {
      const parsedMs = parseQuarantinedAtMs(entry.date);
      if (parsedMs === null) continue;
      const dt = new Date(parsedMs);
      const dayMs = toLocalDayStart(dt).getTime();
      if (dayMs > anchorDayMs) {
        anchorDayMs = dayMs;
      }
      parsedEntries.push({
        date: dt,
        threatsFound: Math.max(0, entry.threatsFound),
        filesChecked: Math.max(0, entry.filesChecked),
      });
    }

    const resultBuckets: HistogramBucket[] = [];

    if (granularity === 'day') {
      const byDay = new Map<
        string,
        { threats: number; scansCount: number; filesChecked: number }
      >();

      for (const item of parsedEntries) {
        const key = toLocalDateKey(item.date);
        const prev = byDay.get(key) ?? { threats: 0, scansCount: 0, filesChecked: 0 };
        byDay.set(key, {
          threats: prev.threats + item.threatsFound,
          scansCount: prev.scansCount + 1,
          filesChecked: prev.filesChecked + item.filesChecked,
        });
      }

      for (let offset = DAY_BUCKET_COUNT - 1; offset >= 0; offset -= 1) {
        const dt = new Date(anchorDayMs - offset * MS_PER_DAY);
        const key = toLocalDateKey(dt);
        const agg = byDay.get(key);
        resultBuckets.push({
          key,
          label: formatShortDate(dt),
          rangeLabel: formatFullDate(dt),
          threats: agg?.threats ?? 0,
          scansCount: agg?.scansCount ?? 0,
          filesChecked: agg?.filesChecked ?? 0,
        });
      }
    } else {
      const anchorWeekStart = toLocalWeekStart(new Date(anchorDayMs));
      const byWeek = new Map<
        string,
        { threats: number; scansCount: number; filesChecked: number }
      >();

      for (const item of parsedEntries) {
        const weekStart = toLocalWeekStart(item.date);
        const key = toLocalDateKey(weekStart);
        const prev = byWeek.get(key) ?? { threats: 0, scansCount: 0, filesChecked: 0 };
        byWeek.set(key, {
          threats: prev.threats + item.threatsFound,
          scansCount: prev.scansCount + 1,
          filesChecked: prev.filesChecked + item.filesChecked,
        });
      }

      for (let offset = WEEK_BUCKET_COUNT - 1; offset >= 0; offset -= 1) {
        const weekStart = new Date(anchorWeekStart.getTime() - offset * 7 * MS_PER_DAY);
        const weekEnd = new Date(weekStart.getTime() + 6 * MS_PER_DAY);
        const key = toLocalDateKey(weekStart);
        const agg = byWeek.get(key);
        resultBuckets.push({
          key,
          label: `${formatShortDate(weekStart)}–${formatShortDate(weekEnd)}`,
          rangeLabel: `${formatFullDate(weekStart)} – ${formatFullDate(weekEnd)}`,
          threats: agg?.threats ?? 0,
          scansCount: agg?.scansCount ?? 0,
          filesChecked: agg?.filesChecked ?? 0,
        });
      }
    }

    let threatsSum = 0;
    let scansSum = 0;
    let maxBucket: HistogramBucket | null = null;
    for (const bucket of resultBuckets) {
      threatsSum += bucket.threats;
      scansSum += bucket.scansCount;
      if (bucket.threats > 0 && (!maxBucket || bucket.threats >= maxBucket.threats)) {
        maxBucket = bucket;
      }
    }

    return {
      buckets: resultBuckets,
      totalThreats: threatsSum,
      totalScans: scansSum,
      peakBucket: maxBucket,
    };
  }, [scanHistory, granularity]);

  return (
    <section
      aria-labelledby="threat-histogram-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h3
              id="threat-histogram-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Гистограмма обнаруженных угроз
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {granularity === 'day'
              ? `Распределение по дням (последние ${DAY_BUCKET_COUNT} дн.)`
              : `Распределение по неделям (последние ${WEEK_BUCKET_COUNT} нед.)`}
            {' · '}обнаружено {totalThreats} · проверок {totalScans}
            {peakBucket ? ` · пик ${peakBucket.threats} (${peakBucket.label})` : ''}
          </p>
        </div>

        <div
          role="group"
          aria-label="Группировка гистограммы угроз"
          className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] no-print self-start lg:self-auto shrink-0"
        >
          {(
            [
              { id: 'day', label: 'По дням' },
              { id: 'week', label: 'По неделям' },
            ] as const
          ).map((option) => {
            const active = granularity === option.id;
            return (
              <button
                key={option.id}
                type="button"
                onClick={() => setGranularity(option.id)}
                aria-pressed={active}
                className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  active
                    ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </div>
      </div>

      {scanHistory.length === 0 ? (
        <div className="h-56 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
          История проверок пуста — гистограмма появится после первого сканирования.
        </div>
      ) : (
        <div className="h-56 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={buckets} margin={{ top: 8, right: 10, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
              <XAxis
                dataKey="label"
                interval={granularity === 'day' ? 1 : 0}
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
                content={<HistogramTooltip granularity={granularity} />}
              />
              <Bar
                dataKey="threats"
                name="Обнаружено угроз"
                radius={[4, 4, 0, 0]}
                maxBarSize={granularity === 'day' ? 28 : 44}
                isAnimationActive={false}
              >
                {buckets.map((bucket) => (
                  <Cell key={bucket.key} fill={getBarColor(bucket.threats)} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-amber-500" />
          <span>1–2 угрозы</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-red-600" />
          <span>3 и более угроз</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-xs bg-slate-300 dark:bg-slate-600" />
          <span>Без угроз (0)</span>
        </span>
      </div>
    </section>
  );
}
