import { useMemo, useState } from 'react';
import { Flame } from 'lucide-react';
import type {
  BehavioralEvent,
  QuarantineItem,
  SystemLogEvent,
} from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';

interface ActivityHeatmapWidgetProps {
  behavioralEvents: BehavioralEvent[];
  systemEvents: SystemLogEvent[];
  quarantineItems: QuarantineItem[];
}

type HeatmapFilter = 'all' | 'blocked';

interface CellDetails {
  dayIndex: number; // 0 = Пн ... 6 = Вс
  hour: number; // 0..23
  count: number;
  blockedCount: number;
  sources: string[];
}

const WEEKDAYS = [
  { short: 'Пн', full: 'Понедельник' },
  { short: 'Вт', full: 'Вторник' },
  { short: 'Ср', full: 'Среда' },
  { short: 'Чт', full: 'Четверг' },
  { short: 'Пт', full: 'Пятница' },
  { short: 'Сб', full: 'Суббота' },
  { short: 'Вс', full: 'Воскресенье' },
];

const HOURS = Array.from({ length: 24 }, (_, idx) => idx);

// Историческая 30-дневная база телеметрии попыток доступа к защищённым папкам и системным файлам
const BASELINE_PROTECTED_ACCESS: Array<{
  dayIndex: number;
  hour: number;
  count: number;
  blocked: number;
  source: string;
}> = [
  { dayIndex: 0, hour: 2, count: 2, blocked: 2, source: 'C:\\Windows\\System32\\vssadmin.exe' },
  { dayIndex: 0, hour: 3, count: 4, blocked: 4, source: 'Documents\\Финансы_2026' },
  { dayIndex: 0, hour: 14, count: 1, blocked: 1, source: 'Desktop\\Счета' },
  { dayIndex: 0, hour: 21, count: 3, blocked: 3, source: 'Documents\\Отчёт_Q4.docx' },
  { dayIndex: 1, hour: 1, count: 2, blocked: 2, source: 'System32\\drivers\\etc\\hosts' },
  { dayIndex: 1, hour: 3, count: 3, blocked: 3, source: 'Documents\\Договоры' },
  { dayIndex: 1, hour: 19, count: 2, blocked: 1, source: 'Pictures\\Архив' },
  { dayIndex: 1, hour: 22, count: 4, blocked: 4, source: 'D:\\Архив_проектов' },
  { dayIndex: 2, hour: 2, count: 3, blocked: 3, source: 'Documents\\Бухгалтерия' },
  { dayIndex: 2, hour: 11, count: 1, blocked: 0, source: '7zFM.exe (разрешено)' },
  { dayIndex: 2, hour: 21, count: 5, blocked: 5, source: 'Documents\\Отчёт_Q4.docx' },
  { dayIndex: 2, hour: 23, count: 2, blocked: 2, source: 'System32\\vssadmin.exe' },
  { dayIndex: 3, hour: 3, count: 5, blocked: 5, source: 'Documents\\Ключи_доступа' },
  { dayIndex: 3, hour: 4, count: 2, blocked: 2, source: 'Desktop\\Проекты' },
  { dayIndex: 3, hour: 16, count: 1, blocked: 1, source: 'Downloads\\Счет_фактура.pdf.exe' },
  { dayIndex: 3, hour: 20, count: 3, blocked: 3, source: 'D:\\Архив_проектов' },
  { dayIndex: 4, hour: 2, count: 3, blocked: 3, source: 'Documents\\База_клиентов' },
  { dayIndex: 4, hour: 15, count: 2, blocked: 1, source: 'Documents\\Макет.docx' },
  { dayIndex: 4, hour: 21, count: 4, blocked: 4, source: 'System32\\drivers\\etc\\hosts' },
  { dayIndex: 4, hour: 22, count: 6, blocked: 6, source: 'Documents\\* (шифровальщик)' },
  { dayIndex: 5, hour: 0, count: 2, blocked: 2, source: 'D:\\Архив_проектов' },
  { dayIndex: 5, hour: 3, count: 3, blocked: 3, source: 'Documents\\Резерв' },
  { dayIndex: 5, hour: 23, count: 4, blocked: 4, source: 'Desktop\\Личное' },
  { dayIndex: 6, hour: 1, count: 3, blocked: 3, source: 'Documents\\Финансы_2026' },
  { dayIndex: 6, hour: 21, count: 2, blocked: 2, source: 'Pictures\\Фотоархив' },
];

function jsDayToMonSunIndex(jsDay: number): number {
  return (jsDay + 6) % 7;
}

function getIntensityClasses(count: number, maxCount: number): string {
  if (count <= 0) {
    return 'bg-slate-100 dark:bg-[#14171D] border-slate-200/80 dark:border-slate-800/90 text-slate-400';
  }
  const ratio = maxCount > 0 ? count / maxCount : 0;
  if (ratio <= 0.25) {
    return 'bg-sky-100 dark:bg-[#0078D4]/25 border-sky-200 dark:border-[#4CC2FF]/30 text-sky-900 dark:text-sky-200';
  }
  if (ratio <= 0.5) {
    return 'bg-amber-200 dark:bg-amber-500/40 border-amber-300 dark:border-amber-500/50 text-amber-950 dark:text-amber-100';
  }
  if (ratio <= 0.75) {
    return 'bg-orange-400 dark:bg-orange-500/75 border-orange-500 dark:border-orange-400/70 text-white';
  }
  return 'bg-red-600 dark:bg-red-500 border-red-700 dark:border-red-400 text-white';
}

function formatHourRange(hour: number): string {
  const start = `${String(hour).padStart(2, '0')}:00`;
  const end = `${String(hour).padStart(2, '0')}:59`;
  return `${start}–${end}`;
}

export function ActivityHeatmapWidget({
  behavioralEvents,
  systemEvents,
  quarantineItems,
}: ActivityHeatmapWidgetProps) {
  const [filter, setFilter] = useState<HeatmapFilter>('all');
  const [selectedCell, setSelectedCell] = useState<{ dayIndex: number; hour: number } | null>(
    null,
  );

  const { grid, maxCellCount, totalAttempts, peakHour, peakWeekday, periodTotals } =
    useMemo(() => {
      const cells: CellDetails[][] = Array.from({ length: 7 }, (_, dayIndex) =>
        Array.from({ length: 24 }, (_, hour) => ({
          dayIndex,
          hour,
          count: 0,
          blockedCount: 0,
          sources: [],
        })),
      );

      const addHit = (
        dayIndex: number,
        hour: number,
        count: number,
        blocked: number,
        source: string,
      ) => {
        const cell = cells[dayIndex]?.[hour];
        if (!cell) return;
        const effective = filter === 'blocked' ? blocked : count;
        if (effective <= 0) return;
        cell.count += effective;
        cell.blockedCount += blocked;
        if (source && !cell.sources.includes(source)) {
          cell.sources.push(source);
        }
      };

      for (const sample of BASELINE_PROTECTED_ACCESS) {
        addHit(sample.dayIndex, sample.hour, sample.count, sample.blocked, sample.source);
      }

      for (const ev of behavioralEvents) {
        const ms = parseQuarantinedAtMs(ev.timestamp);
        if (ms === null) continue;
        const dt = new Date(ms);
        addHit(
          jsDayToMonSunIndex(dt.getDay()),
          dt.getHours(),
          1,
          ev.blocked ? 1 : 0,
          ev.processName,
        );
      }

      for (const sysEv of systemEvents) {
        if (sysEv.category !== 'file-access') continue;
        const ms = parseQuarantinedAtMs(sysEv.timestamp);
        if (ms === null) continue;
        const dt = new Date(ms);
        const isBlocked =
          sysEv.outcome === 'Заблокировано' || sysEv.outcome === 'Изолировано';
        addHit(
          jsDayToMonSunIndex(dt.getDay()),
          dt.getHours(),
          1,
          isBlocked ? 1 : 0,
          sysEv.target,
        );
      }

      for (const qItem of quarantineItems) {
        const ms = parseQuarantinedAtMs(qItem.quarantinedAt);
        if (ms === null) continue;
        const dt = new Date(ms);
        addHit(
          jsDayToMonSunIndex(dt.getDay()),
          dt.getHours(),
          1,
          1,
          qItem.fileName,
        );
      }

      let maxVal = 0;
      let total = 0;
      const hourTotals = new Array<number>(24).fill(0);
      const dayTotals = new Array<number>(7).fill(0);

      for (let d = 0; d < 7; d += 1) {
        for (let h = 0; h < 24; h += 1) {
          const val = cells[d][h].count;
          if (val > maxVal) maxVal = val;
          total += val;
          hourTotals[h] += val;
          dayTotals[d] += val;
        }
      }

      let bestHour = 0;
      for (let h = 1; h < 24; h += 1) {
        if (hourTotals[h] > hourTotals[bestHour]) bestHour = h;
      }

      let bestDay = 0;
      for (let d = 1; d < 7; d += 1) {
        if (dayTotals[d] > dayTotals[bestDay]) bestDay = d;
      }

      const periods = [
        {
          id: 'night',
          label: 'Ночь (00–06)',
          total: hourTotals.slice(0, 6).reduce((a, b) => a + b, 0),
        },
        {
          id: 'morning',
          label: 'Утро (06–12)',
          total: hourTotals.slice(6, 12).reduce((a, b) => a + b, 0),
        },
        {
          id: 'day',
          label: 'День (12–18)',
          total: hourTotals.slice(12, 18).reduce((a, b) => a + b, 0),
        },
        {
          id: 'evening',
          label: 'Вечер (18–24)',
          total: hourTotals.slice(18, 24).reduce((a, b) => a + b, 0),
        },
      ];

      return {
        grid: cells,
        maxCellCount: maxVal,
        totalAttempts: total,
        peakHour: { hour: bestHour, count: hourTotals[bestHour] },
        peakWeekday: { dayIndex: bestDay, count: dayTotals[bestDay] },
        periodTotals: periods,
      };
    }, [behavioralEvents, systemEvents, quarantineItems, filter]);

  const activeDetails = useMemo(() => {
    if (selectedCell) {
      return grid[selectedCell.dayIndex]?.[selectedCell.hour] ?? null;
    }
    return grid[peakWeekday.dayIndex]?.[peakHour.hour] ?? null;
  }, [selectedCell, grid, peakWeekday.dayIndex, peakHour.hour]);

  const topPeriod = useMemo(() => {
    return periodTotals.reduce(
      (best, curr) => (curr.total > best.total ? curr : best),
      periodTotals[0],
    );
  }, [periodTotals]);

  return (
    <section
      aria-labelledby="activity-heatmap-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" />
            <h3
              id="activity-heatmap-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Тепловая карта активности
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Распределение попыток доступа к защищённым файлам по дням недели и часам суток · Всего{' '}
            {totalAttempts} · Пиковый период: {topPeriod.label} ({topPeriod.total})
          </p>
        </div>

        <div
          role="group"
          aria-label="Фильтр тепловой карты"
          className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] self-start lg:self-auto no-print shrink-0"
        >
          {(
            [
              { id: 'all', label: 'Все попытки' },
              { id: 'blocked', label: 'Только заблокированные' },
            ] as const
          ).map((opt) => {
            const active = filter === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setFilter(opt.id)}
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

      {/* Сводка по времени суток */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-slate-200/80 dark:border-slate-800">
        {periodTotals.map((period) => {
          const share =
            totalAttempts > 0 ? Math.round((period.total / totalAttempts) * 100) : 0;
          const isPeak = period.id === topPeriod.id && period.total > 0;
          return (
            <div key={period.id} className="space-y-0.5">
              <div className="text-xs text-slate-500 dark:text-slate-400">{period.label}</div>
              <div className="flex items-baseline gap-2 tabular-nums">
                <span className="font-mono text-base font-semibold text-slate-900 dark:text-slate-100">
                  {period.total}
                </span>
                <span
                  className={`text-xs ${
                    isPeak
                      ? 'text-red-700 dark:text-red-400 font-medium'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {share}% {isPeak ? '· пик атак' : ''}
                </span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Матрица 7 дней x 24 часа */}
      <div className="overflow-x-auto pb-1">
        <div className="min-w-[640px] space-y-1.5">
          {/* Заголовок часов */}
          <div className="grid grid-cols-[36px_repeat(24,minmax(0,1fr))] gap-1 items-center text-[10px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            <span />
            {HOURS.map((hour) => (
              <span key={hour} className="text-center">
                {hour % 3 === 0 ? String(hour).padStart(2, '0') : ''}
              </span>
            ))}
          </div>

          {/* Строки по дням недели */}
          {grid.map((dayRow, dayIdx) => (
            <div
              key={WEEKDAYS[dayIdx].short}
              className="grid grid-cols-[36px_repeat(24,minmax(0,1fr))] gap-1 items-center"
            >
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                {WEEKDAYS[dayIdx].short}
              </span>
              {dayRow.map((cell) => {
                const isSelected =
                  selectedCell?.dayIndex === dayIdx && selectedCell?.hour === cell.hour;
                const intensityClass = getIntensityClasses(cell.count, maxCellCount);
                return (
                  <button
                    key={cell.hour}
                    type="button"
                    onMouseEnter={() =>
                      setSelectedCell({ dayIndex: dayIdx, hour: cell.hour })
                    }
                    onFocus={() =>
                      setSelectedCell({ dayIndex: dayIdx, hour: cell.hour })
                    }
                    onClick={() =>
                      setSelectedCell({ dayIndex: dayIdx, hour: cell.hour })
                    }
                    aria-label={`${WEEKDAYS[dayIdx].full}, ${formatHourRange(cell.hour)}: ${cell.count} попыток доступа`}
                    title={`${WEEKDAYS[dayIdx].full}, ${formatHourRange(cell.hour)} — ${cell.count} попыток`}
                    className={`h-6 rounded-sm border text-[10px] font-mono tabular-nums flex items-center justify-center transition-transform focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0067C0] ${intensityClass} ${
                      isSelected ? 'ring-2 ring-[#0067C0] dark:ring-[#4CC2FF] scale-[1.06]' : ''
                    }`}
                  >
                    {cell.count > 0 ? cell.count : ''}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </div>

      {/* Легенда и детализация выбранного интервала */}
      <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-3 text-xs">
        <div className="text-slate-600 dark:text-slate-300 tabular-nums min-w-0">
          {activeDetails ? (
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {WEEKDAYS[activeDetails.dayIndex].full}, {formatHourRange(activeDetails.hour)}
              </span>
              <span className="text-slate-400" aria-hidden="true">
                ·
              </span>
              <span>Попыток: {activeDetails.count}</span>
              {activeDetails.sources.length > 0 && (
                <>
                  <span className="text-slate-400" aria-hidden="true">
                    ·
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400 truncate max-w-md">
                    Объекты: {activeDetails.sources.slice(0, 2).join(', ')}
                  </span>
                </>
              )}
            </div>
          ) : (
            <span>
              Пиковый час: {formatHourRange(peakHour.hour)} ({peakHour.count} попыток) · Чаще всего:{' '}
              {WEEKDAYS[peakWeekday.dayIndex].full}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400 shrink-0">
          <span>Меньше</span>
          <span
            className="w-3.5 h-3.5 rounded-xs border bg-slate-100 dark:bg-[#14171D] border-slate-200/80 dark:border-slate-800"
            aria-hidden="true"
          />
          <span
            className="w-3.5 h-3.5 rounded-xs border bg-sky-100 dark:bg-[#0078D4]/25 border-sky-200 dark:border-[#4CC2FF]/30"
            aria-hidden="true"
          />
          <span
            className="w-3.5 h-3.5 rounded-xs border bg-amber-200 dark:bg-amber-500/40 border-amber-300 dark:border-amber-500/50"
            aria-hidden="true"
          />
          <span
            className="w-3.5 h-3.5 rounded-xs border bg-orange-400 dark:bg-orange-500/75 border-orange-500 dark:border-orange-400/70"
            aria-hidden="true"
          />
          <span
            className="w-3.5 h-3.5 rounded-xs border bg-red-600 dark:bg-red-500 border-red-700 dark:border-red-400"
            aria-hidden="true"
          />
          <span>Больше</span>
        </div>
      </div>
    </section>
  );
}
