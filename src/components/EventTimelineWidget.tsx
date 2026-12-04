import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bug,
  CalendarClock,
  Check,
  CheckCheck,
  Globe,
  Lock,
  ShieldAlert,
} from 'lucide-react';
import type {
  BehavioralEvent,
  NavSection,
  QuarantineItem,
  ScanHistoryEntry,
  WebFilterLog,
} from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';

type ThreatVisualKind = 'ransomware' | 'virus' | 'pup' | 'phishing';

interface CriticalAlertItem {
  id: string;
  timestamp: string;
  sortMs: number;
  title: string;
  subtitle: string;
  kindLabel: string;
  kind: ThreatVisualKind;
  quarantineItemId?: string;
}

interface EventTimelineWidgetProps {
  quarantineItems: QuarantineItem[];
  behavioralEvents: BehavioralEvent[];
  webLogs: WebFilterLog[];
  scanHistory: ScanHistoryEntry[];
  onInspectInQuarantine: (quarantineItemId?: string) => void;
  onNavigate?: (section: NavSection) => void;
  className?: string;
}

interface ThreatForecast {
  hasPattern: boolean;
  riskLabel: string;
  headline: string;
  nextWindowLabel: string;
  timeBucketLabel: string;
  confidencePercent: number;
  analyzedIncidents: number;
  tone: 'high' | 'elevated' | 'low';
}

const WEEKDAY_DATIVE_PLURAL = [
  'по воскресеньям',
  'по понедельникам',
  'по вторникам',
  'по средам',
  'по четвергам',
  'по пятницам',
  'по субботам',
];

const WEEKDAY_SHORT = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];

function computePredictiveThreatForecast(
  scanHistory: ScanHistoryEntry[],
  behavioralEvents: BehavioralEvent[],
  now: Date = new Date(),
): ThreatForecast {
  const weekdayWeights = new Array<number>(7).fill(0);
  const hourWeights = new Array<number>(24).fill(0);
  let totalWeight = 0;
  let analyzedIncidents = 0;

  for (const entry of scanHistory) {
    if (entry.threatsFound <= 0) continue;
    const ms = parseQuarantinedAtMs(entry.date);
    if (ms === null) continue;
    const dt = new Date(ms);
    const weight = entry.threatsFound;
    weekdayWeights[dt.getDay()] += weight;
    hourWeights[dt.getHours()] += weight;
    totalWeight += weight;
    analyzedIncidents += entry.threatsFound;
  }

  for (const ev of behavioralEvents) {
    const ms = parseQuarantinedAtMs(ev.timestamp);
    if (ms === null) continue;
    const dt = new Date(ms);
    const weight = ev.blocked ? 2 : 1;
    weekdayWeights[dt.getDay()] += weight;
    hourWeights[dt.getHours()] += weight;
    totalWeight += weight;
    analyzedIncidents += 1;
  }

  if (totalWeight <= 0) {
    return {
      hasPattern: false,
      riskLabel: 'Низкий риск',
      headline: 'Регулярной активности угроз не выявлено',
      nextWindowLabel: 'Плановый мониторинг в штатном режиме',
      timeBucketLabel: 'Весь день',
      confidencePercent: 0,
      analyzedIncidents: 0,
      tone: 'low',
    };
  }

  let peakDay = 0;
  for (let d = 1; d < 7; d += 1) {
    if (weekdayWeights[d] > weekdayWeights[peakDay]) peakDay = d;
  }

  const buckets = [
    { label: 'ночью (00:00–06:00)', sum: hourWeights.slice(0, 6).reduce((a, b) => a + b, 0), centerHour: 3 },
    { label: 'утром (06:00–12:00)', sum: hourWeights.slice(6, 12).reduce((a, b) => a + b, 0), centerHour: 9 },
    { label: 'днём (12:00–18:00)', sum: hourWeights.slice(12, 18).reduce((a, b) => a + b, 0), centerHour: 15 },
    { label: 'вечером (18:00–24:00)', sum: hourWeights.slice(18, 24).reduce((a, b) => a + b, 0), centerHour: 21 },
  ];
  const peakBucket = buckets.reduce((best, curr) => (curr.sum > best.sum ? curr : best), buckets[0]);

  let peakHour = peakBucket.centerHour;
  let peakHourWeight = -1;
  for (let h = 0; h < 24; h += 1) {
    if (hourWeights[h] > peakHourWeight) {
      peakHourWeight = hourWeights[h];
      peakHour = h;
    }
  }

  const sharePercent = Math.round((weekdayWeights[peakDay] / totalWeight) * 100);
  const confidencePercent = Math.min(92, Math.max(28, sharePercent + analyzedIncidents * 3));
  const tone: ThreatForecast['tone'] =
    sharePercent >= 35 || analyzedIncidents >= 6 ? 'high' : 'elevated';
  const riskLabel = tone === 'high' ? 'Высокий риск атак' : 'Повышенный риск атак';
  const headline = `${riskLabel} ${WEEKDAY_DATIVE_PLURAL[peakDay]}`;

  // Ближайшая следующая дата прогнозируемого пикового дня недели
  let daysUntilNext = (peakDay - now.getDay() + 7) % 7;
  if (daysUntilNext === 0 && now.getHours() > peakHour) {
    daysUntilNext = 7;
  }
  const nextDate = new Date(now);
  nextDate.setDate(now.getDate() + daysUntilNext);
  const nextDateStr = nextDate.toLocaleDateString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
  const hourStr = `${String(peakHour).padStart(2, '0')}:00`;
  const nextWindowLabel =
    daysUntilNext === 0
      ? `Сегодня (${WEEKDAY_SHORT[peakDay]}), около ${hourStr}`
      : `${WEEKDAY_SHORT[peakDay]}, ${nextDateStr} около ${hourStr}`;

  return {
    hasPattern: true,
    riskLabel,
    headline,
    nextWindowLabel,
    timeBucketLabel: peakBucket.label,
    confidencePercent,
    analyzedIncidents,
    tone,
  };
}

function detectThreatVisualKind(
  text: string,
  detectionLayer?: string,
): { kind: ThreatVisualKind; kindLabel: string } {
  const lower = text.toLowerCase();
  if (
    detectionLayer === 'Поведенческий монитор' ||
    /ransom|crypt|locker|shadow|vssadmin|шифр|вымог/.test(lower)
  ) {
    return { kind: 'ransomware', kindLabel: 'Шифровальщик' };
  }
  if (/pup|adware|bundler|toolbar|optional|нежелат/.test(lower)) {
    return { kind: 'pup', kindLabel: 'PUP / Adware' };
  }
  if (/phish|фишинг|http|url/.test(lower)) {
    return { kind: 'phishing', kindLabel: 'Веб-угроза' };
  }
  return { kind: 'virus', kindLabel: 'Вирус / Троян' };
}

function ThreatTypeIcon({ kind }: { kind: ThreatVisualKind }) {
  switch (kind) {
    case 'ransomware':
      return (
        <div className="w-8 h-8 rounded-lg bg-red-50 dark:bg-red-950/50 text-red-600 dark:text-red-400 flex items-center justify-center shrink-0">
          <Lock className="w-4 h-4" />
        </div>
      );
    case 'pup':
      return (
        <div className="w-8 h-8 rounded-lg bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400 flex items-center justify-center shrink-0">
          <AlertTriangle className="w-4 h-4" />
        </div>
      );
    case 'phishing':
      return (
        <div className="w-8 h-8 rounded-lg bg-sky-50 dark:bg-sky-950/50 text-[#0067C0] dark:text-[#4CC2FF] flex items-center justify-center shrink-0">
          <Globe className="w-4 h-4" />
        </div>
      );
    case 'virus':
    default:
      return (
        <div className="w-8 h-8 rounded-lg bg-blue-50 dark:bg-blue-950/50 text-[#0067C0] dark:text-[#4CC2FF] flex items-center justify-center shrink-0">
          <Bug className="w-4 h-4" />
        </div>
      );
  }
}

const SEEN_ALERTS_STORAGE_KEY = 'isisec_seen_timeline_alerts';

export function EventTimelineWidget({
  quarantineItems,
  behavioralEvents,
  webLogs,
  scanHistory,
  onInspectInQuarantine,
  onNavigate,
  className = '',
}: EventTimelineWidgetProps) {
  const [seenAlertIds, setSeenAlertIds] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(SEEN_ALERTS_STORAGE_KEY);
      if (!saved) return [];
      const parsed = JSON.parse(saved);
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(SEEN_ALERTS_STORAGE_KEY, JSON.stringify(seenAlertIds));
    } catch {
      // Игнорируем ошибку квоты хранилища
    }
  }, [seenAlertIds]);

  const allSortedAlerts = useMemo<CriticalAlertItem[]>(() => {
    const combined: CriticalAlertItem[] = [];

    for (const item of quarantineItems) {
      const meta = detectThreatVisualKind(
        `${item.threatName} ${item.fileName}`,
        item.detectionLayer,
      );
      combined.push({
        id: `q-${item.id}`,
        timestamp: item.quarantinedAt,
        sortMs: parseQuarantinedAtMs(item.quarantinedAt) ?? 0,
        title: item.threatName,
        subtitle: `${item.fileName} · Слой: ${item.detectionLayer}`,
        kindLabel: meta.kindLabel,
        kind: meta.kind,
        quarantineItemId: item.id,
      });
    }

    for (const ev of behavioralEvents) {
      if (!ev.blocked) continue;
      combined.push({
        id: `b-${ev.id}`,
        timestamp: ev.timestamp,
        sortMs: parseQuarantinedAtMs(ev.timestamp) ?? 0,
        title: `Блокировка процесса ${ev.processName}`,
        subtitle: `${ev.action} (PID ${ev.pid})`,
        kindLabel: 'Шифровальщик',
        kind: 'ransomware',
      });
    }

    for (const log of webLogs) {
      if (!log.blocked) continue;
      combined.push({
        id: `w-${log.id}`,
        timestamp: log.timestamp,
        sortMs: parseQuarantinedAtMs(log.timestamp) ?? 0,
        title: `${log.category}: доступ заблокирован`,
        subtitle: `${log.url} (${log.browser})`,
        kindLabel: 'Веб-угроза',
        kind: 'phishing',
      });
    }

    return combined.sort((a, b) => b.sortMs - a.sortMs);
  }, [quarantineItems, behavioralEvents, webLogs]);

  const seenSet = useMemo(() => new Set(seenAlertIds), [seenAlertIds]);

  const unreadAlerts = useMemo(
    () => allSortedAlerts.filter((alert) => !seenSet.has(alert.id)),
    [allSortedAlerts, seenSet],
  );

  const recentAlerts = useMemo(() => unreadAlerts.slice(0, 5), [unreadAlerts]);
  const dismissedCount = allSortedAlerts.length - unreadAlerts.length;

  const markAlertAsSeen = (id: string) => {
    setSeenAlertIds((prev) => (prev.includes(id) ? prev : [...prev, id]));
  };

  const markAllAsSeen = () => {
    const allIds = allSortedAlerts.map((a) => a.id);
    setSeenAlertIds((prev) => Array.from(new Set([...prev, ...allIds])));
  };

  const resetSeenAlerts = () => {
    setSeenAlertIds([]);
  };

  const forecast = useMemo(
    () => computePredictiveThreatForecast(scanHistory, behavioralEvents),
    [scanHistory, behavioralEvents],
  );

  return (
    <section
      aria-labelledby="event-timeline-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-3 ${className}`}
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
          <h3
            id="event-timeline-heading"
            className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Хронология событий
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            · Непрочитано: {unreadAlerts.length}
            {dismissedCount > 0 ? ` · Просмотрено: ${dismissedCount}` : ''}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3 self-start sm:self-auto shrink-0">
          {unreadAlerts.length > 0 && (
            <button
              type="button"
              onClick={markAllAsSeen}
              className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:underline flex items-center gap-1 whitespace-nowrap shrink-0"
            >
              <CheckCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Отметить все как просмотрено</span>
            </button>
          )}
          {dismissedCount > 0 && (
            <button
              type="button"
              onClick={resetSeenAlerts}
              className="text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 hover:underline whitespace-nowrap shrink-0"
            >
              Показать просмотренные ({dismissedCount})
            </button>
          )}
          <button
            type="button"
            onClick={() => onInspectInQuarantine()}
            className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            <span>Открыть весь карантин</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Предиктивный прогноз активности угроз на основе scanHistory и behavioralEvents */}
      <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-2.5">
        <div className="flex items-start sm:items-center gap-2.5 min-w-0">
          <CalendarClock
            className={`w-4 h-4 shrink-0 mt-0.5 sm:mt-0 ${
              forecast.tone === 'high'
                ? 'text-red-600 dark:text-red-400'
                : forecast.tone === 'elevated'
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400'
            }`}
            aria-hidden="true"
          />
          <div className="min-w-0 text-xs space-y-0.5">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span
                className={`font-semibold ${
                  forecast.tone === 'high'
                    ? 'text-red-700 dark:text-red-400'
                    : forecast.tone === 'elevated'
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                Предиктивный прогноз: {forecast.headline}
              </span>
              <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                ·
              </span>
              <span className="text-slate-600 dark:text-slate-300 tabular-nums">
                Пик {forecast.timeBucketLabel}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Следующее вероятное окно: {forecast.nextWindowLabel}</span>
              {forecast.hasPattern && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>
                    База прогноза: {forecast.analyzedIncidents} инцид. (уверенность{' '}
                    {forecast.confidencePercent}%)
                  </span>
                </>
              )}
            </div>
          </div>
        </div>

        {onNavigate && (
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 whitespace-nowrap shrink-0 self-start md:self-center"
          >
            <span>Тепловая карта в отчётах</span>
            <ArrowRight className="w-3.5 h-3.5 shrink-0" />
          </button>
        )}
      </div>

      {recentAlerts.length === 0 ? (
        <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border-t border-slate-200/80 dark:border-slate-800 space-y-2">
          <p>
            {dismissedCount > 0
              ? 'Все критические алерты отмечены как просмотренные.'
              : 'Критических событий и угроз за последнее время не зафиксировано.'}
          </p>
          {dismissedCount > 0 && (
            <button
              type="button"
              onClick={resetSeenAlerts}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] whitespace-nowrap shrink-0"
            >
              Восстановить скрытые ({dismissedCount})
            </button>
          )}
        </div>
      ) : (
        <ul className="divide-y divide-slate-200/80 dark:divide-slate-800 border-t border-slate-200/80 dark:border-slate-800">
          {recentAlerts.map((alert) => (
            <li key={alert.id} className="py-2.5 first:pt-3 last:pb-0">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
                <div className="flex items-start sm:items-center gap-3 min-w-0">
                  <ThreatTypeIcon kind={alert.kind} />
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {alert.title}
                      </span>
                      <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                        ·
                      </span>
                      <span className="font-medium text-slate-600 dark:text-slate-300">
                        {alert.kindLabel}
                      </span>
                      <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                        ·
                      </span>
                      <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        {alert.timestamp}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 truncate font-mono">
                      {alert.subtitle}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2 self-end sm:self-center shrink-0">
                  <button
                    type="button"
                    onClick={() => markAlertAsSeen(alert.id)}
                    title="Пометить как прочитанное и скрыть из списка"
                    aria-label={`Пометить алерт ${alert.title} как просмотрено`}
                    className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <Check className="w-3.5 h-3.5 shrink-0" />
                    <span>Просмотрено</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => onInspectInQuarantine(alert.quarantineItemId)}
                    className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <span>
                      {alert.quarantineItemId ? 'Детали в карантине' : 'Перейти в карантин'}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  </button>
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
