import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ClipboardList,
  Copy,
  Download,
  FileSpreadsheet,
  FileText,
  Loader2,
  Printer,
  Search,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  TrendingUp,
  X,
} from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  BehavioralEvent,
  FirewallAppRule,
  QuarantineItem,
  QuarantineLogEntry,
  ScanHistoryEntry,
  SystemEventCategory,
  SystemLogEvent,
} from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';
import { ActivityHeatmapWidget } from './ActivityHeatmapWidget';
import { NetworkTrafficHistogramWidget } from './NetworkTrafficHistogramWidget';
import { ThreatDirectoryTreemapWidget } from './ThreatDirectoryTreemapWidget';
import { ThreatHistogramWidget } from './ThreatHistogramWidget';

interface ReportsViewProps {
  scanHistory: ScanHistoryEntry[];
  quarantineItems: QuarantineItem[];
  quarantineLogs: QuarantineLogEntry[];
  behavioralEvents: BehavioralEvent[];
  systemEvents: SystemLogEvent[];
  firewallRules: FirewallAppRule[];
  webBlockedCount: number;
  behavioralBlockedCount: number;
}

interface SecuritySummaryResult {
  riskLevel: 'low' | 'elevated' | 'high';
  headline: string;
  summary: string;
  recommendations: string[];
  analyzedScans: number;
  analyzedLogs: number;
  model: string;
  generatedAt: string;
}

interface DailyThreatPoint {
  dateKey: string;
  shortDate: string;
  fullDate: string;
  detected: number;
  blocked: number;
  scansCount: number;
  filesChecked: number;
}

type TrendWindow = 30 | 14;
type SeriesFilter = 'all' | 'detected' | 'blocked';
type SystemEventFilter = 'all' | SystemEventCategory;

const SYSTEM_EVENT_FILTER_OPTIONS: Array<{
  id: SystemEventFilter;
  label: string;
}> = [
  { id: 'all', label: 'Все' },
  { id: 'file-access', label: 'file-access' },
  { id: 'service', label: 'service' },
  { id: 'autostart', label: 'autostart' },
];

const SYSTEM_EVENT_CATEGORY_LABELS: Record<SystemEventCategory, string> = {
  'file-access': 'Критические файлы',
  service: 'Служба и защита',
  autostart: 'Автозагрузка',
};

const SYSTEM_EVENT_SEVERITY_LABELS: Record<SystemLogEvent['severity'], string> = {
  critical: 'Критическое',
  warning: 'Внимание',
  info: 'Контроль',
};

const MS_PER_DAY = 24 * 60 * 60 * 1000;

function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} МБ`;
}

interface TrendTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: DailyThreatPoint;
  }>;
  seriesFilter: SeriesFilter;
}

function ThreatTrendTooltip({ active, payload, seriesFilter }: TrendTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const point = payload[0]?.payload;
  if (!point) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1">
      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        {point.fullDate}
      </div>
      {seriesFilter !== 'blocked' && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-red-600 dark:bg-red-400" />
            Обнаружено угроз
          </span>
          <span className="font-mono font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {point.detected}
          </span>
        </div>
      )}
      {seriesFilter !== 'detected' && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-[#0067C0] dark:bg-[#4CC2FF]" />
            Заблокировано угроз
          </span>
          <span className="font-mono font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {point.blocked}
          </span>
        </div>
      )}
      <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 flex items-center justify-between gap-4 text-slate-500 dark:text-slate-400 tabular-nums">
        <span>Проверок за день</span>
        <span className="font-mono text-slate-700 dark:text-slate-200">
          {point.scansCount} ({point.filesChecked.toLocaleString('ru-RU')} файл.)
        </span>
      </div>
    </div>
  );
}

export function ReportsView({
  scanHistory,
  quarantineItems,
  quarantineLogs,
  behavioralEvents,
  systemEvents,
  firewallRules,
  webBlockedCount,
  behavioralBlockedCount,
}: ReportsViewProps) {
  const [filterMode, setFilterMode] = useState<'all' | 'threats'>('all');
  const [trendWindow, setTrendWindow] = useState<TrendWindow>(30);
  const [seriesFilter, setSeriesFilter] = useState<SeriesFilter>('all');
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const [eventCategoryFilter, setEventCategoryFilter] = useState<SystemEventFilter>('all');
  const [eventSearchQuery, setEventSearchQuery] = useState('');
  const [bridgeSystemEvents, setBridgeSystemEvents] = useState<SystemLogEvent[]>([]);

  const [aiSummary, setAiSummary] = useState<SecuritySummaryResult | null>(null);
  const [isGeneratingSummary, setIsGeneratingSummary] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [copiedSummary, setCopiedSummary] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const bridge = (window as unknown as {
      isiSecBridge?: {
        getSystemEvents?: (limit?: number) => Promise<{
          ok?: boolean;
          payload?: SystemLogEvent[];
        }>;
      };
    }).isiSecBridge;

    if (!bridge?.getSystemEvents) return;
    void bridge
      .getSystemEvents(100)
      .then((res) => {
        if (!cancelled && res?.ok && Array.isArray(res.payload)) {
          setBridgeSystemEvents(res.payload);
        }
      })
      .catch(() => {
        // В веб-предпросмотре используются события из состояния приложения
      });

    return () => {
      cancelled = true;
    };
  }, [systemEvents.length]);

  const mergedSystemEvents = useMemo(() => {
    const seen = new Set<string>();
    const combined: SystemLogEvent[] = [];
    for (const item of [...bridgeSystemEvents, ...systemEvents]) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      combined.push(item);
    }
    return combined;
  }, [bridgeSystemEvents, systemEvents]);

  const systemEventCounts = useMemo(
    () => ({
      all: mergedSystemEvents.length,
      'file-access': mergedSystemEvents.filter((e) => e.category === 'file-access').length,
      service: mergedSystemEvents.filter((e) => e.category === 'service').length,
      autostart: mergedSystemEvents.filter((e) => e.category === 'autostart').length,
    }),
    [mergedSystemEvents],
  );

  const filteredSystemEvents = useMemo(() => {
    const q = eventSearchQuery.trim().toLowerCase();
    return mergedSystemEvents.filter((item) => {
      if (eventCategoryFilter !== 'all' && item.category !== eventCategoryFilter) {
        return false;
      }
      if (!q) return true;
      const categoryLabel = SYSTEM_EVENT_CATEGORY_LABELS[item.category].toLowerCase();
      const severityLabel = SYSTEM_EVENT_SEVERITY_LABELS[item.severity].toLowerCase();
      return (
        item.category.toLowerCase().includes(q) ||
        categoryLabel.includes(q) ||
        severityLabel.includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.target.toLowerCase().includes(q) ||
        item.processName.toLowerCase().includes(q) ||
        item.outcome.toLowerCase().includes(q) ||
        item.timestamp.toLowerCase().includes(q)
      );
    });
  }, [mergedSystemEvents, eventCategoryFilter, eventSearchQuery]);

  const totalChecked = scanHistory.reduce((acc, s) => acc + s.filesChecked, 0);
  const totalThreats = scanHistory.reduce((acc, s) => acc + s.threatsFound, 0);
  const visibleHistory =
    filterMode === 'all'
      ? scanHistory
      : scanHistory.filter((s) => s.threatsFound > 0);

  const dailyThreatSeries = useMemo(() => {
    const byDate = new Map<
      string,
      { detected: number; blocked: number; scansCount: number; filesChecked: number }
    >();

    const today = new Date();
    const todayStart = new Date(
      today.getFullYear(),
      today.getMonth(),
      today.getDate(),
    ).getTime();
    let anchorStartMs = todayStart;

    for (const entry of scanHistory) {
      const parsedMs = parseQuarantinedAtMs(entry.date);
      if (parsedMs === null) continue;
      const dt = new Date(parsedMs);
      const dayStartMs = new Date(
        dt.getFullYear(),
        dt.getMonth(),
        dt.getDate(),
      ).getTime();
      if (dayStartMs > anchorStartMs) {
        anchorStartMs = dayStartMs;
      }

      const key = toLocalDateKey(dt);
      const prev = byDate.get(key) ?? {
        detected: 0,
        blocked: 0,
        scansCount: 0,
        filesChecked: 0,
      };
      const blockedForEntry = entry.status === 'Отменено' ? 0 : entry.threatsFound;

      byDate.set(key, {
        detected: prev.detected + entry.threatsFound,
        blocked: prev.blocked + blockedForEntry,
        scansCount: prev.scansCount + 1,
        filesChecked: prev.filesChecked + entry.filesChecked,
      });
    }

    const points: DailyThreatPoint[] = [];
    for (let offset = trendWindow - 1; offset >= 0; offset -= 1) {
      const dt = new Date(anchorStartMs - offset * MS_PER_DAY);
      const key = toLocalDateKey(dt);
      const bucket = byDate.get(key);
      points.push({
        dateKey: key,
        shortDate: formatShortDate(dt),
        fullDate: formatFullDate(dt),
        detected: bucket?.detected ?? 0,
        blocked: bucket?.blocked ?? 0,
        scansCount: bucket?.scansCount ?? 0,
        filesChecked: bucket?.filesChecked ?? 0,
      });
    }
    return points;
  }, [scanHistory, trendWindow]);

  const periodTotals = useMemo(() => {
    return dailyThreatSeries.reduce(
      (acc, pt) => {
        acc.detected += pt.detected;
        acc.blocked += pt.blocked;
        acc.scans += pt.scansCount;
        return acc;
      },
      { detected: 0, blocked: 0, scans: 0 },
    );
  }, [dailyThreatSeries]);

  const showDetected = seriesFilter === 'all' || seriesFilter === 'detected';
  const showBlocked = seriesFilter === 'all' || seriesFilter === 'blocked';

  const handleGenerateAiSummary = async () => {
    setIsGeneratingSummary(true);
    setAiError(null);
    setCopiedSummary(false);
    try {
      const response = await fetch('/api/security-summary', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scanHistory,
          quarantineLogs,
          quarantineCount: quarantineItems.length,
          webBlockedCount,
          behavioralBlockedCount,
        }),
      });

      const data = (await response.json()) as Partial<SecuritySummaryResult> & {
        error?: string;
      };

      if (!response.ok) {
        setAiError(
          data.error || `Не удалось сформировать AI-резюме (код ${response.status}).`,
        );
        return;
      }

      if (!data.summary) {
        setAiError('Сервер вернул неполный ответ при анализе отчёта.');
        return;
      }

      setAiSummary({
        riskLevel:
          data.riskLevel === 'high' || data.riskLevel === 'elevated'
            ? data.riskLevel
            : 'low',
        headline: data.headline || 'Анализ состояния безопасности',
        summary: data.summary,
        recommendations: Array.isArray(data.recommendations) ? data.recommendations : [],
        analyzedScans: Number(data.analyzedScans ?? scanHistory.length),
        analyzedLogs: Number(data.analyzedLogs ?? quarantineLogs.length),
        model: data.model || 'gemini-4-hydrogen',
        generatedAt:
          data.generatedAt ||
          new Date().toLocaleTimeString('ru-RU', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          }),
      });
    } catch (err) {
      setAiError(
        err instanceof Error
          ? `Сетевая ошибка при обращении к серверу анализа: ${err.message}`
          : 'Не удалось связаться с сервером для генерации AI-резюме.',
      );
    } finally {
      setIsGeneratingSummary(false);
    }
  };

  const handleCopySummary = async () => {
    if (!aiSummary) return;
    const lines = [
      `исиSec — AI-резюме безопасности (${aiSummary.generatedAt})`,
      aiSummary.headline,
      '',
      aiSummary.summary,
    ];
    if (aiSummary.recommendations.length > 0) {
      lines.push('', 'Рекомендации:');
      aiSummary.recommendations.forEach((rec, idx) => {
        lines.push(`${idx + 1}. ${rec}`);
      });
    }
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopiedSummary(true);
      window.setTimeout(() => setCopiedSummary(false), 2500);
    } catch {
      setExportStatus('Не удалось скопировать текст резюме в буфер обмена.');
    }
  };

  const handleExportToPdf = () => {
    setExportStatus(
      'Открыт диалог печати браузера для сохранения отчёта о сканированиях и карантине в PDF.',
    );
    window.print();
  };

  const handleExportCsvStats = () => {
    const header = ['Дата', 'Режим', 'Длительность (с)', 'Проверено файлов', 'Угроз', 'Статус'];
    const rows = scanHistory.map((s) => [
      s.date,
      s.mode,
      String(s.durationSec),
      String(s.filesChecked),
      String(s.threatsFound),
      s.status,
    ]);
    const csv = [header, ...rows]
      .map((line) => line.map((cell) => `"${cell.replaceAll('"', '""')}"`).join(';'))
      .join('\r\n');

    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `isiSec-stats-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('Статистика сканирований сохранена в CSV-файл.');
  };

  const handleExportAuditCsv = () => {
    if (filteredSystemEvents.length === 0) return;
    const header = [
      'Время',
      'Код категории',
      'Категория',
      'Уровень',
      'Действие / Событие',
      'Объект / Ключ',
      'Процесс',
      'Результат',
    ];
    const rows = filteredSystemEvents.map((ev) => [
      ev.timestamp,
      ev.category,
      SYSTEM_EVENT_CATEGORY_LABELS[ev.category],
      SYSTEM_EVENT_SEVERITY_LABELS[ev.severity],
      ev.title,
      ev.target,
      ev.processName,
      ev.outcome,
    ]);
    const csv = [header, ...rows]
      .map((line) => line.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(';'))
      .join('\r\n');

    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `isiSec-service-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus(
      `Аудит событий службы (${filteredSystemEvents.length} записей) сохранён в CSV-файл.`,
    );
  };

  const handleExportHtmlReport = () => {
    const generatedAt = new Date().toLocaleString('ru-RU');
    const html = `<!doctype html>
<html lang="ru">
<head><meta charset="utf-8"><title>Отчёт безопасности исиSec</title>
<style>body{font-family:Segoe UI,sans-serif;padding:32px;color:#0f172a}h2{margin-top:28px}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}</style>
</head>
<body>
<h1>Отчёт безопасности исиSec</h1>
<p>Дата формирования: ${escapeHtml(generatedAt)}</p>
<p>Всего проверено файлов: ${totalChecked.toLocaleString('ru-RU')} · Обнаружено угроз: ${totalThreats} · В карантине: ${quarantineItems.length}</p>
${
  aiSummary
    ? `<h2>AI-резюме состояния безопасности</h2><p><strong>${escapeHtml(aiSummary.headline)}</strong></p><p>${escapeHtml(aiSummary.summary)}</p>`
    : ''
}
<h2>История сканирований</h2>
<table>
<thead><tr><th>Дата</th><th>Режим</th><th>Объектов</th><th>Угроз</th><th>Статус</th></tr></thead>
<tbody>
${scanHistory
  .map(
    (s) =>
      `<tr><td>${escapeHtml(s.date)}</td><td>${escapeHtml(s.mode)}</td><td>${s.filesChecked}</td><td>${s.threatsFound}</td><td>${escapeHtml(s.status)}</td></tr>`,
  )
  .join('')}
</tbody>
</table>
<h2>Аудит действий службы (systemEvents)</h2>
<table>
<thead><tr><th>Время</th><th>Категория</th><th>Уровень</th><th>Событие</th><th>Объект</th><th>Процесс</th><th>Результат</th></tr></thead>
<tbody>
${filteredSystemEvents
  .map(
    (ev) =>
      `<tr><td>${escapeHtml(ev.timestamp)}</td><td>${escapeHtml(ev.category)}</td><td>${escapeHtml(SYSTEM_EVENT_SEVERITY_LABELS[ev.severity])}</td><td>${escapeHtml(ev.title)}</td><td>${escapeHtml(ev.target)}</td><td>${escapeHtml(ev.processName)}</td><td>${escapeHtml(ev.outcome)}</td></tr>`,
  )
  .join('')}
</tbody>
</table>
<h2>Объекты в карантине</h2>
<table>
<thead><tr><th>Файл</th><th>Угроза</th><th>Слой</th><th>Дата изоляции</th><th>Алгоритм</th></tr></thead>
<tbody>
${quarantineItems
  .map(
    (q) =>
      `<tr><td>${escapeHtml(q.fileName)}</td><td>${escapeHtml(q.threatName)}</td><td>${escapeHtml(q.detectionLayer)}</td><td>${escapeHtml(q.quarantinedAt)}</td><td>${escapeHtml(q.encryptedAlg)}</td></tr>`,
  )
  .join('')}
</tbody>
</table>
<h2>Сетевая активность по правилам экрана</h2>
<table>
<thead><tr><th>Приложение</th><th>Процесс</th><th>Порт / протокол</th><th>Входящий поток</th><th>Сессии</th><th>Политика</th></tr></thead>
<tbody>
${firewallRules
  .map(
    (r) =>
      `<tr><td>${escapeHtml(r.appName)}</td><td>${escapeHtml(r.processName)}</td><td>${escapeHtml(r.portProtocol)}</td><td>${(r.rxBytesPerSec / 1024).toFixed(1)} КБ/с</td><td>${r.activeInboundConnections}</td><td>${r.blockInbound ? 'Заблокировано' : 'Разрешено'}</td></tr>`,
  )
  .join('')}
</tbody>
</table>
</body></html>`;
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `isiSec-report-${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('Отчёт сохранён в HTML-файл.');
  };

  const riskMeta =
    aiSummary?.riskLevel === 'high'
      ? {
          label: 'Повышенный риск',
          textClass: 'text-red-700 dark:text-red-400',
          icon: AlertTriangle,
        }
      : aiSummary?.riskLevel === 'elevated'
        ? {
            label: 'Требует внимания',
            textClass: 'text-amber-700 dark:text-amber-400',
            icon: AlertTriangle,
          }
        : {
            label: 'Нормальный уровень защиты',
            textClass: 'text-emerald-700 dark:text-emerald-400',
            icon: ShieldCheck,
          };

  const RiskIcon = riskMeta.icon;

  return (
    <div className="space-y-6">
      {/* Печатный заголовок, видимый только при экспорте/печати в PDF */}
      <div className="hidden print:block border-b border-slate-300 pb-4 mb-4">
        <h1 className="text-xl font-bold text-slate-900">
          Отчёт безопасности исиSec — сканирования и карантин
        </h1>
        <p className="text-xs text-slate-600 mt-1 tabular-nums">
          Сформировано: {new Date().toLocaleString('ru-RU')} · Windows 10/11 · Проверок:{' '}
          {scanHistory.length} · В карантине: {quarantineItems.length}
        </p>
      </div>

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <FileText className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Сводная статистика и отчётность
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Локальная история проверок и карантина из базы SQLite с печатью в PDF через браузер и выгрузкой статистики.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 no-print">
            <button
              type="button"
              onClick={handleExportCsvStats}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" />
              <span>Сохранить CSV</span>
            </button>
            <button
              type="button"
              onClick={handleExportHtmlReport}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Скачать HTML</span>
            </button>
            <button
              type="button"
              onClick={handleExportToPdf}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Экспорт в PDF</span>
            </button>
          </div>
        </div>

        {exportStatus && (
          <div className="text-xs text-emerald-700 dark:text-emerald-400 no-print">
            {exportStatus}
          </div>
        )}

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pt-4 border-t border-slate-200/80 dark:border-slate-800">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Проверено объектов</div>
            <div className="font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
              {totalChecked.toLocaleString('ru-RU')}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Угроз остановлено</div>
            <div className="font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
              {totalThreats + behavioralBlockedCount}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Объектов в карантине</div>
            <div className="font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
              {quarantineItems.length}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Фишинг-блокировок</div>
            <div className="font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
              {webBlockedCount}
            </div>
          </div>
        </div>
      </section>

      {/* Линейный график обнаруженных и заблокированных угроз по дням за последний месяц */}
      <section
        aria-labelledby="threat-trend-heading"
        className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
      >
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h3
                id="threat-trend-heading"
                className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
              >
                Динамика угроз по дням за последний месяц
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              По накопленным данным scanHistory ({trendWindow} дн.): обнаружено {periodTotals.detected} · заблокировано{' '}
              {periodTotals.blocked} · проверок {periodTotals.scans}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 no-print shrink-0">
            <div
              role="group"
              aria-label="Фильтр показателей графика"
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
            >
              {(
                [
                  { id: 'all', label: 'Все' },
                  { id: 'detected', label: 'Обнаружено' },
                  { id: 'blocked', label: 'Заблокировано' },
                ] as const
              ).map((item) => {
                const active = seriesFilter === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSeriesFilter(item.id)}
                    aria-pressed={active}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                      active
                        ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>

            <div
              role="group"
              aria-label="Период графика угроз"
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
            >
              {(
                [
                  { id: 30, label: '30 дней' },
                  { id: 14, label: '14 дней' },
                ] as const
              ).map((win) => {
                const active = trendWindow === win.id;
                return (
                  <button
                    key={win.id}
                    type="button"
                    onClick={() => setTrendWindow(win.id)}
                    aria-pressed={active}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                      active
                        ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {win.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="h-56 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart
              data={dailyThreatSeries}
              margin={{ top: 8, right: 10, left: -16, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
              <XAxis
                dataKey="shortDate"
                interval={trendWindow === 30 ? 4 : 1}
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
              <Tooltip content={<ThreatTrendTooltip seriesFilter={seriesFilter} />} />
              {showDetected && (
                <Line
                  type="monotone"
                  dataKey="detected"
                  name="Обнаружено угроз"
                  stroke="#DC2626"
                  strokeWidth={2.2}
                  dot={{ r: 2.5, fill: '#DC2626', strokeWidth: 0 }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
              )}
              {showBlocked && (
                <Line
                  type="monotone"
                  dataKey="blocked"
                  name="Заблокировано угроз"
                  stroke="#0067C0"
                  strokeWidth={2.2}
                  strokeDasharray="5 3"
                  dot={{ r: 2.5, fill: '#0067C0', strokeWidth: 0 }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
              )}
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {showDetected && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 h-0.5 bg-red-600 dark:bg-red-400" />
              <span>Обнаружено угроз ({periodTotals.detected})</span>
            </span>
          )}
          {showBlocked && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 h-0.5 border-t-2 border-dashed border-[#0067C0] dark:border-[#4CC2FF]" />
              <span>Заблокировано угроз ({periodTotals.blocked})</span>
            </span>
          )}
        </div>
      </section>

      {/* Гистограмма обнаруженных угроз по дням или неделям из scanHistory */}
      <ThreatHistogramWidget scanHistory={scanHistory} />

      {/* Гистограмма входящего/исходящего трафика в реальном времени на основе firewallRules */}
      <NetworkTrafficHistogramWidget firewallRules={firewallRules} />

      {/* Threat Heatmap — распределение обнаруженных угроз по системным каталогам (D3.js Treemap) */}
      <ThreatDirectoryTreemapWidget scanHistory={scanHistory} />

      {/* Тепловая карта активности попыток доступа к защищённым файлам по времени суток */}
      <ActivityHeatmapWidget
        behavioralEvents={behavioralEvents}
        systemEvents={systemEvents}
        quarantineItems={quarantineItems}
      />

      {/* AI-анализ состояния безопасности через Gemini API */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                AI-резюме состояния безопасности
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Анализ {scanHistory.length} записей проверок (scanHistory) и {quarantineLogs.length}{' '}
              событий карантина (quarantineLogs) через Gemini API.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 no-print shrink-0">
            {aiSummary && (
              <button
                type="button"
                onClick={() => void handleCopySummary()}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                {copiedSummary ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    <span>Скопировано</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Копировать</span>
                  </>
                )}
              </button>
            )}

            <button
              type="button"
              disabled={isGeneratingSummary}
              onClick={() => void handleGenerateAiSummary()}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-60"
            >
              {isGeneratingSummary ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Анализ журналов...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>{aiSummary ? 'Обновить AI-резюме' : 'Сформировать AI-резюме'}</span>
                </>
              )}
            </button>
          </div>
        </div>

        {aiError && (
          <div
            role="alert"
            className="pt-3 border-t border-slate-200/80 dark:border-slate-800 flex items-start gap-2 text-xs text-red-700 dark:text-red-400"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{aiError}</span>
          </div>
        )}

        {aiSummary && (
          <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className={`flex items-center gap-1.5 text-xs font-semibold ${riskMeta.textClass}`}>
                <RiskIcon className="w-4 h-4 shrink-0" />
                <span>{riskMeta.label}</span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                Модель: {aiSummary.model} · Проверок: {aiSummary.analyzedScans} · Событий карантина:{' '}
                {aiSummary.analyzedLogs} · {aiSummary.generatedAt}
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {aiSummary.headline}
              </div>
              <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-line">
                {aiSummary.summary}
              </p>
            </div>

            {aiSummary.recommendations.length > 0 && (
              <div className="pt-2 space-y-1.5">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Рекомендации по итогам анализа
                </div>
                <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-300 list-disc pl-4">
                  {aiSummary.recommendations.map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {!aiSummary && !aiError && !isGeneratingSummary && (
          <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
            Нажмите «Сформировать AI-резюме», чтобы получить краткую сводку защищённости системы на основе истории сканирований и действий карантина.
          </div>
        )}
      </section>

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex items-center justify-between gap-4">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            История проверок
          </h3>
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14171D] no-print">
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                filterMode === 'all'
                  ? 'bg-white dark:bg-[#232833] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Все проверки
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('threats')}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                filterMode === 'threats'
                  ? 'bg-white dark:bg-[#232833] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Только с угрозами
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">Дата и время</th>
                <th className="py-2 pr-4 font-medium">Тип сканирования</th>
                <th className="py-2 pr-4 font-medium text-right">Длительность</th>
                <th className="py-2 pr-4 font-medium text-right">Файлов</th>
                <th className="py-2 pr-4 font-medium text-right">Угроз</th>
                <th className="py-2 font-medium">Статус</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {visibleHistory.map((row) => (
                <tr key={row.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                  <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300">
                    {row.date}
                  </td>
                  <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                    {row.mode}
                  </td>
                  <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    {row.durationSec} с
                  </td>
                  <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {row.filesChecked.toLocaleString('ru-RU')}
                  </td>
                  <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {row.threatsFound}
                  </td>
                  <td className="py-2.5">
                    <span
                      className={
                        row.threatsFound > 0
                          ? 'text-amber-700 dark:text-amber-400 font-medium'
                          : 'text-emerald-700 dark:text-emerald-400 font-medium'
                      }
                    >
                      {row.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Секция карантина и журнала изоляции (включается в печатный PDF-документ) */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Отчёт по карантину и событиям изоляции
            </h3>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            В хранилище: {quarantineItems.length} · Событий журнала: {quarantineLogs.length}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">Файл</th>
                <th className="py-2 pr-4 font-medium">Сигнатура угрозы</th>
                <th className="py-2 pr-4 font-medium">Слой</th>
                <th className="py-2 pr-4 font-medium">Дата изоляции</th>
                <th className="py-2 pr-4 font-medium text-right">Размер</th>
                <th className="py-2 font-medium">Шифрование</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {quarantineItems.length > 0 ? (
                quarantineItems.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                      <div>{item.fileName}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[260px]">
                        {item.originalPath}
                      </div>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-red-700 dark:text-red-400">
                      {item.threatName}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-700 dark:text-slate-300">
                      {item.detectionLayer}
                    </td>
                    <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300">
                      {item.quarantinedAt}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {formatFileSize(item.sizeBytes)}
                    </td>
                    <td className="py-2.5 font-mono text-slate-600 dark:text-slate-300">
                      {item.encryptedAlg}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td
                    colSpan={6}
                    className="py-4 text-center text-slate-500 dark:text-slate-400"
                  >
                    Активных изолированных объектов в хранилище карантина нет.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-2.5">
          <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            Последние операции в журнале карантина
          </h4>
          {quarantineLogs.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-4 font-medium">Время</th>
                    <th className="py-2 pr-4 font-medium">Действие</th>
                    <th className="py-2 pr-4 font-medium">Объект</th>
                    <th className="py-2 font-medium">Детали</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {quarantineLogs.slice(0, 12).map((log) => (
                    <tr key={log.id}>
                      <td className="py-2 pr-4 tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {log.timestamp}
                      </td>
                      <td className="py-2 pr-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {log.action}
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-700 dark:text-slate-300">
                        {log.fileName}
                      </td>
                      <td className="py-2 text-slate-600 dark:text-slate-400">{log.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Записи журнала карантина отсутствуют.
            </div>
          )}
        </div>
      </section>

      {/* Фильтруемая таблица аудита действий службы (systemEvents) */}
      <section
        aria-labelledby="service-audit-table-heading"
        className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
      >
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <ClipboardList className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <h3
                id="service-audit-table-heading"
                className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
              >
                Аудит действий службы и системных событий
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Показано {filteredSystemEvents.length} из {mergedSystemEvents.length} событий (file-access, service, autostart)
            </p>
          </div>

          <div
            role="group"
            aria-label="Фильтр категорий аудита службы"
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14171D] border border-slate-200/80 dark:border-slate-800 no-print self-start lg:self-auto"
          >
            {SYSTEM_EVENT_FILTER_OPTIONS.map((opt) => {
              const active = eventCategoryFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setEventCategoryFilter(opt.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                    active
                      ? 'bg-white dark:bg-[#232833] text-[#0067C0] dark:text-[#4CC2FF] shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label} ({systemEventCounts[opt.id]})
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-2 no-print">
          <div className="relative flex-1 min-w-0">
            <Search
              className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={eventSearchQuery}
              onChange={(e) => setEventSearchQuery(e.target.value)}
              placeholder="Поиск по категории (file-access, service, autostart), процессу, объекту или результату..."
              aria-label="Поиск по категориям и событиям аудита службы"
              className="w-full pl-8 pr-8 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0067C0]"
            />
            {eventSearchQuery && (
              <button
                type="button"
                onClick={() => setEventSearchQuery('')}
                aria-label="Очистить поиск в таблице аудита"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={handleExportAuditCsv}
            disabled={filteredSystemEvents.length === 0}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] disabled:opacity-50 disabled:pointer-events-none transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <span>Экспорт аудита CSV</span>
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium whitespace-nowrap">Время</th>
                <th className="py-2 pr-4 font-medium whitespace-nowrap">Категория</th>
                <th className="py-2 pr-4 font-medium whitespace-nowrap">Уровень</th>
                <th className="py-2 pr-4 font-medium">Действие службы и объект</th>
                <th className="py-2 pr-4 font-medium whitespace-nowrap">Процесс</th>
                <th className="py-2 font-medium whitespace-nowrap">Результат</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredSystemEvents.length > 0 ? (
                filteredSystemEvents.map((ev) => {
                  const severityClass =
                    ev.severity === 'critical'
                      ? 'text-red-700 dark:text-red-400 font-medium'
                      : ev.severity === 'warning'
                        ? 'text-amber-700 dark:text-amber-400 font-medium'
                        : 'text-[#0067C0] dark:text-[#4CC2FF] font-medium';
                  const outcomeClass =
                    ev.outcome === 'Заблокировано' || ev.outcome === 'Превышен порог'
                      ? 'text-red-700 dark:text-red-400 font-medium'
                      : ev.outcome === 'Изолировано' || ev.outcome === 'Изменено'
                        ? 'text-amber-700 dark:text-amber-400 font-medium'
                        : 'text-emerald-700 dark:text-emerald-400 font-medium';

                  return (
                    <tr
                      key={ev.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-[#222732]"
                    >
                      <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {ev.timestamp}
                      </td>
                      <td className="py-2.5 pr-4 whitespace-nowrap">
                        <div className="font-medium text-slate-800 dark:text-slate-200">
                          {SYSTEM_EVENT_CATEGORY_LABELS[ev.category]}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          {ev.category}
                        </div>
                      </td>
                      <td className={`py-2.5 pr-4 whitespace-nowrap ${severityClass}`}>
                        {SYSTEM_EVENT_SEVERITY_LABELS[ev.severity]}
                      </td>
                      <td className="py-2.5 pr-4 min-w-[220px]">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {ev.title}
                        </div>
                        <div
                          title={ev.target}
                          className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[340px]"
                        >
                          {ev.target}
                        </div>
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ev.processName}
                      </td>
                      <td className={`py-2.5 whitespace-nowrap ${outcomeClass}`}>
                        {ev.outcome}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={6} className="py-6 text-center space-y-2">
                    <p className="text-slate-500 dark:text-slate-400">
                      Событий аудита, соответствующих выбранной категории или поисковому запросу, не найдено.
                    </p>
                    {(eventCategoryFilter !== 'all' || eventSearchQuery.trim() !== '') && (
                      <button
                        type="button"
                        onClick={() => {
                          setEventCategoryFilter('all');
                          setEventSearchQuery('');
                        }}
                        className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] no-print"
                      >
                        Сбросить фильтры
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
