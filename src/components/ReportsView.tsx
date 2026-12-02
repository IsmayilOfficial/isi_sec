import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileSpreadsheet,
  FileText,
  Loader2,
  Printer,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  TrendingUp,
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
  QuarantineItem,
  QuarantineLogEntry,
  ScanHistoryEntry,
  SystemLogEvent,
} from '../types/antivirus';
import { parseQuarantinedAtMs } from '../utils/quarantineRetention';
import { ActivityHeatmapWidget } from './ActivityHeatmapWidget';

interface ReportsViewProps {
  scanHistory: ScanHistoryEntry[];
  quarantineItems: QuarantineItem[];
  quarantineLogs: QuarantineLogEntry[];
  behavioralEvents: BehavioralEvent[];
  systemEvents: SystemLogEvent[];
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
  webBlockedCount,
  behavioralBlockedCount,
}: ReportsViewProps) {
  const [filterMode, setFilterMode] = useState<'all' | 'threats'>('all');
  const [trendWindow, setTrendWindow] = useState<TrendWindow>(30);
  const [seriesFilter, setSeriesFilter] = useState<SeriesFilter>('all');
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const [aiSummary, setAiSummary] = useState<SecuritySummaryResult | null>(null);
  const [isGeneratingSummary, setIsGeneratingSummary] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [copiedSummary, setCopiedSummary] = useState(false);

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
    </div>
  );
}
