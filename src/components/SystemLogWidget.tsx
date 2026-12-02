import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Download,
  FileWarning,
  KeyRound,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  NavSection,
  SystemEventCategory,
  SystemLogEvent,
} from '../types/antivirus';

type SystemLogFilter = 'all' | SystemEventCategory;

interface SystemLogWidgetProps {
  events: SystemLogEvent[];
  onNavigate: (section: NavSection) => void;
  className?: string;
}

const FILTER_OPTIONS: { id: SystemLogFilter; label: string }[] = [
  { id: 'all', label: 'Все' },
  { id: 'autostart', label: 'Автозагрузка' },
  { id: 'file-access', label: 'Критические файлы' },
  { id: 'service', label: 'Служба' },
];

const CATEGORY_LABELS: Record<SystemEventCategory, string> = {
  autostart: 'Автозагрузка',
  'file-access': 'Критические файлы',
  service: 'Служба и защита',
};

const SECTION_BUTTON_LABELS: Record<NavSection, string> = {
  overview: 'Обзор',
  scanner: 'К сканеру',
  realtime: 'Монитор папок',
  quarantine: 'В карантин',
  web: 'Веб-фильтр',
  reports: 'Отчёты',
  settings: 'Настройки',
  architecture: 'Архитектура',
};

function CategoryIcon({
  category,
  severity,
}: {
  category: SystemEventCategory;
  severity: SystemLogEvent['severity'];
}) {
  const toneClass =
    severity === 'critical'
      ? 'bg-red-50 dark:bg-red-950/50 text-red-600 dark:text-red-400'
      : severity === 'warning'
        ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
        : 'bg-blue-50 dark:bg-blue-950/50 text-[#0067C0] dark:text-[#4CC2FF]';

  if (category === 'autostart') {
    return (
      <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${toneClass}`}>
        <KeyRound className="w-4 h-4" />
      </div>
    );
  }
  if (category === 'file-access') {
    return (
      <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${toneClass}`}>
        <FileWarning className="w-4 h-4" />
      </div>
    );
  }
  return (
    <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${toneClass}`}>
      <ShieldCheck className="w-4 h-4" />
    </div>
  );
}

export function SystemLogWidget({
  events,
  onNavigate,
  className = '',
}: SystemLogWidgetProps) {
  const [categoryFilter, setCategoryFilter] = useState<SystemLogFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [bridgeEvents, setBridgeEvents] = useState<SystemLogEvent[]>([]);
  const [lastSyncedAt, setLastSyncedAt] = useState(() =>
    new Date().toLocaleTimeString('ru-RU', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }),
  );

  useEffect(() => {
    let cancelled = false;
    const pollBridgeEvents = async () => {
      const bridge = (window as unknown as {
        isiSecBridge?: {
          getSystemEvents?: () => Promise<{
            ok?: boolean;
            payload?: SystemLogEvent[];
          }>;
        };
      }).isiSecBridge;

      if (bridge?.getSystemEvents) {
        try {
          const res = await bridge.getSystemEvents();
          if (!cancelled && res?.ok && Array.isArray(res.payload)) {
            setBridgeEvents(res.payload);
          }
        } catch {
          // В веб-режиме отображаются события из активного состояния приложения
        }
      }

      if (!cancelled) {
        setLastSyncedAt(
          new Date().toLocaleTimeString('ru-RU', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          }),
        );
      }
    };

    void pollBridgeEvents();
    const timer = window.setInterval(() => {
      void pollBridgeEvents();
    }, 3000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [events.length]);

  const mergedEvents = useMemo(() => {
    const seen = new Set<string>();
    const combined: SystemLogEvent[] = [];
    for (const item of [...bridgeEvents, ...events]) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      combined.push(item);
    }
    return combined;
  }, [bridgeEvents, events]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return mergedEvents.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      const categoryLabel = CATEGORY_LABELS[item.category].toLowerCase();
      return (
        item.processName.toLowerCase().includes(q) ||
        categoryLabel.includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.target.toLowerCase().includes(q) ||
        item.outcome.toLowerCase().includes(q)
      );
    });
  }, [mergedEvents, categoryFilter, searchQuery]);

  const visibleEvents = useMemo(() => filteredEvents.slice(0, 5), [filteredEvents]);

  const categoryCounts = useMemo(
    () => ({
      all: mergedEvents.length,
      autostart: mergedEvents.filter((e) => e.category === 'autostart').length,
      'file-access': mergedEvents.filter((e) => e.category === 'file-access').length,
      service: mergedEvents.filter((e) => e.category === 'service').length,
    }),
    [mergedEvents],
  );

  const handleExportCsv = () => {
    if (filteredEvents.length === 0) return;
    const severityLabels: Record<SystemLogEvent['severity'], string> = {
      critical: 'Критическое',
      warning: 'Внимание',
      info: 'Контроль',
    };
    const header = [
      'Дата и время',
      'Категория',
      'Уровень',
      'Событие',
      'Объект / Ключ',
      'Процесс',
      'Результат',
    ];
    const rows = filteredEvents.map((item) => [
      item.timestamp,
      CATEGORY_LABELS[item.category],
      severityLabels[item.severity],
      item.title,
      item.target,
      item.processName,
      item.outcome,
    ]);
    const csvContent = [header, ...rows]
      .map((line) =>
        line.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(';'),
      )
      .join('\r\n');

    const blob = new Blob(['\uFEFF' + csvContent], {
      type: 'text/csv;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const now = new Date();
    const dateStamp = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(
      now.getDate(),
    ).padStart(2, '0')}`;
    link.href = url;
    link.download = `isiSec-system-log-${dateStamp}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <section
      aria-labelledby="system-log-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-4 ${className}`}
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Activity className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
          <h3
            id="system-log-heading"
            className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Журнал системы
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            · В реальном времени · Показано {visibleEvents.length} из {filteredEvents.length} · Обновлено {lastSyncedAt}
          </span>
        </div>

        <div
          role="group"
          aria-label="Фильтр системных событий"
          className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14171D] border border-slate-200/80 dark:border-slate-800 self-start lg:self-auto"
        >
          {FILTER_OPTIONS.map((opt) => {
            const active = categoryFilter === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setCategoryFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                  active
                    ? 'bg-white dark:bg-[#232833] text-[#0067C0] dark:text-[#4CC2FF] shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label} ({categoryCounts[opt.id]})
              </button>
            );
          })}
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center gap-2">
        <div className="relative flex-1 min-w-0">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Поиск по названию процесса или категории (например: wscript.exe, Автозагрузка, Служба)..."
            aria-label="Поиск по названию процесса или категории в журнале системы"
            className="w-full pl-8 pr-8 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0067C0]"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="Очистить фильтр"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={handleExportCsv}
          disabled={filteredEvents.length === 0}
          className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] disabled:opacity-50 disabled:pointer-events-none transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
          <span>Экспорт .csv</span>
        </button>
      </div>

      {visibleEvents.length === 0 ? (
        <div className="py-6 border-t border-slate-200/80 dark:border-slate-800 flex flex-col items-center gap-2 text-center">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Нет критических системных событий, соответствующих выбранному фильтру.
          </p>
          <button
            type="button"
            onClick={() => {
              setCategoryFilter('all');
              setSearchQuery('');
            }}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] whitespace-nowrap shrink-0"
          >
            Сбросить фильтры
          </button>
        </div>
      ) : (
        <ul className="divide-y divide-slate-200/80 dark:divide-slate-800 border-t border-slate-200/80 dark:border-slate-800">
          {visibleEvents.map((item) => {
            const targetSection = item.targetSection ?? 'settings';
            const severityTextClass =
              item.severity === 'critical'
                ? 'text-red-700 dark:text-red-400'
                : item.severity === 'warning'
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-[#0067C0] dark:text-[#4CC2FF]';
            const severityLabel =
              item.severity === 'critical'
                ? 'Критическое'
                : item.severity === 'warning'
                  ? 'Внимание'
                  : 'Контроль';

            return (
              <li key={item.id} className="py-2.5 first:pt-3 last:pb-0">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
                  <div className="flex items-start sm:items-center gap-3 min-w-0">
                    <CategoryIcon category={item.category} severity={item.severity} />
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {item.title}
                        </span>
                        <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                          ·
                        </span>
                        <span className={`font-medium ${severityTextClass}`}>
                          {severityLabel}: {item.outcome}
                        </span>
                        <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-600 dark:text-slate-300">
                          {CATEGORY_LABELS[item.category]}
                        </span>
                        <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          {item.timestamp}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 truncate font-mono">
                        {item.target} · Процесс: {item.processName}
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => onNavigate(targetSection)}
                    className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 self-end sm:self-center"
                  >
                    <span>{SECTION_BUTTON_LABELS[targetSection]}</span>
                    <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
