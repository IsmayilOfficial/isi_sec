import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Loader2,
  Lock,
  PieChart as PieChartIcon,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type {
  CloudHashCheckResult,
  QuarantineItem,
  QuarantineLogEntry,
} from '../types/antivirus';
import { formatQuarantineTimestamp } from '../utils/quarantineRetention';
import { checkQuarantineHashInCloud, formatBytes } from '../utils/scannerEngine';

type ThreatCategory = 'Вирусы' | 'Шифровальщики' | 'PUP';

const THREAT_CATEGORY_META: Array<{
  id: ThreatCategory;
  description: string;
  color: string;
}> = [
  {
    id: 'Вирусы',
    description: 'Трояны, макросы Office, загрузчики',
    color: '#0067C0',
  },
  {
    id: 'Шифровальщики',
    description: 'Вымогатели, теневой откат, массовое шифрование',
    color: '#DC2626',
  },
  {
    id: 'PUP',
    description: 'Потенциально нежелательное и рекламное ПО',
    color: '#D97706',
  },
];

function classifyThreatType(item: QuarantineItem): ThreatCategory {
  const text = `${item.threatName} ${item.fileName}`.toLowerCase();
  if (
    item.detectionLayer === 'Поведенческий монитор' ||
    /ransom|crypt|locker|shadowcopy|шифр|вымог/.test(text)
  ) {
    return 'Шифровальщики';
  }
  if (/pup|adware|bundler|toolbar|packed|optional|нежелат/.test(text)) {
    return 'PUP';
  }
  return 'Вирусы';
}

interface QuarantineViewProps {
  items: QuarantineItem[];
  logs: QuarantineLogEntry[];
  onRestore: (id: string) => void | Promise<void>;
  onDelete: (id: string) => void | Promise<void>;
  onCloudCheckComplete?: (item: QuarantineItem, result: CloudHashCheckResult) => void;
  onRestoreAndExclude?: (id: string) => void | Promise<void>;
  focusedItemId?: string | null;
  onClearFocus?: () => void;
  serviceStatus?: 'loading' | 'connected' | 'unavailable' | 'error';
  serviceError?: string | null;
  busyItemId?: string | null;
  onRefreshFromService?: () => void;
}

export function QuarantineView({
  items,
  logs,
  onRestore,
  onDelete,
  onCloudCheckComplete,
  onRestoreAndExclude,
  focusedItemId = null,
  onClearFocus,
  serviceStatus = 'unavailable',
  serviceError = null,
  busyItemId = null,
  onRefreshFromService,
}: QuarantineViewProps) {
  const itemRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const [query, setQuery] = useState('');
  const [searchScope, setSearchScope] = useState<'all' | 'file' | 'threat'>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [confirmCloudId, setConfirmCloudId] = useState<string | null>(null);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [cloudResults, setCloudResults] = useState<Record<string, CloudHashCheckResult>>({});
  const [cloudErrors, setCloudErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!focusedItemId) return;
    setQuery('');
    setSearchScope('all');
    setCategoryFilter('all');
    const frame = window.requestAnimationFrame(() => {
      const targetEl = itemRefs.current[focusedItemId];
      if (targetEl) {
        targetEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [focusedItemId]);

  const threatDistribution = useMemo(() => {
    const counts: Record<ThreatCategory, number> = {
      Вирусы: 0,
      Шифровальщики: 0,
      PUP: 0,
    };
    for (const item of items) {
      counts[classifyThreatType(item)] += 1;
    }
    return THREAT_CATEGORY_META.map((meta) => ({
      ...meta,
      name: meta.id,
      value: counts[meta.id],
      percent: items.length > 0 ? Math.round((counts[meta.id] / items.length) * 100) : 0,
    }));
  }, [items]);

  const activePieData = threatDistribution.filter((entry) => entry.value > 0);

  const normalizedQuery = query.trim().toLowerCase();
  const filtered = items.filter((it) => {
    if (categoryFilter !== 'all' && classifyThreatType(it) !== categoryFilter) {
      return false;
    }
    if (!normalizedQuery) return true;
    if (searchScope === 'file') {
      return it.fileName.toLowerCase().includes(normalizedQuery);
    }
    if (searchScope === 'threat') {
      return it.threatName.toLowerCase().includes(normalizedQuery);
    }
    return (
      it.fileName.toLowerCase().includes(normalizedQuery) ||
      it.threatName.toLowerCase().includes(normalizedQuery) ||
      it.originalPath.toLowerCase().includes(normalizedQuery) ||
      it.sha256.toLowerCase().includes(normalizedQuery)
    );
  });

  const handleRunCloudCheck = async (item: QuarantineItem) => {
    setConfirmCloudId(null);
    setCheckingId(item.id);
    setCloudErrors((prev) => {
      const next = { ...prev };
      delete next[item.id];
      return next;
    });

    try {
      const result = await checkQuarantineHashInCloud(item.sha256);
      setCloudResults((prev) => ({ ...prev, [item.id]: result }));
      onCloudCheckComplete?.(item, result);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Не удалось выполнить облачную проверку хеша';
      setCloudErrors((prev) => ({ ...prev, [item.id]: message }));
    } finally {
      setCheckingId((current) => (current === item.id ? null : current));
    }
  };

  const serviceConnected = serviceStatus === 'connected';
  const isLoadingService = serviceStatus === 'loading';

  return (
    <div className="space-y-6">
      {serviceStatus !== 'connected' && (
        <section
          role="status"
          className={`rounded-xl border px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs ${
            serviceStatus === 'error'
              ? 'border-red-300 dark:border-red-900/70 bg-red-50/80 dark:bg-red-950/30 text-red-900 dark:text-red-200'
              : serviceStatus === 'loading'
                ? 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-200'
                : 'border-amber-300/90 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/30 text-amber-950 dark:text-amber-100'
          }`}
        >
          <div className="flex items-start gap-2.5 min-w-0">
            {isLoadingService ? (
              <Loader2 className="w-4 h-4 animate-spin shrink-0 mt-0.5 text-[#0067C0] dark:text-[#4CC2FF]" />
            ) : (
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <div className="space-y-0.5">
              <div className="font-semibold">
                {isLoadingService
                  ? 'Загрузка списка карантина из службы Windows...'
                  : serviceStatus === 'error'
                    ? 'Сбой связи с хранилищем карантина службы Windows'
                    : 'DEMO · Хранилище карантина недоступно в браузере'}
              </div>
              <p className="opacity-90 leading-relaxed">
                {serviceError ||
                  (isLoadingService
                    ? 'Ожидается ответ по Named Pipe от isiSecService.'
                    : 'Список изолированных файлов, расшифровка и безвозвратное удаление выполняются только через системную службу isiSecService.')}
              </p>
            </div>
          </div>
          {onRefreshFromService && serviceStatus === 'error' && (
            <button
              type="button"
              onClick={onRefreshFromService}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-white dark:bg-[#232833] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5 shrink-0 self-start sm:self-center"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Повторить</span>
            </button>
          )}
        </section>
      )}

      {/* Статистический виджет типов угроз (кольцевая диаграмма Recharts) */}
      <section
        aria-labelledby="quarantine-stats-heading"
        className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-6 items-center">
          <div className="md:col-span-5 relative h-52 flex items-center justify-center">
            {items.length > 0 ? (
              <>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={activePieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={54}
                      outerRadius={82}
                      paddingAngle={activePieData.length > 1 ? 3 : 0}
                      stroke="none"
                      isAnimationActive={false}
                    >
                      {activePieData.map((entry) => (
                        <Cell key={entry.id} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      content={({ active, payload }) => {
                        if (!active || !payload || payload.length === 0) return null;
                        const row = payload[0].payload as {
                          name: string;
                          value: number;
                          percent: number;
                        };
                        return (
                          <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#14171D] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 shadow-sm tabular-nums">
                            <div className="font-semibold">{row.name}</div>
                            <div className="text-slate-600 dark:text-slate-300">
                              Объектов: {row.value} ({row.percent}%)
                            </div>
                          </div>
                        );
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {items.length}
                  </span>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    в карантине
                  </span>
                </div>
              </>
            ) : (
              <div className="w-40 h-40 rounded-full border-[12px] border-slate-100 dark:border-slate-800 flex flex-col items-center justify-center text-center px-4">
                <span className="text-xl font-semibold font-mono tabular-nums text-slate-400">
                  0
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  угроз нет
                </span>
              </div>
            )}
          </div>

          <div className="md:col-span-7 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <PieChartIcon className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
                  <h2
                    id="quarantine-stats-heading"
                    className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
                  >
                    Типы угроз в карантине
                  </h2>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Распределение изолированных объектов по категориям. Нажмите на категорию для фильтрации списка.
                </p>
              </div>

              {categoryFilter !== 'all' && (
                <button
                  type="button"
                  onClick={() => setCategoryFilter('all')}
                  className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline whitespace-nowrap shrink-0 self-start sm:self-center"
                >
                  Показать все типы
                </button>
              )}
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {threatDistribution.map((cat) => {
                const isSelected = categoryFilter === cat.id;
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() =>
                      setCategoryFilter((prev) => (prev === cat.id ? 'all' : cat.id))
                    }
                    className={`w-full py-2.5 px-2 -mx-2 rounded-lg flex items-center justify-between gap-4 text-left transition-colors ${
                      isSelected
                        ? 'bg-slate-100 dark:bg-[#232833]'
                        : 'hover:bg-slate-50 dark:hover:bg-[#222732]'
                    }`}
                    aria-pressed={isSelected}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span
                        className="w-2.5 h-2.5 rounded-xs shrink-0"
                        style={{ backgroundColor: cat.color }}
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {cat.id}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {cat.description}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {cat.value}
                      </span>
                      <span className="w-10 text-right text-slate-500 dark:text-slate-400">
                        {cat.percent}%
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Lock className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Изолированные файлы (шифрование AES-256-GCM)
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Объекты запечатаны ключом DPAPI службы SYSTEM и не могут быть запущены. При сомнении проверьте SHA-256 хеш в облаке VirusTotal.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-2 shrink-0">
            {onRefreshFromService && serviceStatus !== 'unavailable' && (
              <button
                type="button"
                disabled={isLoadingService}
                onClick={onRefreshFromService}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoadingService ? 'animate-spin' : ''}`} />
                <span>Обновить</span>
              </button>
            )}
            <div
              role="group"
              aria-label="Критерий фильтрации карантина"
              className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14171D] border border-slate-200/80 dark:border-slate-800"
            >
              {(
                [
                  { id: 'all', label: 'Все' },
                  { id: 'file', label: 'Файл' },
                  { id: 'threat', label: 'Угроза' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setSearchScope(tab.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    searchScope === tab.id
                      ? 'bg-white dark:bg-[#232833] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <label htmlFor="quarantine-search-input" className="sr-only">
                Поиск в карантине по имени файла или названию угрозы
              </label>
              <input
                id="quarantine-search-input"
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={
                  searchScope === 'file'
                    ? 'Фильтр по имени файла...'
                    : searchScope === 'threat'
                      ? 'Фильтр по названию угрозы...'
                      : 'Поиск по имени файла или угрозе...'
                }
                className="w-full pl-9 pr-8 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  aria-label="Очистить поиск"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>

        {(normalizedQuery || categoryFilter !== 'all') && (
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              Найдено объектов: {filtered.length} из {items.length}
              {categoryFilter !== 'all' ? ` · Тип: ${categoryFilter}` : ''}
            </span>
          </div>
        )}

        {filtered.length === 0 ? (
          <div className="py-10 text-center space-y-3 text-sm text-slate-500 dark:text-slate-400">
            <p>
              {isLoadingService
                ? 'Запрос содержимого зашифрованного хранилища...'
                : serviceStatus === 'unavailable'
                  ? 'В браузерном режиме DEMO локальный карантин не содержит реальных файлов. Подключите службу Windows для работы с хранилищем.'
                  : serviceStatus === 'error'
                    ? 'Список карантина не загружен из-за ошибки подключения к службе.'
                    : items.length === 0
                      ? 'Хранилище карантина службы пусто — угроз не изолировано.'
                      : 'По вашему запросу записи не найдены.'}
            </p>
            {items.length > 0 && (normalizedQuery || categoryFilter !== 'all') && (
              <button
                type="button"
                onClick={() => {
                  setQuery('');
                  setSearchScope('all');
                  setCategoryFilter('all');
                }}
                className="px-3.5 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Сбросить фильтры
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-200/80 dark:divide-slate-800">
            {filtered.map((item) => {
              const cloudResult = cloudResults[item.id];
              const cloudError = cloudErrors[item.id];
              const isChecking = checkingId === item.id;
              const isAwaitingConsent = confirmCloudId === item.id;
              const isFocused = focusedItemId === item.id;

              return (
                <div
                  key={item.id}
                  ref={(el) => {
                    itemRefs.current[item.id] = el;
                  }}
                  onClick={() => {
                    if (isFocused) onClearFocus?.();
                  }}
                  className={`py-4 first:pt-0 last:pb-0 space-y-3 transition-colors ${
                    isFocused
                      ? 'rounded-lg bg-[#0067C0]/[0.04] dark:bg-[#4CC2FF]/[0.06] ring-1 ring-[#0067C0]/45 dark:ring-[#4CC2FF]/45 px-3 -mx-3 first:pt-4 last:pb-4'
                      : ''
                  }`}
                >
                  <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {item.fileName}
                        </span>
                        <span className="text-xs font-medium text-red-700 dark:text-red-400">
                          {item.threatName}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                        Исходный путь: {item.originalPath}
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                        <span>{formatQuarantineTimestamp(item.quarantinedAt)}</span>
                        <span aria-hidden="true">·</span>
                        <span>{formatBytes(item.sizeBytes)}</span>
                        <span aria-hidden="true">·</span>
                        <span>Слой: {item.detectionLayer}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{item.encryptedAlg}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">SHA-256: {item.sha256.slice(0, 12)}…</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isChecking || busyItemId === item.id}
                        onClick={() => {
                          setConfirmDeleteId(null);
                          setConfirmCloudId(isAwaitingConsent ? null : item.id);
                        }}
                        className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[#0067C0]/35 dark:border-[#4CC2FF]/35 text-[#0067C0] dark:text-[#4CC2FF] hover:bg-[#0067C0]/8 dark:hover:bg-[#4CC2FF]/10 disabled:opacity-60 flex items-center gap-1.5"
                      >
                        {isChecking ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Cloud className="w-3.5 h-3.5" />
                        )}
                        <span>{isChecking ? 'Проверка хеша...' : 'Проверить в облаке'}</span>
                      </button>

                      <button
                        type="button"
                        disabled={!serviceConnected || busyItemId === item.id}
                        onClick={() => void onRestore(item.id)}
                        className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 flex items-center gap-1.5"
                      >
                        {busyItemId === item.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <RotateCcw className="w-3.5 h-3.5" />
                        )}
                        <span>Восстановить</span>
                      </button>

                      {confirmDeleteId === item.id ? (
                        <button
                          type="button"
                          disabled={!serviceConnected || busyItemId === item.id}
                          onClick={() => {
                            void onDelete(item.id);
                            setConfirmDeleteId(null);
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-red-600 hover:bg-red-700 disabled:opacity-50 text-white"
                        >
                          Подтвердить удаление
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={!serviceConnected || busyItemId === item.id}
                          onClick={() => {
                            setConfirmCloudId(null);
                            setConfirmDeleteId(item.id);
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium border border-red-200 dark:border-red-900/60 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-50 flex items-center gap-1.5"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Удалить навсегда</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {isAwaitingConsent && (
                    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                      <div className="space-y-0.5 text-xs">
                        <p className="font-medium text-slate-900 dark:text-slate-100">
                          Запрос репутации в VirusTotal API v3
                        </p>
                        <p className="text-slate-600 dark:text-slate-400">
                          Будет отправлен только SHA-256 хеш (<span className="font-mono tabular-nums">{item.sha256.slice(0, 16)}…</span>). Содержимое файла и его путь на диске не передаются.
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleRunCloudCheck(item)}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white"
                        >
                          Отправить SHA-256
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmCloudId(null)}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          Отмена
                        </button>
                      </div>
                    </div>
                  )}

                  {cloudError && (
                    <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/60 dark:bg-red-950/20 px-4 py-2.5 text-xs text-red-700 dark:text-red-400">
                      Ошибка облачной проверки: {cloudError}
                    </div>
                  )}

                  {cloudResult && (
                    <div
                      className={`rounded-lg border px-4 py-3 flex flex-col md:flex-row md:items-center md:justify-between gap-3 ${
                        cloudResult.likelyFalsePositive
                          ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20'
                          : 'border-red-200 dark:border-red-900/60 bg-red-50/50 dark:bg-red-950/20'
                      }`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2">
                          {cloudResult.likelyFalsePositive ? (
                            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          ) : (
                            <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                          )}
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {cloudResult.likelyFalsePositive
                              ? 'Вероятное ложноположительное срабатывание'
                              : 'Угроза подтверждена в облаке'}
                          </span>
                        </div>

                        <p className="text-xs text-slate-700 dark:text-slate-300">
                          {cloudResult.summary}
                        </p>

                        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                          <span>
                            Детектов: {cloudResult.malicious + cloudResult.suspicious} /{' '}
                            {cloudResult.totalEngines}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>
                            Без срабатываний: {cloudResult.undetected + cloudResult.harmless}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{cloudResult.provider}</span>
                          <span aria-hidden="true">·</span>
                          <span>Проверено в {cloudResult.checkedAt}</span>
                        </div>
                      </div>

                      {cloudResult.likelyFalsePositive && (
                        <button
                          type="button"
                          disabled={!serviceConnected || busyItemId === item.id}
                          onClick={() =>
                            void (onRestoreAndExclude
                              ? onRestoreAndExclude(item.id)
                              : onRestore(item.id))
                          }
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white flex items-center gap-1.5 shrink-0"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Восстановить и в исключения</span>
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-3">
        <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
          Журнал действий карантина (SQLite)
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">Время</th>
                <th className="py-2 pr-4 font-medium">Действие</th>
                <th className="py-2 pr-4 font-medium">Файл</th>
                <th className="py-2 font-medium">Подробности</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {logs.length === 0 ? (
                <tr>
                  <td
                    colSpan={4}
                    className="py-5 text-center text-slate-500 dark:text-slate-400"
                  >
                    {serviceStatus === 'connected'
                      ? 'Записи действий карантина в SQLite отсутствуют.'
                      : 'Журнал действий карантина недоступен без службы Windows.'}
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                    <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300">
                      {log.timestamp}
                    </td>
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                      {log.action}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-700 dark:text-slate-300">
                      {log.fileName}
                    </td>
                    <td className="py-2.5 text-slate-600 dark:text-slate-400">{log.details}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
