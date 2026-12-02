import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Pause,
  Play,
  RefreshCw,
  ShieldBan,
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
  AppSettings,
  HourlyBlockedPoint,
  NavSection,
  NetworkActivityMetrics,
} from '../types/antivirus';
import {
  fetchNetworkActivityMetrics,
  formatTrafficBytes,
  formatTrafficRate,
} from '../utils/resourceMonitor';

interface NetworkActivityWidgetProps {
  settings: AppSettings;
  webBlockedCount: number;
  onNavigate: (section: NavSection) => void;
  className?: string;
}

type DirectionFilter = 'all' | 'inbound' | 'outbound';
type ChartKind = 'bar' | 'area';

const MAX_NET_HISTORY = 18;

function TrafficSparkline({
  values,
  strokeClass,
}: {
  values: number[];
  strokeClass: string;
}) {
  if (values.length < 2) {
    return (
      <svg viewBox="0 0 110 24" className="w-24 h-6 shrink-0" aria-hidden="true">
        <line
          x1="0"
          y1="18"
          x2="110"
          y2="18"
          className={strokeClass}
          strokeWidth="1.5"
          strokeOpacity="0.35"
        />
      </svg>
    );
  }

  const maxVal = Math.max(1024, ...values);
  const stepX = 110 / Math.max(1, values.length - 1);
  const points = values
    .map((val, idx) => {
      const ratio = Math.max(0, Math.min(1, val / maxVal));
      const x = Number((idx * stepX).toFixed(1));
      const y = Number((21 - ratio * 18).toFixed(1));
      return `${x},${y}`;
    })
    .join(' ');

  return (
    <svg viewBox="0 0 110 24" className="w-24 h-6 shrink-0" aria-hidden="true">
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

interface ChartTooltipProps {
  active?: boolean;
  payload?: Array<{
    dataKey?: string;
    value?: number;
    payload?: HourlyBlockedPoint;
  }>;
  label?: string;
  directionFilter: DirectionFilter;
}

function BlockedHistoryTooltip({
  active,
  payload,
  label,
  directionFilter,
}: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const point = payload[0]?.payload;
  if (!point) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1">
      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        {label ?? point.hour}
      </div>
      {directionFilter !== 'outbound' && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
            Входящие
          </span>
          <span className="font-mono font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {point.inbound}
          </span>
        </div>
      )}
      {directionFilter !== 'inbound' && (
        <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-xs bg-red-600 dark:bg-red-400" />
            Исходящие
          </span>
          <span className="font-mono font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {point.outbound}
          </span>
        </div>
      )}
      {directionFilter === 'all' && (
        <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 flex items-center justify-between gap-4 text-slate-700 dark:text-slate-200 font-medium">
          <span>Всего за час</span>
          <span className="font-mono tabular-nums">{point.total}</span>
        </div>
      )}
    </div>
  );
}

export function NetworkActivityWidget({
  settings,
  webBlockedCount,
  onNavigate,
  className = '',
}: NetworkActivityWidgetProps) {
  const [net, setNet] = useState<NetworkActivityMetrics | null>(null);
  const [txHistory, setTxHistory] = useState<number[]>([]);
  const [rxHistory, setRxHistory] = useState<number[]>([]);
  const [isLive, setIsLive] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [directionFilter, setDirectionFilter] = useState<DirectionFilter>('all');
  const [chartKind, setChartKind] = useState<ChartKind>('bar');

  const sampleNetwork = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await fetchNetworkActivityMetrics(settings, webBlockedCount);
      setNet(next);
      setTxHistory((prev) => [...prev.slice(-(MAX_NET_HISTORY - 1)), next.txBytesPerSec]);
      setRxHistory((prev) => [...prev.slice(-(MAX_NET_HISTORY - 1)), next.rxBytesPerSec]);
    } finally {
      setIsRefreshing(false);
    }
  }, [settings, webBlockedCount]);

  useEffect(() => {
    void sampleNetwork();
  }, [sampleNetwork]);

  useEffect(() => {
    if (!isLive) return;
    const timer = window.setInterval(() => {
      void sampleNetwork();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [isLive, sampleNetwork]);

  const sourceLabel =
    net?.source === 'rust-service'
      ? 'Нативный Rust-сервис (Named Pipe IPC)'
      : net?.source === 'electron-host'
        ? 'Хост Electron (ожидание Rust-сервиса)'
        : 'Телеметрия предпросмотра · GetNetworkActivity';

  const totalTransferred = net ? net.txBytesTotal + net.rxBytesTotal : 0;

  const history24h = useMemo(() => net?.history24h ?? [], [net]);
  const { totalInbound24h, totalOutbound24h, total24h } = useMemo(() => {
    return history24h.reduce(
      (acc, point) => {
        acc.totalInbound24h += point.inbound;
        acc.totalOutbound24h += point.outbound;
        acc.total24h += point.total;
        return acc;
      },
      { totalInbound24h: 0, totalOutbound24h: 0, total24h: 0 },
    );
  }, [history24h]);

  const showInbound = directionFilter === 'all' || directionFilter === 'inbound';
  const showOutbound = directionFilter === 'all' || directionFilter === 'outbound';

  return (
    <section
      aria-labelledby="network-activity-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-4 ${className}`}
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-0.5 min-w-0">
          <h3
            id="network-activity-heading"
            className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Сетевая активность
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>{sourceLabel}</span>
            {net && (
              <>
                <span aria-hidden="true">·</span>
                <span>Суммарный трафик: {formatTrafficBytes(totalTransferred)}</span>
                <span aria-hidden="true">·</span>
                <span>Срез: {net.sampledAt}</span>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void sampleNetwork()}
            disabled={isRefreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-60"
            aria-label="Обновить сетевую статистику"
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

          <button
            type="button"
            onClick={() => onNavigate('web')}
            className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 px-1.5 py-1.5 whitespace-nowrap shrink-0"
          >
            <span>Журнал веб-фильтра</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5 md:gap-0 divide-y md:divide-y-0 md:divide-x divide-slate-200/80 dark:divide-slate-800">
        {/* Заблокированные соединения */}
        <div className="md:pr-5 space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-400">
            <ShieldBan className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
            <span>Заблокировано соединений</span>
          </div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {net ? net.blockedConnections.toLocaleString('ru-RU') : '—'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {settings.webExtensionShield
              ? 'Веб-фильтр активен · фишинг и вредоносные домены'
              : 'Веб-фильтр приостановлен · учтены прежние события'}
          </div>
        </div>

        {/* Исходящий (переданный) трафик */}
        <div className="pt-4 md:pt-0 md:px-5 space-y-1.5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400">
                <ArrowUpRight className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
                <span>Передано (TX)</span>
              </div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {net ? formatTrafficBytes(net.txBytesTotal) : '—'}
              </div>
            </div>
            <TrafficSparkline
              values={txHistory}
              strokeClass="stroke-[#0067C0] dark:stroke-[#4CC2FF]"
            />
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Текущая отдача: {net ? formatTrafficRate(net.txBytesPerSec) : '—'}
          </div>
        </div>

        {/* Входящий (полученный) трафик */}
        <div className="pt-4 md:pt-0 md:pl-5 space-y-1.5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400">
                <ArrowDownLeft className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>Получено (RX)</span>
              </div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {net ? formatTrafficBytes(net.rxBytesTotal) : '—'}
              </div>
            </div>
            <TrafficSparkline
              values={rxHistory}
              strokeClass="stroke-emerald-600 dark:stroke-emerald-400"
            />
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Текущий приём: {net ? formatTrafficRate(net.rxBytesPerSec) : '—'} · Интерфейсов:{' '}
            {net?.activeInterfaces ?? '—'}
          </div>
        </div>
      </div>

      {/* Интерактивный 24-часовой график истории блокировки входящих/исходящих соединений */}
      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5">
          <div className="space-y-0.5">
            <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              История блокировки соединений за 24 часа
            </h4>
            <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Всего: {total24h} · Входящие: {totalInbound24h} · Исходящие: {totalOutbound24h}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              role="group"
              aria-label="Фильтр направления соединений"
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
            >
              {(
                [
                  { id: 'all', label: 'Все' },
                  { id: 'inbound', label: 'Входящие' },
                  { id: 'outbound', label: 'Исходящие' },
                ] as const
              ).map((tab) => {
                const active = directionFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setDirectionFilter(tab.id)}
                    aria-pressed={active}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                      active
                        ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div
              role="group"
              aria-label="Тип графика"
              className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
            >
              {(
                [
                  { id: 'bar', label: 'Столбцы' },
                  { id: 'area', label: 'Область' },
                ] as const
              ).map((mode) => {
                const active = chartKind === mode.id;
                return (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setChartKind(mode.id)}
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

        <div className="h-48 w-full">
          {history24h.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              {chartKind === 'bar' ? (
                <BarChart
                  data={history24h}
                  margin={{ top: 6, right: 6, left: -16, bottom: 0 }}
                  barGap={2}
                >
                  <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
                  <XAxis
                    dataKey="hour"
                    interval={3}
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
                    content={<BlockedHistoryTooltip directionFilter={directionFilter} />}
                  />
                  {showInbound && (
                    <Bar
                      dataKey="inbound"
                      name="Входящие"
                      fill="#0067C0"
                      radius={[3, 3, 0, 0]}
                      maxBarSize={14}
                      isAnimationActive={false}
                    />
                  )}
                  {showOutbound && (
                    <Bar
                      dataKey="outbound"
                      name="Исходящие"
                      fill="#DC2626"
                      radius={[3, 3, 0, 0]}
                      maxBarSize={14}
                      isAnimationActive={false}
                    />
                  )}
                </BarChart>
              ) : (
                <AreaChart
                  data={history24h}
                  margin={{ top: 6, right: 6, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
                  <XAxis
                    dataKey="hour"
                    interval={3}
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
                    content={<BlockedHistoryTooltip directionFilter={directionFilter} />}
                  />
                  {showInbound && (
                    <Area
                      type="monotone"
                      dataKey="inbound"
                      name="Входящие"
                      stroke="#0067C0"
                      fill="#0067C0"
                      fillOpacity={0.18}
                      strokeWidth={2}
                      isAnimationActive={false}
                    />
                  )}
                  {showOutbound && (
                    <Area
                      type="monotone"
                      dataKey="outbound"
                      name="Исходящие"
                      stroke="#DC2626"
                      fill="#DC2626"
                      fillOpacity={0.16}
                      strokeWidth={2}
                      isAnimationActive={false}
                    />
                  )}
                </AreaChart>
              )}
            </ResponsiveContainer>
          ) : (
            <div className="h-full flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
              Загрузка 24-часовой статистики соединений…
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {showInbound && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
              <span>Входящие заблокированные ({totalInbound24h})</span>
            </span>
          )}
          {showOutbound && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-red-600 dark:bg-red-400" />
              <span>Исходящие заблокированные ({totalOutbound24h})</span>
            </span>
          )}
        </div>
      </div>
    </section>
  );
}
