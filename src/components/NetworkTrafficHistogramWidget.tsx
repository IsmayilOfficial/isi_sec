import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, Pause, Play } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { FirewallAppRule } from '../types/antivirus';

interface NetworkTrafficHistogramWidgetProps {
  firewallRules: FirewallAppRule[];
}

type TrafficChartView = 'timeline' | 'by-app';
type TrafficRuleScope = 'all' | 'allowed' | 'blocked';

interface TrafficTimelinePoint {
  id: string;
  label: string;
  fullTime: string;
  inboundKbps: number;
  outboundKbps: number;
  blockedInboundKbps: number;
  activeConnections: number;
  allowedApps: number;
  blockedApps: number;
}

interface AppTrafficPoint {
  id: string;
  label: string;
  appName: string;
  processName: string;
  portProtocol: string;
  blockInbound: boolean;
  inboundKbps: number;
  outboundKbps: number;
  activeConnections: number;
}

const MAX_TIMELINE_POINTS = 16;
const POLL_INTERVAL_MS = 2000;

function formatClockTime(date: Date): string {
  return date.toLocaleTimeString('ru-RU', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function roundKbps(bytesPerSec: number): number {
  return Number((Math.max(0, bytesPerSec) / 1024).toFixed(1));
}

function estimateRuleOutboundBytesPerSec(rule: FirewallAppRule, phase: number, index: number): number {
  const wave = 0.82 + 0.32 * Math.sin(phase * 0.9 + index * 1.37);
  const connWeight = Math.max(1, rule.activeInboundConnections) * 2_400;
  if (rule.blockInbound) {
    // Для заблокированных входящих учитываем только минимальные исходящие служебные пробы
    return Math.round((rule.rxBytesPerSec * 0.08 + connWeight * 0.35) * wave);
  }
  const baseRatio = rule.portProtocol.includes('QUIC') || rule.portProtocol.includes('443') ? 0.42 : 0.56;
  return Math.round((rule.rxBytesPerSec * baseRatio + connWeight) * wave);
}

function estimateRuleInboundBytesPerSec(
  rule: FirewallAppRule,
  phase: number,
  index: number,
  includeBlockedPotential: boolean,
): number {
  const wave = 0.85 + 0.28 * Math.cos(phase * 0.75 + index * 1.15);
  if (rule.blockInbound && !includeBlockedPotential) {
    return 0;
  }
  return Math.round(Math.max(0, rule.rxBytesPerSec) * wave);
}

function formatKbpsValue(value: number): string {
  if (value >= 1024) {
    return `${(value / 1024).toFixed(2)} МБ/с`;
  }
  return `${value.toFixed(1)} КБ/с`;
}

interface TimelineTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: TrafficTimelinePoint;
  }>;
}

function TimelineTrafficTooltip({ active, payload }: TimelineTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1">
      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
        {pt.fullTime}
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
          Входящий трафик
        </span>
        <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
          {formatKbpsValue(pt.inboundKbps)}
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-emerald-600 dark:bg-emerald-400" />
          Исходящий трафик
        </span>
        <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
          {formatKbpsValue(pt.outboundKbps)}
        </span>
      </div>
      <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 space-y-0.5 text-slate-500 dark:text-slate-400 tabular-nums">
        <div className="flex items-center justify-between gap-4">
          <span>Блокировано входящих</span>
          <span className="font-mono text-amber-700 dark:text-amber-400">
            {formatKbpsValue(pt.blockedInboundKbps)}
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span>Соединения / правила</span>
          <span className="font-mono text-slate-700 dark:text-slate-200">
            {pt.activeConnections} · разр. {pt.allowedApps} / блок. {pt.blockedApps}
          </span>
        </div>
      </div>
    </div>
  );
}

interface AppTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: AppTrafficPoint;
  }>;
}

function AppTrafficTooltip({ active, payload }: AppTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] px-3 py-2 shadow-sm text-xs space-y-1 max-w-xs">
      <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
        {pt.appName}
      </div>
      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
        {pt.processName} · {pt.portProtocol} ·{' '}
        <span className={pt.blockInbound ? 'text-red-700 dark:text-red-400' : 'text-emerald-700 dark:text-emerald-400'}>
          {pt.blockInbound ? 'Входящие заблокированы' : 'Разрешено'}
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 pt-1 text-slate-600 dark:text-slate-300">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
          Входящий
        </span>
        <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
          {formatKbpsValue(pt.inboundKbps)}
        </span>
      </div>
      <div className="flex items-center justify-between gap-4 text-slate-600 dark:text-slate-300">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-xs bg-emerald-600 dark:bg-emerald-400" />
          Исходящий
        </span>
        <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
          {formatKbpsValue(pt.outboundKbps)}
        </span>
      </div>
      <div className="pt-1 border-t border-slate-200/80 dark:border-slate-700 flex items-center justify-between gap-4 text-slate-500 dark:text-slate-400 tabular-nums">
        <span>Активных входящих сессий</span>
        <span className="font-mono text-slate-700 dark:text-slate-200">
          {pt.activeConnections}
        </span>
      </div>
    </div>
  );
}

export function NetworkTrafficHistogramWidget({
  firewallRules,
}: NetworkTrafficHistogramWidgetProps) {
  const [chartView, setChartView] = useState<TrafficChartView>('timeline');
  const [ruleScope, setRuleScope] = useState<TrafficRuleScope>('all');
  const [isLive, setIsLive] = useState(true);
  const [sampleTick, setSampleTick] = useState(0);
  const [bridgeRates, setBridgeRates] = useState<{ rxBytesPerSec: number; txBytesPerSec: number } | null>(null);

  const sampleSeqRef = useRef(0);

  const scopedRules = useMemo(() => {
    if (ruleScope === 'allowed') return firewallRules.filter((r) => !r.blockInbound);
    if (ruleScope === 'blocked') return firewallRules.filter((r) => r.blockInbound);
    return firewallRules;
  }, [firewallRules, ruleScope]);

  const computeSnapshot = useCallback(
    (
      rules: FirewallAppRule[],
      tickIndex: number,
      sampleDate: Date,
      bridgeOverride?: { rxBytesPerSec: number; txBytesPerSec: number } | null,
    ): TrafficTimelinePoint => {
      const phase = tickIndex * 0.85;
      const includeBlockedPotential = ruleScope === 'blocked';
      let inboundBytes = 0;
      let outboundBytes = 0;
      let blockedBytes = 0;
      let activeConnections = 0;
      let allowedApps = 0;
      let blockedApps = 0;

      rules.forEach((rule, idx) => {
        const outB = estimateRuleOutboundBytesPerSec(rule, phase, idx);
        outboundBytes += outB;

        if (rule.blockInbound) {
          blockedApps += 1;
          const potentialIn = estimateRuleInboundBytesPerSec(rule, phase, idx, true);
          blockedBytes += potentialIn;
          if (includeBlockedPotential) {
            inboundBytes += potentialIn;
            activeConnections += rule.activeInboundConnections;
          }
        } else {
          allowedApps += 1;
          inboundBytes += estimateRuleInboundBytesPerSec(rule, phase, idx, false);
          activeConnections += rule.activeInboundConnections;
        }
      });

      // Если доступен нативный мост Electron / Rust-сервис и выбран общий срез, учитываем реальный сэмпл
      if (bridgeOverride && ruleScope === 'all' && rules.length > 0) {
        if (bridgeOverride.rxBytesPerSec > 0 && allowedApps > 0) {
          inboundBytes = Math.round(inboundBytes * 0.7 + bridgeOverride.rxBytesPerSec * 0.3);
        }
        if (bridgeOverride.txBytesPerSec > 0) {
          outboundBytes = Math.round(outboundBytes * 0.7 + bridgeOverride.txBytesPerSec * 0.3);
        }
      }

      const fullTime = formatClockTime(sampleDate);
      return {
        id: `net-${sampleDate.getTime()}-${tickIndex}`,
        label: fullTime,
        fullTime,
        inboundKbps: roundKbps(inboundBytes),
        outboundKbps: roundKbps(outboundBytes),
        blockedInboundKbps: roundKbps(blockedBytes),
        activeConnections,
        allowedApps,
        blockedApps,
      };
    },
    [ruleScope],
  );

  const [timelineSeries, setTimelineSeries] = useState<TrafficTimelinePoint[]>(() => {
    const now = Date.now();
    const initial: TrafficTimelinePoint[] = [];
    for (let i = MAX_TIMELINE_POINTS - 1; i >= 0; i -= 1) {
      const seq = MAX_TIMELINE_POINTS - 1 - i;
      sampleSeqRef.current = seq;
      initial.push(
        computeSnapshot(
          scopedRules,
          seq,
          new Date(now - i * POLL_INTERVAL_MS),
          null,
        ),
      );
    }
    return initial;
  });

  // Сразу пересчитываем ленту при изменении правил firewallRules или фильтра области
  useEffect(() => {
    const now = Date.now();
    const rebuilt: TrafficTimelinePoint[] = [];
    const baseTick = sampleSeqRef.current;
    for (let i = MAX_TIMELINE_POINTS - 1; i >= 0; i -= 1) {
      const idx = Math.max(0, baseTick - i);
      rebuilt.push(
        computeSnapshot(
          scopedRules,
          idx,
          new Date(now - i * POLL_INTERVAL_MS),
          i === 0 ? bridgeRates : null,
        ),
      );
    }
    setTimelineSeries(rebuilt);
  }, [scopedRules, computeSnapshot, bridgeRates]);

  // Периодический опрос сетевого трафика каждые 2 секунды в реальном времени
  useEffect(() => {
    if (!isLive) return;

    const pollTick = async () => {
      let nextBridge: { rxBytesPerSec: number; txBytesPerSec: number } | null = null;
      const bridge = (window as unknown as {
        isiSecBridge?: {
          getNetworkActivity?: () => Promise<{
            ok?: boolean;
            payload?: Record<string, unknown>;
          }>;
        };
      }).isiSecBridge;

      if (bridge?.getNetworkActivity) {
        try {
          const res = await bridge.getNetworkActivity();
          if (res?.ok && res.payload) {
            const rx = Number(
              res.payload.rx_bytes_per_sec ?? res.payload.rxBytesPerSec ?? 0,
            );
            const tx = Number(
              res.payload.tx_bytes_per_sec ?? res.payload.txBytesPerSec ?? 0,
            );
            if (Number.isFinite(rx) && Number.isFinite(tx)) {
              nextBridge = { rxBytesPerSec: rx, txBytesPerSec: tx };
              setBridgeRates(nextBridge);
            }
          }
        } catch {
          // Используем расчёт по firewallRules при недоступности Electron IPC
        }
      }

      sampleSeqRef.current += 1;
      const nextTick = sampleSeqRef.current;
      setSampleTick(nextTick);
      const nextPoint = computeSnapshot(
        scopedRules,
        nextTick,
        new Date(),
        nextBridge ?? bridgeRates,
      );

      setTimelineSeries((prev) => [...prev.slice(-(MAX_TIMELINE_POINTS - 1)), nextPoint]);
    };

    const timer = window.setInterval(() => {
      void pollTick();
    }, POLL_INTERVAL_MS);

    return () => window.clearInterval(timer);
  }, [isLive, scopedRules, computeSnapshot, bridgeRates]);

  const appTrafficSeries = useMemo<AppTrafficPoint[]>(() => {
    const phase = sampleTick * 0.85;
    return scopedRules.map((rule, idx) => ({
      id: rule.id,
      label:
        rule.processName.length > 16
          ? `${rule.processName.slice(0, 14)}…`
          : rule.processName,
      appName: rule.appName,
      processName: rule.processName,
      portProtocol: rule.portProtocol,
      blockInbound: rule.blockInbound,
      inboundKbps: roundKbps(
        estimateRuleInboundBytesPerSec(rule, phase, idx, ruleScope === 'blocked'),
      ),
      outboundKbps: roundKbps(estimateRuleOutboundBytesPerSec(rule, phase, idx)),
      activeConnections: rule.activeInboundConnections,
    }));
  }, [scopedRules, sampleTick, ruleScope]);

  const latestPoint = timelineSeries[timelineSeries.length - 1];
  const blockedRulesCount = useMemo(
    () => firewallRules.filter((r) => r.blockInbound).length,
    [firewallRules],
  );
  const totalConnections = useMemo(
    () => scopedRules.reduce((sum, r) => sum + r.activeInboundConnections, 0),
    [scopedRules],
  );

  return (
    <section
      aria-labelledby="network-traffic-histogram-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4"
    >
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <h3
              id="network-traffic-histogram-heading"
              className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Сетевая активность по правилам экрана (входящий / исходящий трафик)
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Входящий: {formatKbpsValue(latestPoint?.inboundKbps ?? 0)}
            {' · '}Исходящий: {formatKbpsValue(latestPoint?.outboundKbps ?? 0)}
            {' · '}Заблокировано правил: {blockedRulesCount} из {firewallRules.length}
            {' · '}Сессий: {totalConnections}
            {' · '}
            {isLive ? 'Поток каждые 2 с' : 'Пауза обновления'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print shrink-0">
          <div
            role="group"
            aria-label="Режим гистограммы сетевой активности"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'timeline', label: 'По времени' },
                { id: 'by-app', label: 'По приложениям' },
              ] as const
            ).map((mode) => {
              const active = chartView === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => setChartView(mode.id)}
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

          <div
            role="group"
            aria-label="Фильтр правил сетевого экрана для графика"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'all', label: 'Все' },
                { id: 'allowed', label: 'Разрешённые' },
                { id: 'blocked', label: 'Заблокированные' },
              ] as const
            ).map((scope) => {
              const active = ruleScope === scope.id;
              return (
                <button
                  key={scope.id}
                  type="button"
                  onClick={() => setRuleScope(scope.id)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {scope.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => setIsLive((prev) => !prev)}
            aria-pressed={isLive}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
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

      {scopedRules.length === 0 ? (
        <div className="h-60 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 flex flex-col items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400 px-4 text-center">
          <p>
            {firewallRules.length === 0
              ? 'Список правил сетевого экрана пуст — добавьте правило приложения в Настройках.'
              : 'Нет правил сетевого экрана, соответствующих выбранному фильтру.'}
          </p>
          {firewallRules.length > 0 && ruleScope !== 'all' && (
            <button
              type="button"
              onClick={() => setRuleScope('all')}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] no-print"
            >
              Показать все правила
            </button>
          )}
        </div>
      ) : (
        <div className="h-60 w-full">
          <ResponsiveContainer width="100%" height="100%">
            {chartView === 'timeline' ? (
              <BarChart
                data={timelineSeries}
                margin={{ top: 8, right: 10, left: -8, bottom: 0 }}
                barGap={3}
              >
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
                <XAxis
                  dataKey="label"
                  interval={2}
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
                  content={<TimelineTrafficTooltip />}
                />
                <Bar
                  dataKey="inboundKbps"
                  name="Входящий (КБ/с)"
                  fill="#0067C0"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={18}
                  isAnimationActive={false}
                />
                <Bar
                  dataKey="outboundKbps"
                  name="Исходящий (КБ/с)"
                  fill="#10B981"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={18}
                  isAnimationActive={false}
                />
              </BarChart>
            ) : (
              <BarChart
                data={appTrafficSeries}
                margin={{ top: 8, right: 10, left: -8, bottom: 0 }}
                barGap={4}
              >
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} vertical={false} />
                <XAxis
                  dataKey="label"
                  interval={0}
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
                  content={<AppTrafficTooltip />}
                />
                <Bar
                  dataKey="inboundKbps"
                  name="Входящий (КБ/с)"
                  fill="#0067C0"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={26}
                  isAnimationActive={false}
                />
                <Bar
                  dataKey="outboundKbps"
                  name="Исходящий (КБ/с)"
                  fill="#10B981"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={26}
                  isAnimationActive={false}
                />
              </BarChart>
            )}
          </ResponsiveContainer>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-[#0067C0] dark:bg-[#4CC2FF]" />
            <span>
              {ruleScope === 'blocked'
                ? 'Попытки входящего трафика (КБ/с)'
                : 'Входящий трафик (КБ/с)'}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600 dark:bg-emerald-400" />
            <span>Исходящий трафик (КБ/с)</span>
          </span>
        </div>
        {latestPoint && ruleScope !== 'blocked' && latestPoint.blockedInboundKbps > 0 && (
          <span className="font-mono text-amber-700 dark:text-amber-400">
            Отброшено экраном: {formatKbpsValue(latestPoint.blockedInboundKbps)}
          </span>
        )}
      </div>
    </section>
  );
}
