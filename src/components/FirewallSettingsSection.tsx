import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowDownLeft,
  Plus,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type {
  AppSettings,
  FirewallAppRule,
  NetworkActivityMetrics,
} from '../types/antivirus';
import {
  fetchNetworkActivityMetrics,
  formatTrafficRate,
} from '../utils/resourceMonitor';

interface FirewallSettingsSectionProps {
  settings: AppSettings;
  webBlockedCount: number;
  firewallRules: FirewallAppRule[];
  onToggleFirewallRule: (id: string) => void;
  onAddFirewallRule: (appName: string, exePath: string, portProtocol: string) => void;
  onRemoveFirewallRule: (id: string) => void;
}

type RuleFilter = 'all' | 'blocked' | 'allowed';

export function FirewallSettingsSection({
  settings,
  webBlockedCount,
  firewallRules,
  onToggleFirewallRule,
  onAddFirewallRule,
  onRemoveFirewallRule,
}: FirewallSettingsSectionProps) {
  const [netMetrics, setNetMetrics] = useState<NetworkActivityMetrics | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [ruleFilter, setRuleFilter] = useState<RuleFilter>('all');

  const [newAppName, setNewAppName] = useState('');
  const [newExePath, setNewExePath] = useState('');
  const [newPortProtocol, setNewPortProtocol] = useState('TCP 443');

  const refreshTelemetry = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await fetchNetworkActivityMetrics(settings, webBlockedCount);
      setNetMetrics(next);
    } finally {
      setIsRefreshing(false);
    }
  }, [settings, webBlockedCount]);

  useEffect(() => {
    void refreshTelemetry();
    const timer = window.setInterval(() => {
      void refreshTelemetry();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [refreshTelemetry]);

  const blockedRulesCount = useMemo(
    () => firewallRules.filter((r) => r.blockInbound).length,
    [firewallRules],
  );

  const visibleRules = useMemo(() => {
    if (ruleFilter === 'blocked') return firewallRules.filter((r) => r.blockInbound);
    if (ruleFilter === 'allowed') return firewallRules.filter((r) => !r.blockInbound);
    return firewallRules;
  }, [firewallRules, ruleFilter]);

  const activeInboundTotal = useMemo(
    () =>
      firewallRules.reduce(
        (sum, r) => sum + (r.blockInbound ? 0 : r.activeInboundConnections),
        0,
      ),
    [firewallRules],
  );

  const blockedInboundTotal = useMemo(
    () =>
      firewallRules.reduce(
        (sum, r) => sum + (r.blockInbound ? r.activeInboundConnections : 0),
        0,
      ),
    [firewallRules],
  );

  const sourceLabel =
    netMetrics?.source === 'rust-service'
      ? 'WFP / Нативный Rust-сервис'
      : netMetrics?.source === 'electron-host'
        ? 'Хост Electron (монитор сети)'
        : 'Текущая сетевая активность';

  return (
    <section
      aria-labelledby="firewall-settings-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <h3
              id="firewall-settings-heading"
              className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
            >
              Сетевой экран
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Управление блокировкой входящих соединений для приложений на базе анализа текущей сетевой активности Windows Filtering Platform (WFP).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Фильтр правил сетевого экрана"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D]"
          >
            {(
              [
                { id: 'all', label: `Все (${firewallRules.length})` },
                { id: 'blocked', label: `Блок (${blockedRulesCount})` },
                {
                  id: 'allowed',
                  label: `Разрешены (${firewallRules.length - blockedRulesCount})`,
                },
              ] as const
            ).map((opt) => {
              const active = ruleFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setRuleFilter(opt.id)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 tabular-nums transition-colors ${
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

          <button
            type="button"
            onClick={() => void refreshTelemetry()}
            disabled={isRefreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] disabled:opacity-60 flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>Обновить сеть</span>
          </button>
        </div>
      </div>

      {/* Сводка текущей сетевой активности для принятия решений */}
      <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800 grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
        <div className="space-y-0.5">
          <div className="text-slate-500 dark:text-slate-400">Источник телеметрии</div>
          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
            {sourceLabel}
          </div>
        </div>
        <div className="space-y-0.5">
          <div className="text-slate-500 dark:text-slate-400">Общий входящий поток (RX)</div>
          <div className="font-mono font-semibold tabular-nums text-emerald-700 dark:text-emerald-400 flex items-center gap-1">
            <ArrowDownLeft className="w-3.5 h-3.5 shrink-0" />
            <span>{netMetrics ? formatTrafficRate(netMetrics.rxBytesPerSec) : '—'}</span>
          </div>
        </div>
        <div className="space-y-0.5">
          <div className="text-slate-500 dark:text-slate-400">Открыто входящих сессий</div>
          <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {activeInboundTotal}
          </div>
        </div>
        <div className="space-y-0.5">
          <div className="text-slate-500 dark:text-slate-400">Заблокировано входящих</div>
          <div className="font-mono font-semibold tabular-nums text-red-700 dark:text-red-400">
            {(netMetrics?.blockedConnections ?? 0) + blockedInboundTotal}
          </div>
        </div>
      </div>

      {/* Список приложений с переключателями блокировки входящих соединений */}
      <div className="divide-y divide-slate-200/80 dark:divide-slate-800 border-t border-slate-200/80 dark:border-slate-800">
        {visibleRules.length === 0 ? (
          <div className="py-5 text-center text-xs text-slate-500 dark:text-slate-400">
            Нет приложений, соответствующих выбранному фильтру.
          </div>
        ) : (
          visibleRules.map((rule) => {
            const liveRx = rule.blockInbound
              ? 0
              : Math.round(
                  rule.rxBytesPerSec *
                    (netMetrics ? Math.max(0.65, Math.min(1.45, netMetrics.rxBytesPerSec / 110_000)) : 1),
                );
            return (
              <div
                key={rule.id}
                className="py-3 first:pt-3.5 last:pb-0 flex flex-col md:flex-row md:items-center md:justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {rule.appName}
                    </span>
                    <span className="text-slate-400" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-slate-600 dark:text-slate-300">
                      {rule.processName}
                    </span>
                    <span className="text-slate-400" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {rule.portProtocol}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    <span className="font-mono truncate max-w-md">{rule.exePath}</span>
                    <span aria-hidden="true">·</span>
                    <span>
                      Входящая активность:{' '}
                      {rule.blockInbound ? (
                        <span className="text-red-700 dark:text-red-400 font-medium">
                          Заблокирована ({rule.activeInboundConnections} попыт.)
                        </span>
                      ) : (
                        <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                          {formatTrafficRate(liveRx)} ({rule.activeInboundConnections} соед.)
                        </span>
                      )}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-3 self-end md:self-center shrink-0">
                  <span
                    className={`inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap ${
                      rule.blockInbound
                        ? 'text-red-700 dark:text-red-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {rule.blockInbound ? (
                      <>
                        <ShieldBan className="w-3.5 h-3.5 shrink-0" />
                        <span>Входящие заблокированы</span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                        <span>Входящие разрешены</span>
                      </>
                    )}
                  </span>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={rule.blockInbound}
                    aria-label={`Блокировать входящие соединения для ${rule.appName}`}
                    onClick={() => onToggleFirewallRule(rule.id)}
                    className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
                      rule.blockInbound
                        ? 'bg-red-600 dark:bg-red-500'
                        : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-5 h-5 rounded-full bg-white transition-transform ${
                        rule.blockInbound ? 'translate-x-5' : 'translate-x-0'
                      }`}
                    />
                  </button>

                  {rule.custom && (
                    <button
                      type="button"
                      onClick={() => onRemoveFirewallRule(rule.id)}
                      aria-label={`Удалить правило сетевого экрана для ${rule.appName}`}
                      className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Добавление правила для пользовательского приложения */}
      <form
        className="pt-4 border-t border-slate-200/80 dark:border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (!newAppName.trim() || !newExePath.trim()) return;
          onAddFirewallRule(
            newAppName.trim(),
            newExePath.trim(),
            newPortProtocol.trim() || 'TCP Any',
          );
          setNewAppName('');
          setNewExePath('');
          setNewPortProtocol('TCP 443');
        }}
      >
        <input
          type="text"
          value={newAppName}
          onChange={(e) => setNewAppName(e.target.value)}
          placeholder="Приложение (например: Node.js Dev)"
          aria-label="Название приложения для сетевого экрана"
          className="md:col-span-3 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
        />
        <input
          type="text"
          value={newExePath}
          onChange={(e) => setNewExePath(e.target.value)}
          placeholder="Путь к .exe (например: C:\Program Files\nodejs\node.exe)"
          aria-label="Путь к исполняемому файлу"
          className="md:col-span-5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
        />
        <input
          type="text"
          value={newPortProtocol}
          onChange={(e) => setNewPortProtocol(e.target.value)}
          placeholder="Порт (TCP 3000)"
          aria-label="Порт и протокол"
          className="md:col-span-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
        />
        <button
          type="submit"
          className="md:col-span-2 px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <Plus className="w-3.5 h-3.5 shrink-0" />
          <span>Заблокировать</span>
        </button>
      </form>
    </section>
  );
}
