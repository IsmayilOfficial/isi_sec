import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FolderLock,
  Globe,
  Lock,
  Power,
  PowerOff,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import type {
  AppSettings,
  BehavioralEvent,
  NavSection,
  QuarantineItem,
  ScanHistoryEntry,
  SmartThresholdAlertPayload,
  SystemLogEvent,
  WebFilterLog,
} from '../types/antivirus';
import { computeNextScheduledRun } from '../utils/scheduleUtils';
import {
  DASHBOARD_TOUR_STEPS,
  DashboardTourGuide,
} from './DashboardTourGuide';
import { EventTimelineWidget } from './EventTimelineWidget';
import { GamingModeWidget } from './GamingModeWidget';
import { KnowledgeCenterWidget } from './KnowledgeCenterWidget';
import { NetworkActivityWidget } from './NetworkActivityWidget';
import { ResourceMonitorWidget } from './ResourceMonitorWidget';
import { SystemLogWidget } from './SystemLogWidget';
import { ThreatTrend30dWidget } from './ThreatTrend30dWidget';

interface DashboardViewProps {
  settings: AppSettings;
  onToggleSetting: (key: keyof AppSettings) => void;
  onToggleDeferScheduledScans: () => void;
  onNavigate: (section: NavSection) => void;
  onStartQuickScan: () => void;
  onUpdateDatabases: () => void;
  dbVersion: string;
  lastDbUpdate: string;
  isUpdatingDb: boolean;
  quarantineCount: number;
  quarantineItems: QuarantineItem[];
  behavioralEvents: BehavioralEvent[];
  webLogs: WebFilterLog[];
  webBlockedCount: number;
  scanHistory: ScanHistoryEntry[];
  systemEvents: SystemLogEvent[];
  onInspectQuarantine: (quarantineItemId?: string) => void;
  onSmartThresholdAlert?: (alert: SmartThresholdAlertPayload) => void;
}

function formatQuarantineFilesLabel(count: number): string {
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 === 1 && mod100 !== 11) return `${count} файл`;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${count} файла`;
  return `${count} файлов`;
}

export function DashboardView({
  settings,
  onToggleSetting,
  onToggleDeferScheduledScans,
  onNavigate,
  onStartQuickScan,
  onUpdateDatabases,
  dbVersion,
  lastDbUpdate,
  isUpdatingDb,
  quarantineCount,
  quarantineItems,
  behavioralEvents,
  webLogs,
  webBlockedCount,
  scanHistory,
  systemEvents,
  onInspectQuarantine,
  onSmartThresholdAlert,
}: DashboardViewProps) {
  const [tourStepIndex, setTourStepIndex] = useState<number | null>(null);
  const activeTourTargetId =
    tourStepIndex !== null ? DASHBOARD_TOUR_STEPS[tourStepIndex]?.targetId ?? null : null;

  useEffect(() => {
    if (!activeTourTargetId) return;
    const targetEl = document.getElementById(activeTourTargetId);
    if (targetEl) {
      targetEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, [activeTourTargetId]);

  const tourHighlightClass = (targetId: string) =>
    activeTourTargetId === targetId
      ? 'ring-2 ring-[#0067C0] dark:ring-[#4CC2FF] ring-offset-2 ring-offset-[#F3F6FA] dark:ring-offset-[#13161C] rounded-xl transition-shadow'
      : '';

  const allCoreActive =
    settings.realtimeFsGuard && settings.behavioralMonitor && settings.ransomwareFolderShield;

  const layers = [
    {
      key: 'realtimeFsGuard' as const,
      title: 'Файловый экран в реальном времени',
      description: 'Проверка новых и изменённых файлов блоками по 64 КиБ на уровне службы SYSTEM.',
      enabled: settings.realtimeFsGuard,
    },
    {
      key: 'behavioralMonitor' as const,
      title: 'Поведенческий монитор и откат',
      description: 'Перехват массового шифрования, удаления теневых копий и скрытого автозапуска.',
      enabled: settings.behavioralMonitor,
    },
    {
      key: 'ransomwareFolderShield' as const,
      title: 'Защита папок от вымогателей',
      description: 'Контроль доступа к документам, рабочему столу и архивам только доверенным ПО.',
      enabled: settings.ransomwareFolderShield,
    },
    {
      key: 'webExtensionShield' as const,
      title: 'Веб-фильтр для браузера',
      description: 'Локальная блокировка фишинговых страниц и вредоносных загрузок без телеметрии.',
      enabled: settings.webExtensionShield,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Главный баннер состояния защиты */}
      <section
        id="tour-hero"
        className={`dashboard-card-enter [animation-delay:0ms] rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6 ${tourHighlightClass('tour-hero')}`}
      >
        <div className="flex items-start gap-4">
          <div
            className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 ${
              allCoreActive
                ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-600 dark:text-emerald-400'
                : 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
            }`}
          >
            {allCoreActive ? (
              <ShieldCheck className="w-6 h-6" />
            ) : (
              <AlertTriangle className="w-6 h-6" />
            )}
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-50">
                {allCoreActive
                  ? 'Устройство под защитой исиSec'
                  : 'Часть модулей защиты отключена'}
              </h2>

              <button
                type="button"
                onClick={() => onNavigate('settings')}
                title={
                  settings.autostartEnabled
                    ? 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\isiSecDesktop · Нажмите для настройки'
                    : 'Автозапуск не зарегистрирован в реестре Windows · Нажмите для настройки'
                }
                aria-label={`Статус автозапуска в реестре Windows: ${
                  settings.autostartEnabled ? 'включён' : 'выключен'
                }`}
                className={`px-2.5 py-0.5 rounded-md text-xs font-medium border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                  settings.autostartEnabled
                    ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200/80 dark:border-emerald-800/70 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-100/70 dark:hover:bg-emerald-950/80'
                    : 'bg-amber-50 dark:bg-amber-950/40 border-amber-200/80 dark:border-amber-800/60 text-amber-700 dark:text-amber-300 hover:bg-amber-100/70 dark:hover:bg-amber-950/70'
                }`}
              >
                {settings.autostartEnabled ? (
                  <Power className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <PowerOff className="w-3.5 h-3.5 shrink-0" />
                )}
                <span>
                  {settings.autostartEnabled
                    ? 'Автозапуск в реестре: Вкл'
                    : 'Автозапуск в реестре: Выкл'}
                </span>
              </button>
            </div>
            <p className="text-sm text-slate-600 dark:text-slate-300 max-w-2xl">
              {allCoreActive
                ? 'Служба защиты активна, 4-слойный сканер Rust готов к работе. Данные не покидают компьютер без вашего согласия.'
                : 'Включите все базовые экраны ниже для полной защиты от шифровальщиков и вредоносных файлов.'}
            </p>
            <div className="pt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Версия баз: {dbVersion}</span>
              <span aria-hidden="true">·</span>
              <span>Обновлено: {lastDbUpdate}</span>
              <span aria-hidden="true">·</span>
              <span>В карантине: {quarantineCount}</span>
              <span aria-hidden="true">·</span>
              <span>
                Плановая проверка: {computeNextScheduledRun(settings.scanSchedule)}
              </span>
              <span aria-hidden="true">·</span>
              <span>
                Облачный хеш: {settings.cloudHashOptIn ? 'Включён (только SHA-256)' : 'Отключён'}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onUpdateDatabases}
            disabled={isUpdatingDb}
            className="px-4 py-2.5 rounded-lg text-sm font-medium border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#242934] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#2C3240] transition-colors flex items-center gap-2 whitespace-nowrap disabled:opacity-60"
          >
            <RefreshCw className={`w-4 h-4 ${isUpdatingDb ? 'animate-spin' : ''}`} />
            <span>{isUpdatingDb ? 'Проверка подписи...' : 'Обновить базы'}</span>
          </button>

          <button
            type="button"
            onClick={onStartQuickScan}
            className="px-4 py-2.5 rounded-lg text-sm font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] dark:hover:bg-[#1084DD] text-white transition-colors flex items-center gap-2 whitespace-nowrap"
          >
            <ScanSearch className="w-4 h-4" />
            <span>Быстрая проверка</span>
          </button>
        </div>
      </section>

      {/* Системные ресурсы (Rust-сервис) и сводка карантина */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-stretch">
        <div
          id="tour-monitor"
          className={`xl:col-span-2 dashboard-card-enter [animation-delay:45ms] ${tourHighlightClass('tour-monitor')}`}
        >
          <ResourceMonitorWidget
            settings={settings}
            isUpdatingDb={isUpdatingDb}
            behavioralEvents={behavioralEvents}
            onSmartThresholdAlert={onSmartThresholdAlert}
          />
        </div>

        <div
          id="tour-quarantine"
          className={`dashboard-card-enter [animation-delay:90ms] rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 flex flex-col justify-between gap-4 ${tourHighlightClass('tour-quarantine')}`}
        >
          <div className="space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-1">
                <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Карантин угроз
                </h3>
                <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                  {formatQuarantineFilesLabel(quarantineCount)}
                </div>
              </div>
              <div
                className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${
                  quarantineCount > 0
                    ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
                    : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-600 dark:text-emerald-400'
                }`}
              >
                <Lock className="w-5 h-5" />
              </div>
            </div>

            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              {quarantineCount > 0
                ? 'Изолированные объекты зашифрованы и не могут выполняться. Доступны облачная проверка SHA-256, восстановление и удаление.'
                : 'В хранилище нет изолированных объектов. Подозрительные файлы автоматически помещаются сюда при проверке.'}
            </p>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>AES-256-GCM</span>
              <span aria-hidden="true">·</span>
              <span>Ключ DPAPI SYSTEM</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onNavigate('quarantine')}
            className="w-full px-4 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#242934] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#2C3240] transition-colors flex items-center justify-between gap-2 whitespace-nowrap"
          >
            <span>Перейти к управлению карантином</span>
            <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          </button>
        </div>
      </section>

      {/* Игровой режим: подавление уведомлений и откладывание плановых сканирований */}
      <GamingModeWidget
        settings={settings}
        onToggleGamingDnd={() => onToggleSetting('gamingDndMode')}
        onToggleDeferScheduledScans={onToggleDeferScheduledScans}
        onNavigate={onNavigate}
        className={`dashboard-card-enter [animation-delay:135ms] ${tourHighlightClass('tour-quarantine')}`}
      />

      {/* Сетевая активность в реальном времени (привязка к Rust-сервису) */}
      <div
        id="tour-network-timeline"
        className={`space-y-6 ${tourHighlightClass('tour-network-timeline')}`}
      >
        <NetworkActivityWidget
          settings={settings}
          webBlockedCount={webBlockedCount}
          onNavigate={onNavigate}
          className="dashboard-card-enter [animation-delay:180ms]"
        />

        {/* Интерактивный график обнаружения угроз за последние 30 дней */}
        <ThreatTrend30dWidget
          quarantineItems={quarantineItems}
          behavioralEvents={behavioralEvents}
          webLogs={webLogs}
          scanHistory={scanHistory}
          onNavigate={onNavigate}
          className="dashboard-card-enter [animation-delay:200ms]"
        />

        {/* Хронология событий (последние 5 критических алертов) */}
        <EventTimelineWidget
          quarantineItems={quarantineItems}
          behavioralEvents={behavioralEvents}
          webLogs={webLogs}
          scanHistory={scanHistory}
          onInspectInQuarantine={onInspectQuarantine}
          onNavigate={onNavigate}
          className="dashboard-card-enter [animation-delay:225ms]"
        />
      </div>

      {/* Журнал системы в реальном времени (последние 5 критических событий с фильтрацией) */}
      <div id="tour-system-log" className={tourHighlightClass('tour-system-log')}>
        <SystemLogWidget
          events={systemEvents}
          onNavigate={onNavigate}
          className="dashboard-card-enter [animation-delay:245ms]"
        />
      </div>

      {/* 4 ключевых экрана защиты */}
      <section
        id="tour-shields"
        aria-labelledby="shields-heading"
        className={`space-y-3 p-1 -m-1 ${tourHighlightClass('tour-shields')}`}
      >
        <div className="flex items-center justify-between">
          <h3
            id="shields-heading"
            className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
          >
            Модули защиты в реальном времени
          </h3>
          <button
            type="button"
            onClick={() => onNavigate('realtime')}
            className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 whitespace-nowrap"
          >
            <span>Управление папками и откатом</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {layers.map((layer, idx) => {
            const staggerClasses = [
              '[animation-delay:260ms]',
              '[animation-delay:295ms]',
              '[animation-delay:330ms]',
              '[animation-delay:365ms]',
            ];
            return (
              <div
                key={layer.key}
                className={`dashboard-card-enter ${staggerClasses[idx] ?? '[animation-delay:260ms]'} rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 flex items-start justify-between gap-4`}
              >
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {layer.title}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {layer.description}
                </p>
                <div className="pt-1 flex items-center gap-1.5 text-xs font-medium">
                  {layer.enabled ? (
                    <span className="text-emerald-700 dark:text-emerald-400 flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Активен
                    </span>
                  ) : (
                    <span className="text-amber-700 dark:text-amber-400 flex items-center gap-1">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      Приостановлен
                    </span>
                  )}
                </div>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={layer.enabled}
                aria-label={layer.title}
                onClick={() => onToggleSetting(layer.key)}
                className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
                  layer.enabled
                    ? 'bg-[#0067C0] dark:bg-[#0078D4]'
                    : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`block w-5 h-5 rounded-full bg-white transition-transform ${
                    layer.enabled ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
            );
          })}
        </div>
      </section>

      {/* Быстрые переходы и последние проверки */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="dashboard-card-enter [animation-delay:400ms] rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-3">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Быстрые действия
          </h3>
          <div className="space-y-2">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-[#232833] text-sm text-slate-800 dark:text-slate-200 transition-colors"
            >
              <span className="flex items-center gap-2.5">
                <ScanSearch className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
                <span>Проверить файл (тест EICAR / свой файл)</span>
              </span>
              <ArrowRight className="w-4 h-4 text-slate-400" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('realtime')}
              className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-[#232833] text-sm text-slate-800 dark:text-slate-200 transition-colors"
            >
              <span className="flex items-center gap-2.5">
                <FolderLock className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
                <span>Защищённые папки и откат</span>
              </span>
              <ArrowRight className="w-4 h-4 text-slate-400" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('web')}
              className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-[#232833] text-sm text-slate-800 dark:text-slate-200 transition-colors"
            >
              <span className="flex items-center gap-2.5">
                <Globe className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF]" />
                <span>Проверить ссылку в веб-фильтре</span>
              </span>
              <ArrowRight className="w-4 h-4 text-slate-400" />
            </button>
          </div>
        </div>

        <div className="lg:col-span-2 dashboard-card-enter [animation-delay:440ms] rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Последние проверки системы
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline"
            >
              Все отчёты и PDF
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Дата</th>
                  <th className="py-2 pr-4 font-medium">Режим</th>
                  <th className="py-2 pr-4 font-medium text-right">Объектов</th>
                  <th className="py-2 pr-4 font-medium text-right">Угроз</th>
                  <th className="py-2 font-medium">Результат</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {scanHistory.slice(0, 4).map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                    <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300">
                      {entry.date}
                    </td>
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                      {entry.mode}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {entry.filesChecked.toLocaleString('ru-RU')}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {entry.threatsFound}
                    </td>
                    <td className="py-2.5">
                      <span
                        className={
                          entry.threatsFound > 0
                            ? 'text-amber-700 dark:text-amber-400 font-medium'
                            : 'text-emerald-700 dark:text-emerald-400 font-medium'
                        }
                      >
                        {entry.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Центр знаний: частые вопросы, быстрые переходы и запуск обучения */}
      <KnowledgeCenterWidget
        onNavigate={onNavigate}
        onStartTour={() => setTourStepIndex(0)}
        isTourActive={tourStepIndex !== null}
        className="dashboard-card-enter [animation-delay:480ms]"
      />

      {tourStepIndex !== null && (
        <DashboardTourGuide
          stepIndex={tourStepIndex}
          onChangeStep={(next) => setTourStepIndex(next)}
          onClose={() => setTourStepIndex(null)}
          onNavigate={onNavigate}
        />
      )}
    </div>
  );
}
