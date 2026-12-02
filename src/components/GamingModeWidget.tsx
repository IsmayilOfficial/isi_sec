import { ArrowRight, BellOff, BellRing, Clock, Gamepad2, PauseCircle } from 'lucide-react';
import type { AppSettings, NavSection } from '../types/antivirus';
import { computeNextScheduledRun } from '../utils/scheduleUtils';

interface GamingModeWidgetProps {
  settings: AppSettings;
  onToggleGamingDnd: () => void;
  onToggleDeferScheduledScans: () => void;
  onNavigate: (section: NavSection) => void;
  className?: string;
}

export function GamingModeWidget({
  settings,
  onToggleGamingDnd,
  onToggleDeferScheduledScans,
  onNavigate,
  className = '',
}: GamingModeWidgetProps) {
  const gamingActive = settings.gamingDndMode;
  const deferEnabled = settings.scanSchedule.deferDuringGamingDnd;
  const scansCurrentlyDeferred =
    gamingActive && deferEnabled && settings.scanSchedule.enabled;
  const nextRunText = computeNextScheduledRun(settings.scanSchedule);

  return (
    <section
      aria-labelledby="gaming-mode-heading"
      className={`rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-5 space-y-4 ${className}`}
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <div
            className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 transition-colors ${
              gamingActive
                ? 'bg-[#0067C0]/12 dark:bg-[#4CC2FF]/15 text-[#0067C0] dark:text-[#4CC2FF]'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
            }`}
          >
            <Gamepad2 className="w-5 h-5" />
          </div>

          <div className="space-y-0.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3
                id="gaming-mode-heading"
                className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100"
              >
                Игровой режим
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400">·</span>
              <span
                className={`text-xs font-medium ${
                  gamingActive
                    ? 'text-[#0067C0] dark:text-[#4CC2FF]'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {gamingActive ? 'Активен' : 'Выключен'}
              </span>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {gamingActive
                ? 'Некритичные уведомления и звуковые оповещения подавляются для максимального FPS и отсутствия отвлечений.'
                : 'Включите для подавления всплывающих уведомлений и переноса фоновых проверок на время игр.'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0 self-start sm:self-center">
          <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
            {gamingActive ? 'Подавление включено' : 'Включить режим'}
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={gamingActive}
            aria-label="Переключить Игровой режим (подавление уведомлений)"
            onClick={onToggleGamingDnd}
            className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
              gamingActive
                ? 'bg-[#0067C0] dark:bg-[#0078D4]'
                : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`block w-5 h-5 rounded-full bg-white transition-transform ${
                gamingActive ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>
      </div>

      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4 md:gap-6">
        {/* Подавление уведомлений и звуков */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            {gamingActive ? (
              <BellOff className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0 mt-0.5" />
            ) : (
              <BellRing className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
            )}
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                Подавление уведомлений и звуков
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {gamingActive
                  ? 'Показываются только критические угрозы безопасности'
                  : 'Все системные уведомления и звуковые сигналы разрешены'}
              </div>
            </div>
          </div>
        </div>

        {/* Откладывание плановых сканирований */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            {scansCurrentlyDeferred ? (
              <PauseCircle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            ) : (
              <Clock className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
            )}
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                Откладывать плановые сканирования
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {scansCurrentlyDeferred
                  ? `Отложено на время игры · база по расписанию: ${nextRunText}`
                  : settings.scanSchedule.enabled
                    ? `Следующая проверка: ${nextRunText}`
                    : 'Плановое сканирование отключено в настройках'}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              role="switch"
              aria-checked={deferEnabled}
              aria-label="Откладывать плановые сканирования в игровом режиме"
              onClick={onToggleDeferScheduledScans}
              className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
                deferEnabled
                  ? 'bg-[#0067C0] dark:bg-[#0078D4]'
                  : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <span
                className={`block w-5 h-5 rounded-full bg-white transition-transform ${
                  deferEnabled ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
          </div>
        </div>
      </div>

      <div className="pt-2 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
        <span>
          Квота фона при сканировании: &le; {settings.scanSchedule.cpuCapPercent}% ЦП
          {settings.scanSchedule.onlyOnAcPower ? ' · Только от сети' : ''}
        </span>
        <button
          type="button"
          onClick={() => onNavigate('settings')}
          className="font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline flex items-center gap-1 whitespace-nowrap shrink-0"
        >
          <span>Настройки расписания</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </section>
  );
}
