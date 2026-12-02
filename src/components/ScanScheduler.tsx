import { CalendarClock, Clock, Play, RotateCcw } from 'lucide-react';
import { DEFAULT_SCAN_SCHEDULE } from '../data/initialState';
import type {
  ScanScheduleConfig,
  ScheduleFrequency,
  ScheduledScanType,
  WeekdayCode,
} from '../types/antivirus';
import { computeNextScheduledRun, WEEKDAYS_ORDERED } from '../utils/scheduleUtils';

interface ScanSchedulerProps {
  schedule: ScanScheduleConfig;
  gamingDndMode: boolean;
  onChangeSchedule: (next: ScanScheduleConfig) => void;
  onRunScheduledNow: () => void;
}

export function ScanScheduler({
  schedule,
  gamingDndMode,
  onChangeSchedule,
  onRunScheduledNow,
}: ScanSchedulerProps) {
  const nextRunText = computeNextScheduledRun(schedule);

  const updateField = <K extends keyof ScanScheduleConfig>(
    key: K,
    value: ScanScheduleConfig[K],
  ) => {
    onChangeSchedule({ ...schedule, [key]: value });
  };

  const toggleWeekday = (code: WeekdayCode) => {
    const exists = schedule.weekdays.includes(code);
    if (exists) {
      if (schedule.weekdays.length <= 1) return;
      updateField(
        'weekdays',
        schedule.weekdays.filter((d) => d !== code),
      );
    } else {
      updateField('weekdays', [...schedule.weekdays, code]);
    }
  };

  return (
    <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <CalendarClock className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Планировщик регулярных сканирований
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>Следующий запуск: {nextRunText}</span>
            <span aria-hidden="true">·</span>
            <span>Последний: {schedule.lastRunAt || 'не выполнялся'}</span>
            {schedule.enabled && schedule.deferDuringGamingDnd && gamingDndMode && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-amber-700 dark:text-amber-400">
                  Отложено (режим «Не беспокоить»)
                </span>
              </>
            )}
          </div>
        </div>

        <button
          type="button"
          role="switch"
          aria-checked={schedule.enabled}
          aria-label="Включить планировщик сканирований"
          onClick={() => updateField('enabled', !schedule.enabled)}
          className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
            schedule.enabled
              ? 'bg-[#0067C0] dark:bg-[#0078D4]'
              : 'bg-slate-300 dark:bg-slate-700'
          }`}
        >
          <span
            className={`block w-5 h-5 rounded-full bg-white transition-transform ${
              schedule.enabled ? 'translate-x-5' : 'translate-x-0'
            }`}
          />
        </button>
      </div>

      <div
        className={`space-y-5 pt-4 border-t border-slate-200/80 dark:border-slate-800 ${
          !schedule.enabled ? 'opacity-60' : ''
        }`}
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* Периодичность */}
          <div className="space-y-2">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Периодичность
            </label>
            <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14171D]">
              {(
                [
                  { id: 'daily', label: 'Ежедневно' },
                  { id: 'weekly', label: 'Еженедельно' },
                ] as { id: ScheduleFrequency; label: string }[]
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => updateField('frequency', item.id)}
                  className={`py-1.5 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                    schedule.frequency === item.id
                      ? 'bg-white dark:bg-[#232833] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          {/* Время запуска */}
          <div className="space-y-2">
            <label
              htmlFor="schedule-time-input"
              className="text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Время запуска
            </label>
            <div className="relative">
              <Clock className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="schedule-time-input"
                type="time"
                value={schedule.time}
                onChange={(e) => updateField('time', e.target.value)}
                className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {/* Тип проверки */}
          <div className="space-y-2">
            <label
              htmlFor="schedule-mode-select"
              className="text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Глубина сканирования
            </label>
            <select
              id="schedule-mode-select"
              value={schedule.scanMode}
              onChange={(e) =>
                updateField('scanMode', e.target.value as ScheduledScanType)
              }
              className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="quick">Быстрое (Загрузки, Автозапуск, Рабочий стол)</option>
              <option value="full">Полное сканирование всех томов</option>
              <option value="custom">Выборочная папка</option>
            </select>
          </div>
        </div>

        {/* Дни недели для еженедельного режима */}
        {schedule.frequency === 'weekly' && (
          <div className="space-y-2">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300 block">
              Дни недели для запуска
            </span>
            <div className="flex flex-wrap gap-1.5">
              {WEEKDAYS_ORDERED.map((day) => {
                const selected = schedule.weekdays.includes(day.code);
                return (
                  <button
                    key={day.code}
                    type="button"
                    title={day.full}
                    onClick={() => toggleWeekday(day.code)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap ${
                      selected
                        ? 'bg-[#0067C0] border-[#0067C0] text-white'
                        : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {day.short}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Путь для выборочного режима */}
        {schedule.scanMode === 'custom' && (
          <div className="space-y-1.5">
            <label
              htmlFor="schedule-custom-path"
              className="text-xs font-medium text-slate-700 dark:text-slate-300 block"
            >
              Каталог для регулярной проверки
            </label>
            <input
              id="schedule-custom-path"
              type="text"
              value={schedule.customPath}
              onChange={(e) => updateField('customPath', e.target.value)}
              placeholder="D:\Проекты\Загрузки"
              className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
          </div>
        )}

        {/* Условия выполнения и лимит ЦП */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 border-t border-slate-200/80 dark:border-slate-800">
          <label className="flex items-start justify-between gap-3 cursor-pointer">
            <span className="text-xs text-slate-700 dark:text-slate-300">
              Откладывать в игровом режиме «Не беспокоить»
            </span>
            <input
              type="checkbox"
              checked={schedule.deferDuringGamingDnd}
              onChange={(e) => updateField('deferDuringGamingDnd', e.target.checked)}
              className="mt-0.5 w-4 h-4 accent-[#0067C0]"
            />
          </label>

          <label className="flex items-start justify-between gap-3 cursor-pointer">
            <span className="text-xs text-slate-700 dark:text-slate-300">
              Только при питании ноутбука от электросети
            </span>
            <input
              type="checkbox"
              checked={schedule.onlyOnAcPower}
              onChange={(e) => updateField('onlyOnAcPower', e.target.checked)}
              className="mt-0.5 w-4 h-4 accent-[#0067C0]"
            />
          </label>

          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-700 dark:text-slate-300">
              Лимит ЦП в фоне:
            </span>
            <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-100 dark:bg-[#14171D]">
              {([10, 15] as const).map((cap) => (
                <button
                  key={cap}
                  type="button"
                  onClick={() => updateField('cpuCapPercent', cap)}
                  className={`px-2.5 py-1 rounded-md text-xs font-mono tabular-nums transition-colors ${
                    schedule.cpuCapPercent === cap
                      ? 'bg-white dark:bg-[#232833] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {cap}%
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200/80 dark:border-slate-800">
          <button
            type="button"
            onClick={() => onChangeSchedule({ ...DEFAULT_SCAN_SCHEDULE, lastRunAt: schedule.lastRunAt })}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5 whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Сбросить расписание</span>
          </button>

          <button
            type="button"
            onClick={onRunScheduledNow}
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Выполнить по расписанию сейчас</span>
          </button>
        </div>
      </div>
    </section>
  );
}
