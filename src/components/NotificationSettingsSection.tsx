import { useState } from 'react';
import { Bell, Info, Monitor, ShieldAlert, Volume2 } from 'lucide-react';
import type { AppSettings } from '../types/antivirus';
import { playAlertSound } from '../utils/soundAlerts';

interface NotificationSettingsSectionProps {
  settings: AppSettings;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onTestInfoNotification?: () => void;
  onTestTrayNotification?: () => void;
}

interface SwitchControlProps {
  checked: boolean;
  label: string;
  onToggle: () => void;
  tone?: 'primary' | 'danger';
}

function SwitchControl({ checked, label, onToggle, tone = 'primary' }: SwitchControlProps) {
  const activeBg =
    tone === 'danger' ? 'bg-red-600 dark:bg-red-500' : 'bg-[#0067C0] dark:bg-[#0078D4]';

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onToggle}
      className={`w-11 h-6 rounded-full transition-colors p-0.5 shrink-0 ${
        checked ? activeBg : 'bg-slate-300 dark:bg-slate-700'
      }`}
    >
      <span
        className={`block w-5 h-5 rounded-full bg-white transition-transform ${
          checked ? 'translate-x-5' : 'translate-x-0'
        }`}
      />
    </button>
  );
}

export function NotificationSettingsSection({
  settings,
  onUpdateSettings,
  onTestInfoNotification,
  onTestTrayNotification,
}: NotificationSettingsSectionProps) {
  const [soundTestStatus, setSoundTestStatus] = useState<string | null>(null);
  const [infoTestFeedback, setInfoTestFeedback] = useState<string | null>(null);
  const [trayTestFeedback, setTrayTestFeedback] = useState<string | null>(null);

  return (
    <section
      aria-labelledby="notifications-settings-heading"
      className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Bell className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <h3
              id="notifications-settings-heading"
              className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
            >
              Уведомления
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Раздельная настройка критических звуковых оповещений об угрозах, обычных информационных сообщений и показа уведомлений в системном трее Windows.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
          <span>
            Критич. звук:{' '}
            <strong className="font-medium text-slate-900 dark:text-slate-100">
              {settings.soundAlertsEnabled ? 'Вкл' : 'Выкл'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Обычные:{' '}
            <strong className="font-medium text-slate-900 dark:text-slate-100">
              {settings.notificationsEnabled ? 'Вкл' : 'Выкл'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Трей Windows:{' '}
            <strong className="font-medium text-slate-900 dark:text-slate-100">
              {settings.trayNotificationsEnabled ? 'Вкл' : 'Выкл'}
            </strong>
          </span>
        </div>
      </div>

      {/* 1. Критические оповещения (звуковые сигналы) */}
      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Критические оповещения (звуковые сигналы)
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {soundTestStatus && (
              <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {soundTestStatus}
              </span>
            )}
            <button
              type="button"
              onClick={async () => {
                const res = await playAlertSound('test_critical', settings);
                setSoundTestStatus(
                  res.via === 'win32-MessageBeep'
                    ? 'Воспроизведено через Win32 MessageBeep'
                    : 'Критический звуковой сигнал воспроизведён',
                );
              }}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Volume2 className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0" />
              <span>Проверить критический сигнал</span>
            </button>
          </div>
        </div>

        <div className="divide-y divide-slate-200/70 dark:divide-slate-800/80">
          <div className="py-2.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Звуковые сигналы при обнаружении угроз
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Проигрывает системный звуковой сигнал Windows (MessageBeep / WAV) при изоляции вредоносного файла, атаке шифровальщика или критическом изменении службы.
              </div>
            </div>
            <SwitchControl
              checked={settings.soundAlertsEnabled}
              label="Включить звуковые сигналы при критических оповещениях"
              tone="danger"
              onToggle={() =>
                onUpdateSettings({ soundAlertsEnabled: !settings.soundAlertsEnabled })
              }
            />
          </div>

          <div className="py-2.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Текстовые предупреждения о критических событиях
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Немедленно выводит предупреждение о блокировке процесса или помещении объекта в карантин, даже если обычные информационные сообщения отключены.
              </div>
            </div>
            <SwitchControl
              checked={settings.criticalAlertsEnabled}
              label="Включить критические визуальные предупреждения"
              tone="danger"
              onToggle={() =>
                onUpdateSettings({ criticalAlertsEnabled: !settings.criticalAlertsEnabled })
              }
            />
          </div>

          <div className="py-2.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Игнорировать игровой режим «Не беспокоить» для критических угроз
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {settings.gamingDndMode
                  ? 'Сейчас активен режим «Не беспокоить»: при включении этого параметра критический звуковой сигнал всё равно сработает.'
                  : 'Подаёт звуковой сигнал и критическое предупреждение поверх полноэкранных приложений и игр.'}
              </div>
            </div>
            <SwitchControl
              checked={settings.criticalAlertsBypassDnd}
              label="Оповещать о критических угрозах поверх режима Не беспокоить"
              onToggle={() =>
                onUpdateSettings({ criticalAlertsBypassDnd: !settings.criticalAlertsBypassDnd })
              }
            />
          </div>
        </div>
      </div>

      {/* 2. Обычные уведомления (информационные сообщения) */}
      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-2">
            <Info className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Обычные уведомления (информационные сообщения)
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {infoTestFeedback && (
              <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {infoTestFeedback}
              </span>
            )}
            <button
              type="button"
              onClick={() => {
                if (!settings.notificationsEnabled) {
                  setInfoTestFeedback('Включите обычные уведомления для показа сообщения');
                  return;
                }
                onTestInfoNotification?.();
                setInfoTestFeedback('Информационное сообщение отправлено');
              }}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Bell className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <span>Проверить сообщение</span>
            </button>
          </div>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Показывать информационные сообщения о работе защиты
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Уведомления о загрузке обновлений баз SHA-256/YARA, завершении плановых проверок, изменениях правил сетевого экрана и автоочистке карантина.
            </div>
          </div>
          <SwitchControl
            checked={settings.notificationsEnabled}
            label="Включить обычные информационные уведомления"
            onToggle={() => {
              setInfoTestFeedback(null);
              onUpdateSettings({ notificationsEnabled: !settings.notificationsEnabled });
            }}
          />
        </div>
      </div>

      {/* 3. Показ в системном трее Windows */}
      <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-2">
            <Monitor className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Показ в системном трее Windows
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {trayTestFeedback && (
              <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {trayTestFeedback}
              </span>
            )}
            <button
              type="button"
              onClick={() => {
                if (!settings.trayNotificationsEnabled) {
                  setTrayTestFeedback('Показ уведомлений в трее отключён');
                  return;
                }
                onTestTrayNotification?.();
                setTrayTestFeedback('Уведомление показано в области трея');
              }}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#242934] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Monitor className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <span>Проверить в трее</span>
            </button>
          </div>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Отображать всплывающие уведомления в области трея Windows
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Выводит компактные оповещения рядом со значком исиSec на панели задач Windows, включая фоновый режим при свёрнутом окне.
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              Сворачивание при закрытии: {settings.minimizeToTray ? 'включено' : 'отключено'}
              <span className="mx-1.5" aria-hidden="true">
                ·
              </span>
              Режим «Не беспокоить»: {settings.gamingDndMode ? 'активен' : 'выключен'}
            </div>
          </div>
          <SwitchControl
            checked={settings.trayNotificationsEnabled}
            label="Включить показ уведомлений в системном трее Windows"
            onToggle={() => {
              setTrayTestFeedback(null);
              onUpdateSettings({
                trayNotificationsEnabled: !settings.trayNotificationsEnabled,
              });
            }}
          />
        </div>
      </div>
    </section>
  );
}
