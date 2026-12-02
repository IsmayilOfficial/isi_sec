import {
  AlertTriangle,
  Check,
  MonitorDown,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AppSettings } from '../types/antivirus';

interface SystemTrayOverlayProps {
  isMinimized: boolean;
  trayMenuOpen: boolean;
  settings: AppSettings;
  dbVersion: string;
  quarantineCount: number;
  onRestoreWindow: () => void;
  onToggleTrayMenu: () => void;
  onCloseTrayMenu: () => void;
  onQuickScanFromTray: () => void;
  onToggleSetting: (key: keyof AppSettings) => void;
  onUpdateDatabases: () => void;
}

export function SystemTrayOverlay({
  isMinimized,
  trayMenuOpen,
  settings,
  dbVersion,
  quarantineCount,
  onRestoreWindow,
  onToggleTrayMenu,
  onCloseTrayMenu,
  onQuickScanFromTray,
  onToggleSetting,
  onUpdateDatabases,
}: SystemTrayOverlayProps) {
  const allProtected =
    settings.realtimeFsGuard &&
    settings.behavioralMonitor &&
    settings.ransomwareFolderShield;

  const statusText = !allProtected
    ? 'Требуется внимание'
    : settings.gamingDndMode
      ? 'Защищено · Не беспокоить'
      : 'Устройство защищено';

  const trayContextMenu = trayMenuOpen && (
    <div
      role="menu"
      aria-label="Контекстное меню системного трея исиSec"
      className="w-72 rounded-xl bg-white/95 dark:bg-[#1F242E]/95 backdrop-blur-xl border border-slate-200 dark:border-slate-700/80 shadow-xl py-2 text-xs text-slate-800 dark:text-slate-100 select-none"
    >
      <div className="px-3.5 py-2 border-b border-slate-200/80 dark:border-slate-700/70 space-y-0.5">
        <div className="font-semibold flex items-center gap-2">
          {allProtected ? (
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
          )}
          <span>исиSec · {statusText}</span>
        </div>
        <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
          Базы: {dbVersion} · Карантин: {quarantineCount}
        </div>
      </div>

      <div className="py-1">
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onCloseTrayMenu();
            onRestoreWindow();
          }}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center gap-2.5 font-medium"
        >
          <MonitorDown className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF]" />
          <span>Открыть окно исиSec</span>
        </button>

        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onCloseTrayMenu();
            onQuickScanFromTray();
          }}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center gap-2.5"
        >
          <ScanSearch className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
          <span>Быстрая проверка</span>
        </button>
      </div>

      <div className="border-t border-slate-200/80 dark:border-slate-700/70 py-1">
        <button
          type="button"
          role="menuitemcheckbox"
          aria-checked={settings.realtimeFsGuard}
          onClick={() => onToggleSetting('realtimeFsGuard')}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center justify-between gap-2"
        >
          <span>Файловый экран</span>
          {settings.realtimeFsGuard && (
            <Check className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF]" />
          )}
        </button>

        <button
          type="button"
          role="menuitemcheckbox"
          aria-checked={settings.behavioralMonitor}
          onClick={() => onToggleSetting('behavioralMonitor')}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center justify-between gap-2"
        >
          <span>Поведенческий монитор</span>
          {settings.behavioralMonitor && (
            <Check className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF]" />
          )}
        </button>

        <button
          type="button"
          role="menuitemcheckbox"
          aria-checked={settings.gamingDndMode}
          onClick={() => onToggleSetting('gamingDndMode')}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center justify-between gap-2"
        >
          <span>Режим «Не беспокоить»</span>
          {settings.gamingDndMode && (
            <Check className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF]" />
          )}
        </button>

        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onUpdateDatabases();
            onCloseTrayMenu();
          }}
          className="w-full px-3.5 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 flex items-center gap-2.5"
        >
          <RefreshCw className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
          <span>Обновить базы угроз</span>
        </button>
      </div>

      <div className="border-t border-slate-200/80 dark:border-slate-700/70 px-3.5 pt-2 pb-1 text-[11px] text-slate-500 dark:text-slate-400">
        Служба SYSTEM активна в фоне
      </div>
    </div>
  );

  if (!isMinimized) {
    return trayMenuOpen ? (
      <div className="fixed inset-0 z-50 no-print" onClick={onCloseTrayMenu}>
        <div
          className="fixed bottom-14 right-6"
          onClick={(e) => e.stopPropagation()}
        >
          {trayContextMenu}
        </div>
      </div>
    ) : null;
  }

  return (
    <div className="min-h-screen flex flex-col justify-between bg-[#E8EEF5] dark:bg-[#0D1016] text-slate-900 dark:text-slate-100 select-none no-print">
      {/* Имитация рабочего стола Windows 11 при сворачивании в область уведомлений */}
      <div className="flex-1 flex items-center justify-center p-6">
        <div className="max-w-md w-full rounded-2xl bg-white/90 dark:bg-[#1C2028]/90 backdrop-blur-md border border-slate-200/90 dark:border-slate-800 p-7 text-center space-y-4">
          <div className="w-12 h-12 mx-auto rounded-xl bg-[#0067C0]/10 dark:bg-[#4CC2FF]/15 text-[#0067C0] dark:text-[#4CC2FF] flex items-center justify-center">
            {allProtected ? (
              <ShieldCheck className="w-6 h-6" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-amber-600 dark:text-amber-400" />
            )}
          </div>
          <div className="space-y-1.5">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
              Окно исиSec свёрнуто в системный трей
            </h2>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Служба защиты Windows (NT AUTHORITY\SYSTEM) продолжает мониторинг в фоне. Нажмите на значок щита в области уведомлений справа внизу, чтобы открыть контекстное меню или развернуть окно.
            </p>
          </div>
          <div className="pt-1 flex flex-wrap items-center justify-center gap-2">
            <button
              type="button"
              onClick={onRestoreWindow}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white"
            >
              Развернуть исиSec
            </button>
            <button
              type="button"
              onClick={onToggleTrayMenu}
              className="px-4 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Меню трея
            </button>
          </div>
        </div>
      </div>

      {/* Панель задач Windows 11 и область уведомлений (System Tray) */}
      <div className="relative h-12 px-4 border-t border-slate-200/90 dark:border-slate-800 bg-white/85 dark:bg-[#171A21]/95 backdrop-blur-xl flex items-center justify-between">
        <div className="text-xs text-slate-500 dark:text-slate-400">
          Windows 11 · Область уведомлений
        </div>

        <div className="flex items-center gap-3">
          {trayMenuOpen && (
            <div className="absolute bottom-14 right-4 z-50">
              {trayContextMenu}
            </div>
          )}

          <button
            type="button"
            onClick={onToggleTrayMenu}
            onContextMenu={(e) => {
              e.preventDefault();
              onToggleTrayMenu();
            }}
            title={`исиSec — ${statusText}`}
            aria-label="Значок исиSec в системном трее"
            className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-800 transition-colors"
          >
            <span className="relative flex items-center justify-center w-5 h-5 rounded bg-[#0067C0] text-white">
              <ShieldCheck className="w-3.5 h-3.5" />
            </span>
            <span className="text-xs font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
              {statusText}
            </span>
          </button>

          <div className="text-right text-[11px] leading-tight text-slate-600 dark:text-slate-300 tabular-nums pl-2 border-l border-slate-200 dark:border-slate-800">
            <div>{new Date().toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })}</div>
            <div>{new Date().toLocaleDateString('ru-RU')}</div>
          </div>
        </div>
      </div>
    </div>
  );
}
