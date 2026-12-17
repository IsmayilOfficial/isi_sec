import {
  Activity,
  Code2,
  FileBarChart2,
  Globe,
  HardDriveDownload,
  Lock,
  Moon,
  PanelBottomClose,
  ScanSearch,
  Settings,
  Shield,
  Sun,
} from 'lucide-react';
import type { AppTheme, NavSection, ThemeMode } from '../types/antivirus';

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  theme: AppTheme;
  themeMode?: ThemeMode;
  onToggleTheme: () => void;
  gamingDnd: boolean;
  onToggleDnd: () => void;
  quarantineCount: number;
  onMinimizeToTray: () => void;
  onOpenTrayMenu: () => void;
  isDemoMode?: boolean;
}

const NAV_ITEMS: { id: NavSection; label: string; icon: typeof Shield }[] = [
  { id: 'overview', label: 'Обзор защиты', icon: Shield },
  { id: 'scanner', label: 'Сканирование', icon: ScanSearch },
  { id: 'realtime', label: 'Монитор и папки', icon: Activity },
  { id: 'quarantine', label: 'Карантин', icon: Lock },
  { id: 'web', label: 'Защита в вебе', icon: Globe },
  { id: 'reports', label: 'Отчёты и PDF', icon: FileBarChart2 },
  { id: 'settings', label: 'Настройки', icon: Settings },
  { id: 'architecture', label: 'Проект и код', icon: Code2 },
];

export function Sidebar({
  activeSection,
  onSelectSection,
  theme,
  themeMode = 'manual',
  onToggleTheme,
  gamingDnd,
  onToggleDnd,
  quarantineCount,
  onMinimizeToTray,
  onOpenTrayMenu,
  isDemoMode = false,
}: SidebarProps) {
  return (
    <aside className="w-64 shrink-0 border-r border-slate-200/90 dark:border-slate-800 bg-[#F8FAFC]/90 dark:bg-[#171A21] flex flex-col justify-between select-none">
      <div>
        <div className="px-5 py-5 flex items-center justify-between gap-2 border-b border-slate-200/80 dark:border-slate-800/80">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-[#0067C0] dark:bg-[#0078D4] flex items-center justify-center text-white shrink-0">
              <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" aria-hidden="true">
                <path
                  d="M12 2.5L4.5 5.6V11.8C4.5 16.4 7.7 20.6 12 21.8C16.3 21.6 19.5 16.4 19.5 11.8V5.6L12 2.5Z"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinejoin="round"
                />
                <path
                  d="M9 12.2L11.2 14.4L15.4 9.8"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </div>
            <span className="font-display text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap">
              исиSec
            </span>
          </div>
          {isDemoMode && (
            <span className="px-2 py-0.5 rounded border border-amber-400/70 bg-amber-100/80 dark:bg-amber-950/60 dark:border-amber-700/80 text-[10px] font-mono font-semibold text-amber-800 dark:text-amber-200 shrink-0">
              DEMO
            </span>
          )}
        </div>

        <nav className="p-3 space-y-1" aria-label="Разделы защиты">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0067C0] ${
                  isActive
                    ? 'bg-white dark:bg-[#232833] text-[#0067C0] dark:text-[#4CC2FF] shadow-xs border border-slate-200/80 dark:border-slate-700/80'
                    : 'text-slate-700 dark:text-slate-300 hover:bg-slate-200/50 dark:hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'quarantine' && quarantineCount > 0 && (
                  <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {quarantineCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-3 border-t border-slate-200/80 dark:border-slate-800/80 space-y-2">
        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={onMinimizeToTray}
            className="px-2.5 py-2 rounded-lg text-xs font-medium bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap"
          >
            <PanelBottomClose className="w-3.5 h-3.5 shrink-0" />
            <span>В трей</span>
          </button>
          <button
            type="button"
            onClick={onOpenTrayMenu}
            className="px-2.5 py-2 rounded-lg text-xs font-medium bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            Меню трея
          </button>
        </div>

        <button
          type="button"
          onClick={onToggleDnd}
          className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-colors border whitespace-nowrap ${
            gamingDnd
              ? 'bg-[#0067C0]/10 dark:bg-[#4CC2FF]/15 text-[#0067C0] dark:text-[#4CC2FF] border-[#0067C0]/30'
              : 'bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800'
          }`}
        >
          <span className="flex items-center gap-2">
            <HardDriveDownload className="w-3.5 h-3.5 shrink-0" />
            <span>Игровой режим</span>
          </span>
          <span className="font-mono tabular-nums">{gamingDnd ? 'Вкл' : 'Выкл'}</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
        >
          <span className="flex items-center gap-2">
            {theme === 'light' ? (
              <Moon className="w-3.5 h-3.5 shrink-0" />
            ) : (
              <Sun className="w-3.5 h-3.5 shrink-0" />
            )}
            <span>{theme === 'light' ? 'Тёмная тема' : 'Светлая тема'}</span>
          </span>
          <span className="text-slate-500 dark:text-slate-400">
            {themeMode === 'schedule' ? 'Авто' : 'Win 11'}
          </span>
        </button>
      </div>
    </aside>
  );
}
