import { useState } from 'react';
import {
  Activity,
  FolderLock,
  Plus,
  RotateCcw,
  ShieldAlert,
  Trash2,
  UserCheck,
} from 'lucide-react';
import type {
  BehavioralEvent,
  ProtectedFolder,
  TrustedApp,
} from '../types/antivirus';

interface RealtimeShieldViewProps {
  fsGuardEnabled: boolean;
  behavioralEnabled: boolean;
  ransomwareShieldEnabled: boolean;
  protectedFolders: ProtectedFolder[];
  trustedApps: TrustedApp[];
  behavioralEvents: BehavioralEvent[];
  onToggleFolder: (id: string) => void;
  onAddFolder: (path: string, label: string) => void;
  onRemoveFolder: (id: string) => void;
  onAddTrustedApp: (name: string, exePath: string) => void;
  onRemoveTrustedApp: (id: string) => void;
  onSimulateRansomwareRollback: () => void;
}

export function RealtimeShieldView({
  fsGuardEnabled,
  behavioralEnabled,
  ransomwareShieldEnabled,
  protectedFolders,
  trustedApps,
  behavioralEvents,
  onToggleFolder,
  onAddFolder,
  onRemoveFolder,
  onAddTrustedApp,
  onRemoveTrustedApp,
  onSimulateRansomwareRollback,
}: RealtimeShieldViewProps) {
  const [newFolderPath, setNewFolderPath] = useState('');
  const [newAppName, setNewAppName] = useState('');
  const [newAppPath, setNewAppPath] = useState('');

  return (
    <div className="space-y-6">
      {/* Поведенческий монитор и откат */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Activity className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Наблюдатель ФС и поведенческий монитор
              </h2>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Перехватывает массовое высокоэнтропийное шифрование файлов, попытки удаления теневых копий (vssadmin) и скрытую запись в автозапуск, выполняя откат из теневых снимков.
            </p>
            <div className="text-xs text-slate-500 dark:text-slate-400 flex flex-wrap gap-2 pt-1">
              <span>Наблюдатель ФС: {fsGuardEnabled ? 'Активен' : 'Отключён'}</span>
              <span aria-hidden="true">·</span>
              <span>Поведенческий анализ: {behavioralEnabled ? 'Активен' : 'Отключён'}</span>
              <span aria-hidden="true">·</span>
              <span>Защита папок: {ransomwareShieldEnabled ? 'Активна' : 'Отключена'}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={onSimulateRansomwareRollback}
            className="px-4 py-2.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-4 h-4" />
            <span>Тест: перехват шифровальщика и откат</span>
          </button>
        </div>

        <div className="overflow-x-auto border-t border-slate-200/80 dark:border-slate-800 pt-3">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">Время</th>
                <th className="py-2 pr-4 font-medium">Процесс</th>
                <th className="py-2 pr-4 font-medium">Обнаруженная активность</th>
                <th className="py-2 pr-4 font-medium text-right">Откат файлов</th>
                <th className="py-2 font-medium">Действие</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {behavioralEvents.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                  <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300">
                    {ev.timestamp}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-900 dark:text-slate-100">
                    {ev.processName} (PID {ev.pid})
                  </td>
                  <td className="py-2.5 pr-4 text-slate-700 dark:text-slate-300">{ev.action}</td>
                  <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {ev.rollbackCount}
                  </td>
                  <td className="py-2.5">
                    <span className="text-emerald-700 dark:text-emerald-400 font-medium inline-flex items-center gap-1">
                      <ShieldAlert className="w-3.5 h-3.5" />
                      Заблокирован
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Защищённые папки и доверенные программы */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FolderLock className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Защищённые папки от шифровальщиков
            </h3>
          </div>

          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!newFolderPath.trim()) return;
              const clean = newFolderPath.trim();
              const label = clean.split('\\').filter(Boolean).pop() || clean;
              onAddFolder(clean, label);
              setNewFolderPath('');
            }}
          >
            <input
              type="text"
              value={newFolderPath}
              onChange={(e) => setNewFolderPath(e.target.value)}
              placeholder="C:\Users\Пользователь\OneDrive"
              className="flex-1 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Добавить</span>
            </button>
          </form>

          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {protectedFolders.map((folder) => (
              <div key={folder.id} className="py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    {folder.label}
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                    {folder.path}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={folder.enabled}
                    onClick={() => onToggleFolder(folder.id)}
                    className={`w-10 h-5 rounded-full p-0.5 transition-colors ${
                      folder.enabled
                        ? 'bg-[#0067C0] dark:bg-[#0078D4]'
                        : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-white transition-transform ${
                        folder.enabled ? 'translate-x-5' : 'translate-x-0'
                      }`}
                    />
                  </button>
                  <button
                    type="button"
                    aria-label={`Удалить папку ${folder.label}`}
                    onClick={() => onRemoveFolder(folder.id)}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <UserCheck className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Доверенные программы
            </h3>
          </div>

          <form
            className="grid grid-cols-1 sm:grid-cols-5 gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!newAppName.trim() || !newAppPath.trim()) return;
              onAddTrustedApp(newAppName.trim(), newAppPath.trim());
              setNewAppName('');
              setNewAppPath('');
            }}
          >
            <input
              type="text"
              value={newAppName}
              onChange={(e) => setNewAppName(e.target.value)}
              placeholder="Название ПО"
              className="sm:col-span-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newAppPath}
              onChange={(e) => setNewAppPath(e.target.value)}
              placeholder="C:\Program Files\App\app.exe"
              className="sm:col-span-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="px-3 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center justify-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>ОК</span>
            </button>
          </form>

          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {trustedApps.map((app) => (
              <div key={app.id} className="py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    {app.name}
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                    {app.exePath} · SHA: {app.sha256Prefix}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={`Удалить доверенную программу ${app.name}`}
                  onClick={() => onRemoveTrustedApp(app.id)}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 dark:hover:text-red-400 shrink-0"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
