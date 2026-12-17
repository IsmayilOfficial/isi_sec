import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  Eye,
  FolderLock,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldOff,
  Trash2,
  UserCheck,
} from 'lucide-react';
import type {
  BehavioralEvent,
  ProtectedFolder,
  TrustedApp,
} from '../types/antivirus';
import type { RealtimeDetectionAlert } from '../utils/realtimeService';

interface RealtimeShieldViewProps {
  fsGuardEnabled: boolean;
  behavioralEnabled: boolean;
  ransomwareShieldEnabled: boolean;
  protectedFolders: ProtectedFolder[];
  trustedApps: TrustedApp[];
  behavioralEvents: BehavioralEvent[];
  isDemoMode: boolean;
  realtimeServiceStatus: 'loading' | 'connected' | 'unavailable' | 'error';
  realtimeServiceError: string | null;
  watchedRoots: string[];
  realtimeAlerts: RealtimeDetectionAlert[];
  busyAlertId: string | null;
  onQuarantineRealtimeAlert: (alert: RealtimeDetectionAlert) => void;
  onDismissRealtimeAlert: (alert: RealtimeDetectionAlert) => void;
  onExcludeRealtimeAlert: (alert: RealtimeDetectionAlert) => void;
  onRefreshRealtimeAlerts: () => void;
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
  isDemoMode,
  realtimeServiceStatus,
  realtimeServiceError,
  watchedRoots,
  realtimeAlerts,
  busyAlertId,
  onQuarantineRealtimeAlert,
  onDismissRealtimeAlert,
  onExcludeRealtimeAlert,
  onRefreshRealtimeAlerts,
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

  const pendingAlerts = realtimeAlerts.filter((a) => a.status === 'pending');

  return (
    <div className="space-y-6">
      {/* Реальный наблюдатель папок (Downloads, Desktop, Temp, Startup) */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <Eye className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Файловый экран реального времени (isiSecService)
              </h2>
              {isDemoMode ? (
                <span className="px-2 py-0.5 rounded border border-amber-400/80 bg-amber-100/90 dark:bg-amber-950/60 dark:border-amber-700/80 text-[11px] font-mono font-semibold text-amber-800 dark:text-amber-200">
                  DEMO
                </span>
              ) : (
                <span
                  className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                    fsGuardEnabled && realtimeServiceStatus === 'connected'
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/20'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/20'
                  }`}
                >
                  {realtimeServiceStatus !== 'connected'
                    ? 'Служба недоступна'
                    : fsGuardEnabled
                      ? 'Наблюдение активно'
                      : 'Наблюдение приостановлено'}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Непрерывно отслеживает создание и изменение файлов в папках Загрузки, Рабочий стол, Temp и Автозагрузка. Обнаруженные файлы не удаляются автоматически — выводится уведомление с предложением поместить угрозу в обратимый карантин.
            </p>
          </div>

          <button
            type="button"
            onClick={onRefreshRealtimeAlerts}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-[#222732] text-slate-700 dark:text-slate-200 flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Обновить статус</span>
          </button>
        </div>

        {(isDemoMode || realtimeServiceStatus === 'unavailable' || realtimeServiceStatus === 'error') && (
          <div className="rounded-lg border border-amber-300/80 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-900 dark:text-amber-100">
            {realtimeServiceError ||
              'DEMO: браузер не имеет доступа к ReadDirectoryChangesW / файловой системе Windows. Для реального перехвата угроз запустите настольное приложение со службой isiSecService.'}
          </div>
        )}

        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
            Отслеживаемые системной службой каталоги ({watchedRoots.length})
          </div>
          {watchedRoots.length > 0 ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
              {watchedRoots.map((root) => (
                <div
                  key={root}
                  className="px-3 py-2 rounded-lg border border-slate-200/80 dark:border-slate-800 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-700 dark:text-slate-300 truncate"
                  title={root}
                >
                  {root}
                </div>
              ))}
            </div>
          ) : (
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {isDemoMode
                ? 'Список реальных каталогов скрыт в режиме DEMO.'
                : 'Отслеживаемые каталоги пользователя не синхронизированы или служба ещё запускается.'}
            </div>
          )}
        </div>

        {/* Ожидающие решения угрозы */}
        {pendingAlerts.length > 0 && (
          <div className="space-y-2.5 pt-2">
            {pendingAlerts.map((alert) => {
              const isBusy = busyAlertId === alert.id;
              return (
                <div
                  key={alert.id}
                  role="alert"
                  className="rounded-lg border border-red-300 dark:border-red-900/70 bg-red-50/90 dark:bg-red-950/30 p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 text-xs font-semibold text-red-800 dark:text-red-300">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>
                        Угроза в реальном времени: {alert.threatName} ({alert.detectionLayer})
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-800 dark:text-slate-200 break-all">
                      {alert.path}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">
                      Событие: {alert.eventKind === 'created' ? 'Создание файла' : 'Изменение файла'} · SHA-256:{' '}
                      <span className="font-mono">{alert.sha256.slice(0, 16)}…</span> · Файл сохранён на диске до вашего решения.
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => onQuarantineRealtimeAlert(alert)}
                      className="px-3.5 py-2 rounded-lg text-xs font-medium bg-red-600 hover:bg-red-700 disabled:opacity-60 text-white flex items-center gap-1.5"
                    >
                      <Archive className="w-3.5 h-3.5" />
                      <span>{isBusy ? 'Изоляция...' : 'Поместить в карантин'}</span>
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => onExcludeRealtimeAlert(alert)}
                      className="px-3 py-2 rounded-lg text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#1C2028] hover:bg-slate-50 dark:hover:bg-[#252B36] text-slate-700 dark:text-slate-200"
                    >
                      В исключения
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => onDismissRealtimeAlert(alert)}
                      className="px-3 py-2 rounded-lg text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                    >
                      Скрыть
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Таблица обнаружений файлового экрана */}
        <div className="overflow-x-auto border-t border-slate-200/80 dark:border-slate-800 pt-3">
          {realtimeAlerts.length === 0 ? (
            <div className="py-3 text-xs text-slate-500 dark:text-slate-400 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span>
                {isDemoMode
                  ? 'В браузерном режиме DEMO события файлового экрана не поступают.'
                  : 'Новые и изменённые файлы в отслеживаемых папках угроз не содержат.'}
              </span>
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Время</th>
                  <th className="py-2 pr-4 font-medium">Файл и путь</th>
                  <th className="py-2 pr-4 font-medium">Событие</th>
                  <th className="py-2 pr-4 font-medium">Угроза / слой</th>
                  <th className="py-2 pr-4 font-medium">Статус</th>
                  <th className="py-2 font-medium text-right">Действие</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {realtimeAlerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-50/70 dark:hover:bg-[#222732]">
                    <td className="py-2.5 pr-4 tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {alert.detectedAt}
                    </td>
                    <td className="py-2.5 pr-4 max-w-xs">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {alert.fileName}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate" title={alert.path}>
                        {alert.path}
                      </div>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {alert.eventKind === 'created' ? 'Создан' : 'Изменён'}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-700 dark:text-slate-300">
                      <div className="font-medium text-red-700 dark:text-red-300">{alert.threatName}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{alert.detectionLayer}</div>
                    </td>
                    <td className="py-2.5 pr-4 whitespace-nowrap">
                      {alert.status === 'pending' && (
                        <span className="text-red-700 dark:text-red-300 font-medium">Ожидает решения</span>
                      )}
                      {alert.status === 'quarantined' && (
                        <span className="text-emerald-700 dark:text-emerald-400 font-medium">В карантине</span>
                      )}
                      {alert.status === 'excluded' && (
                        <span className="text-amber-700 dark:text-amber-300 font-medium">В исключениях</span>
                      )}
                      {alert.status === 'dismissed' && (
                        <span className="text-slate-500 dark:text-slate-400">Скрыто</span>
                      )}
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap">
                      {alert.status === 'pending' ? (
                        <button
                          type="button"
                          disabled={busyAlertId === alert.id}
                          onClick={() => onQuarantineRealtimeAlert(alert)}
                          className="text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline disabled:opacity-60"
                        >
                          В карантин
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Поведенческий монитор и откат */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <Activity className="w-5 h-5 text-[#0067C0] dark:text-[#4CC2FF]" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Поведенческий монитор и откат теневых копий
              </h2>
              <span className="px-2 py-0.5 rounded border border-slate-300 dark:border-slate-700 text-[10px] font-mono text-slate-600 dark:text-slate-300">
                {isDemoMode ? 'DEMO' : 'Локальный журнал теста'}
              </span>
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
            <span>
              {isDemoMode
                ? 'DEMO: тест перехвата шифровальщика'
                : 'Тест перехвата шифровальщика (журнал)'}
            </span>
          </button>
        </div>

        <div className="overflow-x-auto border-t border-slate-200/80 dark:border-slate-800 pt-3">
          {behavioralEvents.length === 0 ? (
            <div className="py-3 text-xs text-slate-500 dark:text-slate-400 flex items-center gap-2">
              <ShieldOff className="w-4 h-4 text-slate-400 shrink-0" />
              <span>Поведенческих инцидентов не зафиксировано.</span>
            </div>
          ) : (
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
          )}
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
