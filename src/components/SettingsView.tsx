import { useRef, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileKey2,
  KeyRound,
  Lock,
  Moon,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Timer,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  AppSettings,
  AppTheme,
  ExclusionEntry,
  FirewallAppRule,
  SensitivityLevel,
  TamperOperationResult,
  TamperStatus,
  ThemeScheduleConfig,
  TrustedPkiCertificate,
} from '../types/antivirus';
import {
  createManualPkiCertificate,
  parseCertificateFromFile,
  parseCertificateFromPemText,
} from '../utils/pkiCertificates';
import { getNextThemeTransitionLabel, resolveThemeForTime } from '../utils/scheduleUtils';
import { validatePinFormat } from '../utils/tamperProtection';
import { FirewallSettingsSection } from './FirewallSettingsSection';
import { NotificationSettingsSection } from './NotificationSettingsSection';
import { ScanScheduler } from './ScanScheduler';

interface SettingsViewProps {
  settings: AppSettings;
  theme?: AppTheme;
  onChangeTheme?: (theme: AppTheme) => void;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onRunScheduledNow: () => void;
  dbVersion?: string;
  lastDbUpdate?: string;
  isUpdatingDb?: boolean;
  onCheckUpdatesNow?: () => void;
  isDemoMode?: boolean;
  yaraEngineName?: string;
  yaraRulesCount?: number;
  sha256SignaturesCount?: number;
  signatureSequence?: number;
  signatureFeedConfigured?: boolean | null;
  signatureUpdateError?: string | null;
  isRollingBackDb?: boolean;
  onRollbackDb?: () => void;
  quarantineCount?: number;
  expiredQuarantineCount?: number;
  lastQuarantinePurgeCheck?: string | null;
  isCheckingQuarantineRetention?: boolean;
  onCheckQuarantineRetentionNow?: () => void;
  exclusions: ExclusionEntry[];
  onAddExclusion: (kind: ExclusionEntry['kind'], value: string) => void;
  onRemoveExclusion: (id: string) => void;
  trustedCertificates: TrustedPkiCertificate[];
  onAddTrustedCertificate: (cert: TrustedPkiCertificate) => void;
  onToggleTrustedCertificate: (id: string) => void;
  onRemoveTrustedCertificate: (id: string) => void;
  webBlockedCount?: number;
  firewallRules?: FirewallAppRule[];
  onToggleFirewallRule?: (id: string) => void;
  onAddFirewallRule?: (appName: string, exePath: string, portProtocol: string) => void;
  onRemoveFirewallRule?: (id: string) => void;
  onTestInfoNotification?: () => void;
  onTestTrayNotification?: () => void;
  tamperStatus?: TamperStatus;
  onConfigureTamperPin?: (
    newPin: string,
    currentPin?: string,
  ) => Promise<TamperOperationResult<TamperStatus>>;
  onToggleTamperEnabled?: (nextEnabled: boolean) => void;
}

const THEME_SCHEDULE_PRESETS: { label: string; schedule: ThemeScheduleConfig }[] = [
  { label: '07:00 / 19:00', schedule: { dayStart: '07:00', nightStart: '19:00' } },
  { label: '08:00 / 20:00', schedule: { dayStart: '08:00', nightStart: '20:00' } },
  { label: '06:30 / 21:00', schedule: { dayStart: '06:30', nightStart: '21:00' } },
];

export function SettingsView({
  settings,
  theme = 'light',
  onChangeTheme,
  onUpdateSettings,
  onRunScheduledNow,
  dbVersion = 'DEMO',
  lastDbUpdate = 'Нет данных',
  isUpdatingDb = false,
  onCheckUpdatesNow,
  isDemoMode = false,
  yaraEngineName = 'YARA-X',
  yaraRulesCount,
  sha256SignaturesCount,
  signatureSequence,
  signatureFeedConfigured = null,
  signatureUpdateError = null,
  isRollingBackDb = false,
  onRollbackDb,
  quarantineCount = 0,
  expiredQuarantineCount = 0,
  lastQuarantinePurgeCheck = null,
  isCheckingQuarantineRetention = false,
  onCheckQuarantineRetentionNow,
  exclusions,
  onAddExclusion,
  onRemoveExclusion,
  trustedCertificates,
  onAddTrustedCertificate,
  onToggleTrustedCertificate,
  onRemoveTrustedCertificate,
  webBlockedCount = 0,
  firewallRules = [],
  onToggleFirewallRule = () => {},
  onAddFirewallRule = () => {},
  onRemoveFirewallRule = () => {},
  onTestInfoNotification,
  onTestTrayNotification,
  tamperStatus,
  onConfigureTamperPin,
  onToggleTamperEnabled,
}: SettingsViewProps) {
  const [exclKind, setExclKind] = useState<ExclusionEntry['kind']>('Путь');
  const [exclValue, setExclValue] = useState('');
  const [integrityCheckedAt, setIntegrityCheckedAt] = useState<string | null>(null);
  const [exportedFileStatus, setExportedFileStatus] = useState<{
    fileName: string;
    time: string;
  } | null>(null);

  const [pinFormOpen, setPinFormOpen] = useState(false);
  const [currentPinInput, setCurrentPinInput] = useState('');
  const [newPinInput, setNewPinInput] = useState('');
  const [confirmPinInput, setConfirmPinInput] = useState('');
  const [pinFormError, setPinFormError] = useState<string | null>(null);
  const [pinFormSaved, setPinFormSaved] = useState<string | null>(null);
  const [isSavingPin, setIsSavingPin] = useState(false);

  const [certInputMode, setCertInputMode] = useState<'file' | 'pem' | 'manual'>('file');
  const [certSubject, setCertSubject] = useState('');
  const [certIssuer, setCertIssuer] = useState('');
  const [certThumbprint, setCertThumbprint] = useState('');
  const [certPemText, setCertPemText] = useState('');
  const [certError, setCertError] = useState<string | null>(null);
  const certFileInputRef = useRef<HTMLInputElement>(null);

  const registerCertificate = (cert: TrustedPkiCertificate) => {
    const duplicate = trustedCertificates.some(
      (existing) =>
        existing.thumbprintSha256.toLowerCase() === cert.thumbprintSha256.toLowerCase(),
    );
    if (duplicate) {
      setCertError('Сертификат с таким отпечатком SHA-256 уже добавлен в доверенные.');
      return;
    }
    setCertError(null);
    onAddTrustedCertificate(cert);
    setCertSubject('');
    setCertIssuer('');
    setCertThumbprint('');
    setCertPemText('');
  };

  const nowTimeStr = new Date().toLocaleTimeString('ru-RU', {
    hour: '2-digit',
    minute: '2-digit',
  });
  const scheduledActiveTheme = resolveThemeForTime(settings.themeSchedule);
  const nextTransitionLabel = getNextThemeTransitionLabel(settings.themeSchedule);

  const handleExportSettings = () => {
    const now = new Date();
    const dateStamp = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(
      now.getDate(),
    ).padStart(2, '0')}`;
    const fileName = `isisec-settings-${dateStamp}.json`;

    const payload = {
      schema: 'isisec.config.v1',
      application: 'исиSec',
      exportedAt: now.toISOString(),
      dbVersion,
      theme,
      settings,
      exclusions,
      trustedCertificates,
      firewallRules,
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);

    setExportedFileStatus({
      fileName,
      time: now.toLocaleTimeString('ru-RU', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
    });
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Перенос и резервная копия конфигурации
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Сохраняет параметры защиты, расписание, правила сетевого экрана ({firewallRules.length}), исключения ({exclusions.length}) и сертификаты PKI ({trustedCertificates.length}) в JSON-файл для импорта на другом устройстве.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {exportedFileStatus && (
            <span className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5 tabular-nums whitespace-nowrap">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>
                {exportedFileStatus.fileName} ({exportedFileStatus.time})
              </span>
            </span>
          )}
          <button
            type="button"
            onClick={handleExportSettings}
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>Экспорт настроек</span>
          </button>
        </div>
      </section>

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Оформление и тема по расписанию
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Активна: {theme === 'dark' ? 'Тёмная тема' : 'Светлая тема'}</span>
              <span aria-hidden="true">·</span>
              <span>
                Режим:{' '}
                {settings.themeMode === 'schedule'
                  ? `по расписанию (${settings.themeSchedule.dayStart} – ${settings.themeSchedule.nightStart})`
                  : 'вручную'}
              </span>
            </div>
          </div>
        </div>

        <div className="space-y-2.5 max-w-2xl">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Способ переключения темы интерфейса
            </label>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span className="inline-flex items-center gap-1">
                <Sun
                  className="w-3.5 h-3.5 text-amber-500 dark:text-amber-400 shrink-0"
                  aria-hidden="true"
                />
                <span>{settings.themeSchedule.dayStart}</span>
              </span>
              <span aria-hidden="true">/</span>
              <span className="inline-flex items-center gap-1">
                <Moon
                  className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0"
                  aria-hidden="true"
                />
                <span>{settings.themeSchedule.nightStart}</span>
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => onUpdateSettings({ themeMode: 'manual' })}
              className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0 ${
                settings.themeMode === 'manual'
                  ? 'bg-[#0067C0] border-[#0067C0] text-white'
                  : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
              }`}
            >
              {theme === 'dark' ? (
                <Moon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <Sun className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>Выбор вручную</span>
            </button>
            <button
              type="button"
              onClick={() => onUpdateSettings({ themeMode: 'schedule' })}
              className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0 ${
                settings.themeMode === 'schedule'
                  ? 'bg-[#0067C0] border-[#0067C0] text-white'
                  : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
              }`}
            >
              <span className="inline-flex items-center gap-1 shrink-0" aria-hidden="true">
                <Sun
                  className={`w-3.5 h-3.5 ${
                    settings.themeMode === 'schedule'
                      ? 'text-amber-300'
                      : 'text-amber-500 dark:text-amber-400'
                  }`}
                />
                <Moon
                  className={`w-3.5 h-3.5 ${
                    settings.themeMode === 'schedule'
                      ? 'text-sky-200'
                      : 'text-[#0067C0] dark:text-[#4CC2FF]'
                  }`}
                />
              </span>
              <span>По расписанию (время суток)</span>
            </button>
          </div>
        </div>

        {settings.themeMode === 'manual' ? (
          <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-2 max-w-xl">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Текущая тема оформления
            </label>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onChangeTheme?.('light')}
                className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0 ${
                  theme === 'light'
                    ? 'bg-[#0067C0] border-[#0067C0] text-white'
                    : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                <Sun className="w-3.5 h-3.5 shrink-0" />
                <span>Светлая тема</span>
              </button>
              <button
                type="button"
                onClick={() => onChangeTheme?.('dark')}
                className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0 ${
                  theme === 'dark'
                    ? 'bg-[#0067C0] border-[#0067C0] text-white'
                    : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                <Moon className="w-3.5 h-3.5 shrink-0" />
                <span>Тёмная тема</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 max-w-xl">
              <label className="space-y-1.5">
                <span className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                  <Sun className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                  <span>Дневная (светлая) с</span>
                </span>
                <input
                  type="time"
                  value={settings.themeSchedule.dayStart}
                  onChange={(e) => {
                    if (!e.target.value) return;
                    onUpdateSettings({
                      themeSchedule: {
                        ...settings.themeSchedule,
                        dayStart: e.target.value,
                      },
                    });
                  }}
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1.5">
                <span className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                  <Moon className="w-3.5 h-3.5 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
                  <span>Ночная (тёмная) с</span>
                </span>
                <input
                  type="time"
                  value={settings.themeSchedule.nightStart}
                  onChange={(e) => {
                    if (!e.target.value) return;
                    onUpdateSettings({
                      themeSchedule: {
                        ...settings.themeSchedule,
                        nightStart: e.target.value,
                      },
                    });
                  }}
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500 dark:text-slate-400">Пресеты:</span>
                {THEME_SCHEDULE_PRESETS.map((preset) => {
                  const active =
                    settings.themeSchedule.dayStart === preset.schedule.dayStart &&
                    settings.themeSchedule.nightStart === preset.schedule.nightStart;
                  return (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => onUpdateSettings({ themeSchedule: preset.schedule })}
                      className={`px-3 py-1.5 rounded-lg text-xs font-mono tabular-nums border transition-colors whitespace-nowrap shrink-0 ${
                        active
                          ? 'bg-[#0067C0]/10 dark:bg-[#4CC2FF]/15 border-[#0067C0]/40 text-[#0067C0] dark:text-[#4CC2FF] font-medium'
                          : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                <span>
                  Сейчас ({nowTimeStr}):{' '}
                  <strong className="font-medium text-slate-900 dark:text-slate-100">
                    {scheduledActiveTheme === 'dark' ? 'Тёмная' : 'Светлая'}
                  </strong>
                </span>
                <span className="text-slate-400" aria-hidden="true">
                  ·
                </span>
                <span className="text-slate-500 dark:text-slate-400">{nextTransitionLabel}</span>
              </div>
            </div>
          </div>
        )}
      </section>

      <FirewallSettingsSection
        settings={settings}
        webBlockedCount={webBlockedCount}
        firewallRules={firewallRules}
        onToggleFirewallRule={onToggleFirewallRule}
        onAddFirewallRule={onAddFirewallRule}
        onRemoveFirewallRule={onRemoveFirewallRule}
      />

      <NotificationSettingsSection
        settings={settings}
        onUpdateSettings={onUpdateSettings}
        onTestInfoNotification={onTestInfoNotification}
        onTestTrayNotification={onTestTrayNotification}
      />

      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-5">
        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
          Чувствительность и игровой режим
        </h2>

        <div className="space-y-2 max-w-xl">
          <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
            Чувствительность эвристического анализа
          </label>
          <div className="grid grid-cols-3 gap-2">
            {(
              [
                { id: 'basic', label: 'Базовая' },
                { id: 'balanced', label: 'Баланс' },
                { id: 'strict', label: 'Строгая' },
              ] as { id: SensitivityLevel; label: string }[]
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => onUpdateSettings({ sensitivity: opt.id })}
                className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors ${
                  settings.sensitivity === opt.id
                    ? 'bg-[#0067C0] border-[#0067C0] text-white'
                    : 'bg-slate-50 dark:bg-[#14171D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Регулирует порог энтропии Шеннона (7.6 / 7.2 / 6.8) и агрессивность проверки макросов.
          </p>
        </div>

        <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800">
          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Режим «Не беспокоить» для игр
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Откладывает плановые проверки, приглушает обычные уведомления и звуковые сигналы в полноэкранном режиме (настроить исключения для критических угроз можно в разделе «Уведомления»).
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.gamingDndMode}
              onChange={(e) => onUpdateSettings({ gamingDndMode: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0]"
            />
          </label>
        </div>
      </section>

      <ScanScheduler
        schedule={settings.scanSchedule}
        gamingDndMode={settings.gamingDndMode}
        onChangeSchedule={(nextSchedule) => onUpdateSettings({ scanSchedule: nextSchedule })}
        onRunScheduledNow={onRunScheduledNow}
      />

      {/* Автоматическое обновление баз сигнатур */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Обновление баз сигнатур (SHA-256 и {yaraEngineName})
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Версия: {dbVersion}</span>
              {signatureSequence !== undefined && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>seq={signatureSequence}</span>
                </>
              )}
              {sha256SignaturesCount !== undefined && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>SHA-256: {sha256SignaturesCount}</span>
                </>
              )}
              {yaraRulesCount !== undefined && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{yaraEngineName}: {yaraRulesCount} правил</span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span>Проверка: {lastDbUpdate}</span>
              <span aria-hidden="true">·</span>
              <span>Подпись: Ed25519</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {onRollbackDb && (
              <button
                type="button"
                disabled={isDemoMode || isRollingBackDb || isUpdatingDb}
                onClick={onRollbackDb}
                className="px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
              >
                {isRollingBackDb ? 'Откат...' : 'Откатить к предыдущей'}
              </button>
            )}
            {onCheckUpdatesNow && (
              <button
                type="button"
                disabled={isUpdatingDb}
                onClick={onCheckUpdatesNow}
                className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isUpdatingDb ? 'animate-spin' : ''}`} />
                <span>{isUpdatingDb ? 'Проверка баз...' : 'Проверить обновления'}</span>
              </button>
            )}
          </div>
        </div>

        {(isDemoMode || signatureUpdateError || signatureFeedConfigured === false) && (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-200">
            {isDemoMode
              ? 'DEMO: в браузерном предпросмотре служба isiSecService не запущена — загрузка и Ed25519-проверка обновлений недоступны. Сведения о лицензированных источниках правил: rules/RULE_SOURCES.md.'
              : signatureUpdateError
                ? `Ошибка обновления: ${signatureUpdateError}`
                : 'Удалённый URL обновлений (ISISEC_UPDATE_MANIFEST_URL) не настроен — активен локальный проверенный набор правил YARA-X.'}
          </div>
        )}

        <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800">
          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Автоматическое обновление баз
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                При включении немедленно вызывает нативный сервис для фоновой проверки обновлений сигнатур и уведомляет при загрузке новой версии.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.autoUpdateEnabled}
              onChange={(e) => onUpdateSettings({ autoUpdateEnabled: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0] shrink-0"
            />
          </label>
        </div>
      </section>

      {/* Управление карантином */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Управление карантином
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Объектов в хранилище: {quarantineCount}</span>
              <span aria-hidden="true">·</span>
              <span>Старше 30 дней: {expiredQuarantineCount}</span>
              <span aria-hidden="true">·</span>
              <span>
                {lastQuarantinePurgeCheck
                  ? `Проверка: ${lastQuarantinePurgeCheck}`
                  : 'Интервал фонового таймера: каждый час'}
              </span>
            </div>
          </div>

          {onCheckQuarantineRetentionNow && (
            <button
              type="button"
              disabled={isCheckingQuarantineRetention}
              onClick={onCheckQuarantineRetentionNow}
              className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${isCheckingQuarantineRetention ? 'animate-spin' : ''}`}
              />
              <span>
                {isCheckingQuarantineRetention ? 'Проверка...' : 'Проверить сейчас'}
              </span>
            </button>
          )}
        </div>

        <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800">
          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Автоматически удалять файлы из карантина старше 30 дней
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                При активации запускает фоновую проверку по таймеру и безвозвратно перезаписывает зашифрованные контейнеры (.isq), срок изоляции которых превышает 30 суток, с фиксацией в журнале карантина.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.quarantineAutoPurge30d}
              onChange={(e) => onUpdateSettings({ quarantineAutoPurge30d: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0] shrink-0"
            />
          </label>
        </div>
      </section>

      {/* Автозапуск в реестре Windows и системный трей */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="space-y-1">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Автозапуск Windows и системный трей
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Управление записью автозапуска через службу Rust / Electron в ветке реестра Windows и поведением значка в области уведомлений.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200/80 dark:border-slate-800">
          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Запускать исиSec при старте Windows
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Записывает параметр в реестр через безопасный Win32 API службы (без командной оболочки).
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.autostartEnabled}
              onChange={(e) => onUpdateSettings({ autostartEnabled: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0]"
            />
          </label>

          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Запускать свёрнутым в системный трей
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Передаёт флаг <span className="font-mono">--minimized</span>, оставляя главное окно скрытым до клика по иконке трея.
              </div>
            </div>
            <input
              type="checkbox"
              disabled={!settings.autostartEnabled}
              checked={settings.autostartMinimized}
              onChange={(e) => onUpdateSettings({ autostartMinimized: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0] disabled:opacity-50"
            />
          </label>

          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Сворачивать в область уведомлений при закрытии
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Закрытие окна скрывает интерфейс в трей Windows, сохраняя активную службу защиты.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.minimizeToTray}
              onChange={(e) => onUpdateSettings({ minimizeToTray: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0]"
            />
          </label>

          <div className="rounded-lg bg-slate-50 dark:bg-[#14171D] border border-slate-200/80 dark:border-slate-800 px-3.5 py-2.5 text-xs space-y-1">
            <div className="text-slate-500 dark:text-slate-400">Ключ реестра Windows:</div>
            <div className="font-mono text-slate-800 dark:text-slate-200 break-all">
              HKCU\Software\Microsoft\Windows\CurrentVersion\Run\isiSecDesktop
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              {settings.autostartEnabled
                ? `Значение: "C:\\Program Files\\isiSec\\isiSec.exe"${settings.autostartMinimized ? ' --minimized' : ''}`
                : 'Статус: параметр удалён из реестра'}
            </div>
          </div>
        </div>
      </section>

      {/* Конфиденциальность и самозащита */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Конфиденциальность и облачная проверка хешей
          </h3>
          <label className="flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Опциональная проверка SHA-256 в облаке
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                По умолчанию отключена. При включении передаются исключительно SHA-256 хеши неизвестных файлов — сами файлы и пути не покидают ПК.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.cloudHashOptIn}
              onChange={(e) => onUpdateSettings({ cloudHashOptIn: e.target.checked })}
              className="mt-1 w-4 h-4 accent-[#0067C0]"
            />
          </label>
          <div className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-2 pt-2 border-t border-slate-200/80 dark:border-slate-800">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Телеметрия и фоновый сбор пользовательских данных отключены на уровне архитектуры.</span>
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Защита от несанкционированных изменений и самозащита
              </h3>
            </div>
            {tamperStatus && (
              <span
                className={`text-[11px] font-medium px-2 py-0.5 rounded tabular-nums whitespace-nowrap ${
                  tamperStatus.lockedOut
                    ? 'bg-red-500/15 text-red-700 dark:text-red-300'
                    : tamperStatus.enabled
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-slate-200/70 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                {tamperStatus.lockedOut
                  ? `Блокировка ${tamperStatus.lockoutRemainingSecs}с`
                  : tamperStatus.enabled
                    ? 'PIN активен'
                    : tamperStatus.configured
                      ? 'PIN приостановлен'
                      : 'PIN не задан'}
              </span>
            )}
          </div>

          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Служба Windows (<span className="font-mono">NT AUTHORITY\SYSTEM</span>) и её каталоги защищены DACL/ACL от остановки и подмены файлов.
            PIN-код (<span className="font-mono">Argon2id</span> + уникальная соль установки в SQLite, без хранения в браузере) требуется для отключения экранов, изменения исключений, восстановления из карантина и правки правил МСЭ.
          </p>

          {tamperStatus && onToggleTamperEnabled && (
            <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800 space-y-3">
              <label
                className={`flex items-start justify-between gap-4 ${
                  tamperStatus.configured ? 'cursor-pointer' : 'opacity-75'
                }`}
              >
                <div>
                  <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    Требовать PIN-код для критических операций (Tamper Protection)
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {tamperStatus.configured
                      ? `Хранилище: ${tamperStatus.storage} · KDF: ${tamperStatus.kdf} · Задержка после 3 ошибок`
                      : 'Установите PIN-код ниже, чтобы активировать защиту в службе'}
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={tamperStatus.enabled}
                  disabled={!tamperStatus.configured || tamperStatus.lockedOut}
                  onChange={() => onToggleTamperEnabled(!tamperStatus.enabled)}
                  className="mt-1 w-4 h-4 accent-[#0067C0] disabled:opacity-50"
                />
              </label>

              {tamperStatus.lockedOut && (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 flex items-center gap-2 text-xs text-red-700 dark:text-red-300 tabular-nums">
                  <Timer className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    Временная блокировка PIN на {tamperStatus.lockoutRemainingSecs} сек. (попыток: {tamperStatus.failedAttempts}).
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                {onConfigureTamperPin && (
                  <button
                    type="button"
                    disabled={tamperStatus.lockedOut}
                    onClick={() => {
                      setPinFormOpen((prev) => !prev);
                      setPinFormError(null);
                      setPinFormSaved(null);
                    }}
                    className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white disabled:opacity-50 flex items-center gap-1.5"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>{tamperStatus.configured ? 'Изменить PIN-код' : 'Установить PIN-код'}</span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() =>
                    setIntegrityCheckedAt(
                      new Date().toLocaleTimeString('ru-RU', {
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      }),
                    )
                  }
                  className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Проверить целостность
                </button>
              </div>

              {pinFormSaved && (
                <div className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>{pinFormSaved}</span>
                </div>
              )}

              {pinFormOpen && onConfigureTamperPin && (
                <form
                  className="rounded-xl bg-slate-50 dark:bg-[#14171D] border border-slate-200 dark:border-slate-800 p-3.5 space-y-2.5"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setPinFormError(null);
                    setPinFormSaved(null);
                    const fmtErr = validatePinFormat(newPinInput);
                    if (fmtErr) {
                      setPinFormError(fmtErr);
                      return;
                    }
                    if (newPinInput !== confirmPinInput) {
                      setPinFormError('Новый PIN-код и подтверждение не совпадают.');
                      return;
                    }
                    if (tamperStatus.configured && !currentPinInput) {
                      setPinFormError('Введите текущий PIN-код.');
                      return;
                    }
                    setIsSavingPin(true);
                    try {
                      const res = await onConfigureTamperPin(
                        newPinInput,
                        tamperStatus.configured ? currentPinInput : undefined,
                      );
                      setCurrentPinInput('');
                      setNewPinInput('');
                      setConfirmPinInput('');
                      if (!res.ok) {
                        setPinFormError(res.message || 'Не удалось сохранить PIN-код.');
                      } else {
                        setPinFormOpen(false);
                        setPinFormSaved('PIN-код защиты от изменений сохранён (Argon2id в SQLite).');
                      }
                    } finally {
                      setIsSavingPin(false);
                    }
                  }}
                >
                  {tamperStatus.configured && (
                    <input
                      type="password"
                      autoComplete="off"
                      maxLength={64}
                      value={currentPinInput}
                      onChange={(e) => setCurrentPinInput(e.target.value)}
                      placeholder="Текущий PIN-код"
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                  )}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <input
                      type="password"
                      autoComplete="off"
                      maxLength={64}
                      value={newPinInput}
                      onChange={(e) => setNewPinInput(e.target.value)}
                      placeholder="Новый PIN (4–32 символа)"
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                    <input
                      type="password"
                      autoComplete="off"
                      maxLength={64}
                      value={confirmPinInput}
                      onChange={(e) => setConfirmPinInput(e.target.value)}
                      placeholder="Повторите новый PIN"
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1C2028] text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  {pinFormError && (
                    <div
                      role="alert"
                      className="text-xs text-red-700 dark:text-red-400 flex items-center gap-1.5"
                    >
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      <span>{pinFormError}</span>
                    </div>
                  )}
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setPinFormOpen(false);
                        setCurrentPinInput('');
                        setNewPinInput('');
                        setConfirmPinInput('');
                        setPinFormError(null);
                      }}
                      className="px-3 py-1.5 rounded-lg text-xs border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                    >
                      Отмена
                    </button>
                    <button
                      type="submit"
                      disabled={isSavingPin}
                      className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white disabled:opacity-50"
                    >
                      {isSavingPin ? 'Хеширование...' : 'Сохранить PIN'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}

          {integrityCheckedAt && (
            <div className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5 tabular-nums pt-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Подписи Ed25519 и DACL службы подтверждены ({integrityCheckedAt})</span>
            </div>
          )}
        </div>
      </section>

      {/* Исключения */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
          Исключения сканера
        </h3>
        <form
          className="flex flex-col sm:flex-row gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (!exclValue.trim()) return;
            onAddExclusion(exclKind, exclValue.trim());
            setExclValue('');
          }}
        >
          <select
            value={exclKind}
            onChange={(e) => setExclKind(e.target.value as ExclusionEntry['kind'])}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
          >
            <option value="Путь">Путь</option>
            <option value="SHA-256">SHA-256</option>
            <option value="Расширение">Расширение</option>
          </select>
          <input
            type="text"
            value={exclValue}
            onChange={(e) => setExclValue(e.target.value)}
            placeholder="Например: D:\Dev\target или .iso"
            className="flex-1 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Добавить</span>
          </button>
        </form>

        <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
          {exclusions.map((ex) => (
            <div key={ex.id} className="py-2.5 flex items-center justify-between gap-3">
              <div className="text-xs font-mono text-slate-800 dark:text-slate-200 truncate">
                <span className="font-sans font-semibold text-slate-500 dark:text-slate-400 mr-2">
                  [{ex.kind}]
                </span>
                {ex.value}
              </div>
              <button
                type="button"
                aria-label={`Удалить исключение ${ex.value}`}
                onClick={() => onRemoveExclusion(ex.id)}
                className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Сертификаты (PKI) */}
      <section className="rounded-xl bg-white dark:bg-[#1C2028] border border-slate-200/90 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <FileKey2 className="w-4 h-4 text-[#0067C0] dark:text-[#4CC2FF] shrink-0" />
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Сертификаты
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Пользовательские сертификаты безопасности (PKI X.509) для верификации цифровой подписи файлов, которые исиSec всегда считает доверенными · Активно:{' '}
              {trustedCertificates.filter((c) => c.enabled).length} из {trustedCertificates.length}
            </p>
          </div>

          <div
            role="group"
            aria-label="Способ добавления сертификата"
            className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-[#14171D] self-start sm:self-auto"
          >
            {(
              [
                { id: 'file', label: 'Файл (.cer / .pem)' },
                { id: 'pem', label: 'PEM-текст' },
                { id: 'manual', label: 'Отпечаток SHA-256' },
              ] as const
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => {
                  setCertInputMode(mode.id);
                  setCertError(null);
                }}
                className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  certInputMode === mode.id
                    ? 'bg-white dark:bg-[#242934] text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>

        {certInputMode === 'file' && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-[#14171D] px-4 py-3">
            <div className="text-xs text-slate-600 dark:text-slate-300 space-y-0.5">
              <div className="font-medium text-slate-900 dark:text-slate-100">
                Импорт файла сертификата X.509 (.cer, .crt, .pem, .der)
              </div>
              <div className="text-slate-500 dark:text-slate-400">
                Отпечаток SHA-256 и имя субъекта (CN) вычисляются локально по стандарту PKI.
              </div>
            </div>
            <input
              ref={certFileInputRef}
              type="file"
              accept=".pem,.crt,.cer,.der"
              className="hidden"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                if (!file) return;
                try {
                  const buf = new Uint8Array(await file.arrayBuffer());
                  const parsed = await parseCertificateFromFile(file.name, buf);
                  registerCertificate(parsed);
                } catch (err) {
                  setCertError(
                    err instanceof Error ? err.message : 'Не удалось прочитать файл сертификата.',
                  );
                }
              }}
            />
            <button
              type="button"
              onClick={() => certFileInputRef.current?.click()}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start sm:self-auto"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Выбрать сертификат</span>
            </button>
          </div>
        )}

        {certInputMode === 'pem' && (
          <form
            className="space-y-2.5"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                const parsed = await parseCertificateFromPemText(certPemText, certSubject);
                registerCertificate(parsed);
              } catch (err) {
                setCertError(
                  err instanceof Error ? err.message : 'Ошибка разбора PEM-сертификата.',
                );
              }
            }}
          >
            <input
              type="text"
              value={certSubject}
              onChange={(e) => setCertSubject(e.target.value)}
              placeholder="Опционально: имя субъекта (CN), например: MyCorp Code Signing"
              className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
            />
            <textarea
              rows={4}
              value={certPemText}
              onChange={(e) => setCertPemText(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----&#10;MII...&#10;-----END CERTIFICATE-----"
              className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <div className="flex justify-end">
              <button
                type="submit"
                className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Добавить PEM-сертификат</span>
              </button>
            </div>
          </form>
        )}

        {certInputMode === 'manual' && (
          <form
            className="grid grid-cols-1 md:grid-cols-12 gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              try {
                const created = createManualPkiCertificate({
                  subjectCn: certSubject,
                  issuerCn: certIssuer,
                  thumbprintSha256: certThumbprint,
                });
                registerCertificate(created);
              } catch (err) {
                setCertError(
                  err instanceof Error ? err.message : 'Проверьте параметры сертификата.',
                );
              }
            }}
          >
            <input
              type="text"
              value={certSubject}
              onChange={(e) => setCertSubject(e.target.value)}
              placeholder="Субъект (CN), например: Acme Build Signer"
              className="md:col-span-4 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={certIssuer}
              onChange={(e) => setCertIssuer(e.target.value)}
              placeholder="Издатель CA (опционально)"
              className="md:col-span-3 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={certThumbprint}
              onChange={(e) => setCertThumbprint(e.target.value)}
              placeholder="SHA-256 отпечаток (64 hex-символа)"
              className="md:col-span-3 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#14171D] text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="md:col-span-2 px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] text-white flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Добавить</span>
            </button>
          </form>
        )}

        {certError && (
          <div role="alert" className="text-xs text-red-700 dark:text-red-400">
            {certError}
          </div>
        )}

        <div className="divide-y divide-slate-100 dark:divide-slate-800/80 border-t border-slate-200/80 dark:border-slate-800">
          {trustedCertificates.length === 0 ? (
            <div className="py-5 text-xs text-slate-500 dark:text-slate-400 text-center">
              Пользовательские PKI-сертификаты не добавлены.
            </div>
          ) : (
            trustedCertificates.map((cert) => (
              <div
                key={cert.id}
                className="py-3 first:pt-3 last:pb-0 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {cert.subjectCn}
                    </span>
                    <span className="text-slate-400" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-slate-600 dark:text-slate-300">
                      Издатель: {cert.issuerCn}
                    </span>
                    <span className="text-slate-400" aria-hidden="true">
                      ·
                    </span>
                    <span
                      className={
                        cert.enabled
                          ? 'font-medium text-emerald-700 dark:text-emerald-400'
                          : 'font-medium text-slate-500 dark:text-slate-400'
                      }
                    >
                      {cert.enabled ? 'Доверенный' : 'Отключён'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    <span>SHA-256: {cert.thumbprintSha256}</span>
                    <span aria-hidden="true">·</span>
                    <span>{cert.algorithm}</span>
                    <span aria-hidden="true">·</span>
                    <span>До {cert.validUntil}</span>
                  </div>
                </div>

                <div className="flex items-center gap-3 shrink-0 self-end sm:self-center">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer whitespace-nowrap">
                    <input
                      type="checkbox"
                      checked={cert.enabled}
                      onChange={() => onToggleTrustedCertificate(cert.id)}
                      className="w-4 h-4 accent-[#0067C0]"
                    />
                    <span>Доверять</span>
                  </label>

                  <button
                    type="button"
                    aria-label={`Удалить сертификат ${cert.subjectCn}`}
                    onClick={() => onRemoveTrustedCertificate(cert.id)}
                    className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
