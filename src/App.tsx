import { useEffect, useRef, useState } from 'react';
import { CloudDownload, Menu, ScanSearch, X } from 'lucide-react';
import { ArchitectureView } from './components/ArchitectureView';
import { DashboardView } from './components/DashboardView';
import { QuarantineView } from './components/QuarantineView';
import { RealtimeShieldView } from './components/RealtimeShieldView';
import { ReportsView } from './components/ReportsView';
import { ScannerView } from './components/ScannerView';
import { SettingsView } from './components/SettingsView';
import { Sidebar } from './components/Sidebar';
import { SystemTrayOverlay } from './components/SystemTrayOverlay';
import { WebProtectionView } from './components/WebProtectionView';
import {
  DEFAULT_SCAN_SCHEDULE,
  DEFAULT_THEME_SCHEDULE,
  INITIAL_BEHAVIORAL_EVENTS,
  INITIAL_EXCLUSIONS,
  INITIAL_FIREWALL_RULES,
  INITIAL_PROTECTED_FOLDERS,
  INITIAL_QUARANTINE,
  INITIAL_QUARANTINE_LOGS,
  INITIAL_SCAN_HISTORY,
  INITIAL_SETTINGS,
  INITIAL_SYSTEM_EVENTS,
  INITIAL_TRUSTED_APPS,
  INITIAL_TRUSTED_CERTIFICATES,
  INITIAL_WEB_BLOCKLIST,
  INITIAL_WEB_LOGS,
} from './data/initialState';
import { syncTrustedCertificateWithService } from './utils/pkiCertificates';
import {
  findExpiredQuarantineItems,
  QUARANTINE_RETENTION_DAYS,
  runBackgroundQuarantinePurgeCheck,
  syncQuarantineAutoPurgePreference,
} from './utils/quarantineRetention';
import { resolveThemeForTime, shouldTriggerScheduledScan } from './utils/scheduleUtils';
import { playAlertSound } from './utils/soundAlerts';
import {
  checkSignatureUpdatesInBackground,
  syncAutoUpdatePreference,
} from './utils/updaterClient';
import type {
  AppSettings,
  AppTheme,
  BehavioralEvent,
  CloudHashCheckResult,
  ExclusionEntry,
  FileScanResult,
  FirewallAppRule,
  NavSection,
  ProtectedFolder,
  QuarantineItem,
  QuarantineLogEntry,
  ScanHistoryEntry,
  SmartThresholdAlertPayload,
  SystemLogEvent,
  TrayNotificationToast,
  TrustedApp,
  TrustedPkiCertificate,
  WebBlockedDomain,
  WebFilterLog,
} from './types/antivirus';

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Обзор защиты',
  scanner: 'Сканирование и 4-слойный анализ',
  realtime: 'Монитор ФС и защита папок',
  quarantine: 'Карантин',
  web: 'Защита в вебе',
  reports: 'Отчёты и экспорт в PDF',
  settings: 'Настройки и исключения',
  architecture: 'Проект, сборка и план развития',
};

function formatNow(): string {
  return new Date().toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatNowWithSeconds(): string {
  return new Date().toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(() => {
    try {
      const saved = localStorage.getItem('isisec_settings');
      if (!saved) return INITIAL_SETTINGS;
      const parsed = JSON.parse(saved);
      const migratedSchedule = parsed.scanSchedule
        ? { ...DEFAULT_SCAN_SCHEDULE, ...parsed.scanSchedule }
        : {
            ...DEFAULT_SCAN_SCHEDULE,
            enabled:
              typeof parsed.scheduleEnabled === 'boolean'
                ? parsed.scheduleEnabled
                : DEFAULT_SCAN_SCHEDULE.enabled,
            frequency:
              parsed.scheduleFrequency === 'weekly' || parsed.scheduleFrequency === 'daily'
                ? parsed.scheduleFrequency
                : DEFAULT_SCAN_SCHEDULE.frequency,
            time:
              typeof parsed.scheduleTime === 'string'
                ? parsed.scheduleTime
                : DEFAULT_SCAN_SCHEDULE.time,
          };
      const migratedThemeSchedule = {
        ...DEFAULT_THEME_SCHEDULE,
        ...(parsed.themeSchedule || {}),
      };
      const migratedThemeMode = parsed.themeMode === 'schedule' ? 'schedule' : 'manual';
      return {
        ...INITIAL_SETTINGS,
        ...parsed,
        scanSchedule: migratedSchedule,
        themeMode: migratedThemeMode,
        themeSchedule: migratedThemeSchedule,
      };
    } catch {
      return INITIAL_SETTINGS;
    }
  });

  const [theme, setTheme] = useState<AppTheme>(() => {
    if (settings.themeMode === 'schedule') {
      return resolveThemeForTime(settings.themeSchedule);
    }
    const saved = localStorage.getItem('isisec_theme');
    return saved === 'dark' ? 'dark' : 'light';
  });
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [quarantineItems, setQuarantineItems] = useState<QuarantineItem[]>(() => {
    try {
      const saved = localStorage.getItem('isisec_quarantine');
      return saved ? JSON.parse(saved) : INITIAL_QUARANTINE;
    } catch {
      return INITIAL_QUARANTINE;
    }
  });
  const quarantineItemsRef = useRef<QuarantineItem[]>(quarantineItems);
  quarantineItemsRef.current = quarantineItems;

  const [quarantineLogs, setQuarantineLogs] = useState<QuarantineLogEntry[]>(INITIAL_QUARANTINE_LOGS);
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>(INITIAL_SCAN_HISTORY);
  const [protectedFolders, setProtectedFolders] =
    useState<ProtectedFolder[]>(INITIAL_PROTECTED_FOLDERS);
  const [trustedApps, setTrustedApps] = useState<TrustedApp[]>(INITIAL_TRUSTED_APPS);
  const [behavioralEvents, setBehavioralEvents] =
    useState<BehavioralEvent[]>(INITIAL_BEHAVIORAL_EVENTS);
  const [webBlocklist, setWebBlocklist] = useState<WebBlockedDomain[]>(INITIAL_WEB_BLOCKLIST);
  const [webLogs, setWebLogs] = useState<WebFilterLog[]>(INITIAL_WEB_LOGS);
  const [exclusions, setExclusions] = useState<ExclusionEntry[]>(INITIAL_EXCLUSIONS);
  const [systemEvents, setSystemEvents] = useState<SystemLogEvent[]>(INITIAL_SYSTEM_EVENTS);
  const [trustedCertificates, setTrustedCertificates] = useState<TrustedPkiCertificate[]>(() => {
    try {
      const saved = localStorage.getItem('isisec_trusted_certs');
      return saved ? JSON.parse(saved) : INITIAL_TRUSTED_CERTIFICATES;
    } catch {
      return INITIAL_TRUSTED_CERTIFICATES;
    }
  });
  const [firewallRules, setFirewallRules] = useState<FirewallAppRule[]>(() => {
    try {
      const saved = localStorage.getItem('isisec_firewall_rules');
      return saved ? JSON.parse(saved) : INITIAL_FIREWALL_RULES;
    } catch {
      return INITIAL_FIREWALL_RULES;
    }
  });

  const pushSystemEvent = (entry: Omit<SystemLogEvent, 'id' | 'timestamp'>) => {
    const newEvent: SystemLogEvent = {
      ...entry,
      id: `se-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: formatNowWithSeconds(),
    };
    setSystemEvents((prev) => [newEvent, ...prev].slice(0, 50));
  };

  const [dbVersion, setDbVersion] = useState('2026.12.01-01');
  const dbVersionRef = useRef(dbVersion);
  dbVersionRef.current = dbVersion;
  const [lastDbUpdate, setLastDbUpdate] = useState('01.12.2026, 08:15');
  const [isUpdatingDb, setIsUpdatingDb] = useState(false);
  const [signatureDownloadInfo, setSignatureDownloadInfo] = useState<{
    signaturesAdded: number;
    targetVersion: string;
  } | null>(null);
  const didInitialBgCheckRef = useRef(false);
  const [lastQuarantinePurgeCheck, setLastQuarantinePurgeCheck] = useState<string | null>(null);
  const [isCheckingQuarantineRetention, setIsCheckingQuarantineRetention] = useState(false);
  const [focusedQuarantineId, setFocusedQuarantineId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [trayToast, setTrayToast] = useState<TrayNotificationToast | null>(null);
  const trayToastTimerRef = useRef<number | null>(null);
  const [isMinimizedToTray, setIsMinimizedToTray] = useState(false);
  const [trayMenuOpen, setTrayMenuOpen] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('isisec_theme', theme);
  }, [theme]);

  useEffect(() => {
    if (settings.themeMode !== 'schedule') {
      return;
    }
    const syncScheduledTheme = () => {
      const nextTheme = resolveThemeForTime(settings.themeSchedule);
      setTheme((prev) => (prev === nextTheme ? prev : nextTheme));
    };
    syncScheduledTheme();
    const timer = window.setInterval(syncScheduledTheme, 30_000);
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') {
        syncScheduledTheme();
      }
    };
    window.addEventListener('focus', syncScheduledTheme);
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', syncScheduledTheme);
      document.removeEventListener('visibilitychange', handleVisibility);
    };
  }, [settings.themeMode, settings.themeSchedule]);

  useEffect(() => {
    localStorage.setItem('isisec_settings', JSON.stringify(settings));
    const bridge = (window as unknown as {
      isiSecBridge?: {
        syncTrayState?: (s: Record<string, unknown>) => Promise<void>;
        saveSchedule?: (s: Record<string, unknown>) => Promise<void>;
      };
    }).isiSecBridge;
    void bridge?.syncTrayState?.({
      realtimeFsGuard: settings.realtimeFsGuard,
      behavioralMonitor: settings.behavioralMonitor,
      ransomwareFolderShield: settings.ransomwareFolderShield,
      gamingDndMode: settings.gamingDndMode,
      trayNotificationsEnabled: settings.trayNotificationsEnabled,
      quarantineCount: quarantineItems.length,
      dbVersion,
      minimizeToTray: settings.minimizeToTray,
    });
    void bridge?.saveSchedule?.({
      id: 'default',
      enabled: settings.scanSchedule.enabled,
      frequency: settings.scanSchedule.frequency,
      time_hhmm: settings.scanSchedule.time,
      weekdays_json: JSON.stringify(settings.scanSchedule.weekdays),
      scan_mode: settings.scanSchedule.scanMode,
      custom_path: settings.scanSchedule.customPath,
      defer_during_dnd: settings.scanSchedule.deferDuringGamingDnd,
      only_on_ac_power: settings.scanSchedule.onlyOnAcPower,
      cpu_cap_percent: settings.scanSchedule.cpuCapPercent,
      last_run_at: settings.scanSchedule.lastRunAt,
    });
  }, [settings, quarantineItems.length, dbVersion]);

  useEffect(() => {
    localStorage.setItem('isisec_quarantine', JSON.stringify(quarantineItems));
  }, [quarantineItems]);

  useEffect(() => {
    localStorage.setItem('isisec_trusted_certs', JSON.stringify(trustedCertificates));
  }, [trustedCertificates]);

  useEffect(() => {
    localStorage.setItem('isisec_firewall_rules', JSON.stringify(firewallRules));
  }, [firewallRules]);

  useEffect(() => {
    const bridge = (window as unknown as {
      isiSecBridge?: {
        getAutostart?: () => Promise<{
          ok?: boolean;
          enabled?: boolean;
          payload?: { enabled?: boolean };
        }>;
      };
    }).isiSecBridge;
    if (!bridge?.getAutostart) return;
    let cancelled = false;
    void bridge
      .getAutostart()
      .then((res) => {
        if (cancelled || !res) return;
        const enabled =
          typeof res.enabled === 'boolean'
            ? res.enabled
            : typeof res.payload?.enabled === 'boolean'
              ? res.payload.enabled
              : null;
        if (enabled !== null) {
          setSettings((prev) =>
            prev.autostartEnabled === enabled ? prev : { ...prev, autostartEnabled: enabled },
          );
        }
      })
      .catch(() => {
        // В веб-предпросмотре используем локальное состояние настроек
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const bridge = (window as unknown as {
      isiSecBridge?: {
        onTrayAction?: (
          cb: (action: { type: string; section?: string; key?: string; value?: boolean }) => void,
        ) => () => void;
      };
    }).isiSecBridge;
    if (!bridge?.onTrayAction) return;
    return bridge.onTrayAction((action) => {
      if (action.type === 'navigate' && action.section) {
        setIsMinimizedToTray(false);
        setActiveSection(action.section as NavSection);
      } else if (action.type === 'toggle-setting' && action.key) {
        setSettings((prev) => ({ ...prev, [action.key!]: Boolean(action.value) }));
      } else if (action.type === 'update-databases') {
        void handleUpdateDatabases('manual');
      }
    });
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      const now = new Date();
      if (shouldTriggerScheduledScan(settings.scanSchedule, settings.gamingDndMode, now)) {
        const stamp = formatNow();
        const modeLabel =
          settings.scanSchedule.scanMode === 'full'
            ? 'Полное'
            : settings.scanSchedule.scanMode === 'custom'
              ? 'Выборочное'
              : 'Быстрое';
        const filesCount =
          settings.scanSchedule.scanMode === 'full'
            ? 124600
            : settings.scanSchedule.scanMode === 'custom'
              ? 920
              : 4410;
        handleRecordScanSession(modeLabel, filesCount, 0, 14);
        setSettings((prev) => ({
          ...prev,
          scanSchedule: { ...prev.scanSchedule, lastRunAt: stamp },
        }));
        notifyUser(
          `Плановое сканирование (${modeLabel.toLowerCase()}) выполнено. Угроз не обнаружено.`,
        );
      }
    }, 30000);
    return () => window.clearInterval(timer);
  }, [settings.scanSchedule, settings.gamingDndMode]);

  const dispatchTrayNotification = (title: string, message: string, critical: boolean) => {
    if (!settings.trayNotificationsEnabled) return;
    const bridge = (window as unknown as {
      isiSecBridge?: {
        showTrayNotification?: (payload: {
          title: string;
          body: string;
          critical: boolean;
        }) => Promise<unknown>;
      };
    }).isiSecBridge;
    void bridge?.showTrayNotification?.({ title, body: message, critical });

    const toastId = `tray-${Date.now()}`;
    setTrayToast({
      id: toastId,
      title,
      message,
      severity: critical ? 'critical' : 'info',
      timestamp: new Date().toLocaleTimeString('ru-RU', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
    });
    if (trayToastTimerRef.current !== null) {
      window.clearTimeout(trayToastTimerRef.current);
    }
    trayToastTimerRef.current = window.setTimeout(() => {
      setTrayToast((current) => (current?.id === toastId ? null : current));
    }, 5500);
  };

  const notifyUser = (message: string, critical = false) => {
    if (critical && !settings.criticalAlertsEnabled) return;
    if (!critical && !settings.notificationsEnabled) return;
    if (settings.gamingDndMode && !(critical && settings.criticalAlertsBypassDnd)) return;

    setNotice(message);
    window.setTimeout(() => {
      setNotice((current) => (current === message ? null : current));
    }, 4500);

    dispatchTrayNotification(
      critical ? 'Критическое оповещение исиSec' : 'Уведомление исиSec',
      message,
      critical,
    );
  };

  const handleToggleSetting = (key: keyof AppSettings) => {
    const currentVal = settings[key];
    if (typeof currentVal === 'boolean') {
      const nextVal = !currentVal;
      if (
        key === 'realtimeFsGuard' ||
        key === 'behavioralMonitor' ||
        key === 'ransomwareFolderShield' ||
        key === 'selfProtectionLocked'
      ) {
        const labels: Record<string, string> = {
          realtimeFsGuard: 'Файловый экран в реальном времени',
          behavioralMonitor: 'Поведенческий монитор и откат',
          ransomwareFolderShield: 'Защита папок от вымогателей',
          selfProtectionLocked: 'Самозащита службы DACL',
        };
        pushSystemEvent({
          category: 'service',
          severity: nextVal ? 'info' : 'critical',
          title: `${labels[key]}: ${nextVal ? 'включён' : 'приостановлен пользователем'}`,
          target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\isiSecService',
          processName: 'isiSec.exe',
          outcome: 'Изменено',
          targetSection: 'overview',
        });
      }
    }
    setSettings((prev) => {
      const current = prev[key];
      if (typeof current === 'boolean') {
        return { ...prev, [key]: !current };
      }
      return prev;
    });
  };

  const handleUpdateDatabases = async (
    reason: 'manual' | 'auto-activate' | 'background' = 'manual',
  ) => {
    const currentVer = dbVersionRef.current;
    setIsUpdatingDb(true);
    try {
      const result = await checkSignatureUpdatesInBackground(currentVer);
      if (result.updated && result.signatureVerified) {
        setSignatureDownloadInfo({
          signaturesAdded: result.signaturesAdded,
          targetVersion: result.newVersion,
        });
        await new Promise((resolve) => window.setTimeout(resolve, 2800));
        setDbVersion(result.newVersion);
        setLastDbUpdate(formatNow());
        pushSystemEvent({
          category: 'service',
          severity: 'info',
          title: `Обновление баз сигнатур до ${result.newVersion} (+${result.signaturesAdded})`,
          target: 'C:\\ProgramData\\isiSec\\Databases\\signatures.isdb',
          processName: 'isiSecUpdater.exe',
          outcome: 'Изменено',
          targetSection: 'settings',
        });
        const prefix =
          reason === 'manual'
            ? 'Базы SHA-256 и YARA-правила обновлены'
            : 'Фоновое обновление: загружена новая версия баз';
        notifyUser(
          `${prefix} до ${result.newVersion} (+${result.signaturesAdded} сигнатур, подпись Ed25519 подтверждена).`,
        );
      } else if (reason === 'manual') {
        notifyUser(`Установлена актуальная версия баз (${currentVer}).`);
      }
    } finally {
      setSignatureDownloadInfo(null);
      setIsUpdatingDb(false);
    }
  };

  useEffect(() => {
    if (!settings.autoUpdateEnabled) return;

    let startupTimer: number | undefined;
    if (!didInitialBgCheckRef.current) {
      didInitialBgCheckRef.current = true;
      startupTimer = window.setTimeout(() => {
        void handleUpdateDatabases('background');
      }, 2400);
    }

    const intervalTimer = window.setInterval(() => {
      void handleUpdateDatabases('background');
    }, 30 * 60 * 1000);

    return () => {
      if (startupTimer !== undefined) {
        window.clearTimeout(startupTimer);
      }
      window.clearInterval(intervalTimer);
    };
  }, [settings.autoUpdateEnabled]);

  const handleCheckQuarantineRetention = async (
    reason: 'timer' | 'activate' | 'manual' = 'timer',
  ) => {
    setIsCheckingQuarantineRetention(true);
    try {
      const result = await runBackgroundQuarantinePurgeCheck(
        quarantineItemsRef.current,
        QUARANTINE_RETENTION_DAYS,
      );
      const checkedAt = formatNow();
      setLastQuarantinePurgeCheck(checkedAt);

      if (result.expiredItems.length > 0) {
        const expiredIds = new Set(result.expiredItems.map((item) => item.id));
        const bridge = (window as unknown as {
          isiSecBridge?: { deleteQuarantine?: (id: string) => Promise<unknown> };
        }).isiSecBridge;

        for (const expired of result.expiredItems) {
          void bridge?.deleteQuarantine?.(expired.id);
        }

        setQuarantineItems((prev) => prev.filter((item) => !expiredIds.has(item.id)));
        setQuarantineLogs((prev) => [
          ...result.expiredItems.map((item, idx) => ({
            id: `ql-auto-${Date.now()}-${idx}`,
            timestamp: checkedAt,
            action: 'Автоочистка' as const,
            fileName: item.fileName,
            details: `Удалён фоновым таймером (срок хранения в карантине превысил ${QUARANTINE_RETENTION_DAYS} дн.)`,
          })),
          ...prev,
        ]);

        notifyUser(
          `Автоочистка карантина: удалено ${result.expiredItems.length} файл(ов) старше ${QUARANTINE_RETENTION_DAYS} дней.`,
        );
      } else if (reason === 'manual') {
        notifyUser(
          `Проверка срока хранения карантина завершена: объектов старше ${QUARANTINE_RETENTION_DAYS} дней не найдено.`,
        );
      }
    } finally {
      setIsCheckingQuarantineRetention(false);
    }
  };

  useEffect(() => {
    if (!settings.quarantineAutoPurge30d) return;
    void handleCheckQuarantineRetention('timer');
    const timer = window.setInterval(() => {
      void handleCheckQuarantineRetention('timer');
    }, 60 * 60 * 1000);
    return () => window.clearInterval(timer);
  }, [settings.quarantineAutoPurge30d]);

  const handleQuarantineResult = (result: FileScanResult) => {
    const id = `q-${Date.now()}`;
    const newItem: QuarantineItem = {
      id,
      fileName: result.fileName,
      originalPath: result.filePath,
      vaultFile: `C:\\ProgramData\\isiSec\\Quarantine\\${id}.isq`,
      sha256: result.sha256,
      threatName: result.threatName || 'Обнаруженная угроза',
      detectionLayer: result.detectionLayer || 'Эвристика',
      sizeBytes: result.sizeBytes,
      quarantinedAt: formatNow(),
      encryptedAlg: 'AES-256-GCM',
    };
    setQuarantineItems((prev) => [newItem, ...prev]);
    setQuarantineLogs((prev) => [
      {
        id: `ql-${Date.now()}`,
        timestamp: formatNow(),
        action: 'Изоляция',
        fileName: result.fileName,
        details: `Помещён в AES-256-GCM карантин (${newItem.detectionLayer})`,
      },
      ...prev,
    ]);
    pushSystemEvent({
      category: 'file-access',
      severity: 'critical',
      title: `Изоляция опасного файла в зашифрованное хранилище (${result.threatName || 'угроза'})`,
      target: result.filePath,
      processName: result.fileName,
      outcome: 'Изолировано',
      targetSection: 'quarantine',
    });
    void playAlertSound('threat', settings);
    notifyUser(`Файл «${result.fileName}» изолирован в карантин.`, true);
  };

  const handleRestoreQuarantine = (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target) return;
    setQuarantineItems((prev) => prev.filter((i) => i.id !== id));
    setQuarantineLogs((prev) => [
      {
        id: `ql-${Date.now()}`,
        timestamp: formatNow(),
        action: 'Восстановление',
        fileName: target.fileName,
        details: `Восстановлен в ${target.originalPath}`,
      },
      ...prev,
    ]);
    pushSystemEvent({
      category: 'file-access',
      severity: 'warning',
      title: `Восстановление изолированного файла из карантина`,
      target: target.originalPath,
      processName: 'isiSecService.exe',
      outcome: 'Разрешено',
      targetSection: 'quarantine',
    });
    notifyUser(`Файл «${target.fileName}» расшифрован и восстановлен.`);
  };

  const handleDeleteQuarantine = (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target) return;
    setQuarantineItems((prev) => prev.filter((i) => i.id !== id));
    setQuarantineLogs((prev) => [
      {
        id: `ql-${Date.now()}`,
        timestamp: formatNow(),
        action: 'Удаление',
        fileName: target.fileName,
        details: 'Файл перезаписан нулями и окончательно удалён',
      },
      ...prev,
    ]);
    pushSystemEvent({
      category: 'file-access',
      severity: 'warning',
      title: `Безвозвратное удаление контейнера угрозы из карантина`,
      target: target.vaultFile,
      processName: 'isiSecService.exe',
      outcome: 'Изменено',
      targetSection: 'quarantine',
    });
    notifyUser(`Файл «${target.fileName}» окончательно удалён.`);
  };

  const handleQuarantineCloudCheckComplete = (
    item: QuarantineItem,
    result: CloudHashCheckResult,
  ) => {
    const detections = result.malicious + result.suspicious;
    const verdictLabel = result.likelyFalsePositive
      ? 'вероятное ложноположительное срабатывание'
      : 'угроза подтверждена';
    setQuarantineLogs((prev) => [
      {
        id: `ql-${Date.now()}`,
        timestamp: formatNow(),
        action: 'Облачная проверка',
        fileName: item.fileName,
        details: `${result.provider}: ${detections}/${result.totalEngines} детектов (${verdictLabel})`,
      },
      ...prev,
    ]);
    notifyUser(
      `Облачная проверка «${item.fileName}» завершена: ${detections} из ${result.totalEngines} детектов.`,
      !result.likelyFalsePositive,
    );
  };

  const handleRestoreAndExcludeQuarantine = (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target) return;
    setQuarantineItems((prev) => prev.filter((i) => i.id !== id));
    setExclusions((prev) => {
      if (prev.some((e) => e.value.toLowerCase() === target.sha256.toLowerCase())) {
        return prev;
      }
      return [
        {
          id: `ex-${Date.now()}`,
          kind: 'SHA-256',
          value: target.sha256,
          addedAt: formatNow(),
        },
        ...prev,
      ];
    });
    setQuarantineLogs((prev) => [
      {
        id: `ql-${Date.now()}`,
        timestamp: formatNow(),
        action: 'Восстановление',
        fileName: target.fileName,
        details: `Восстановлен в ${target.originalPath}; SHA-256 добавлен в исключения как ложноположительное`,
      },
      ...prev,
    ]);
    notifyUser(
      `Файл «${target.fileName}» восстановлен, а его SHA-256 добавлен в исключения.`,
    );
  };

  const handleRecordScanSession = (
    mode: ScanHistoryEntry['mode'],
    filesChecked: number,
    threatsFound: number,
    durationSec: number,
  ) => {
    setScanHistory((prev) => [
      {
        id: `sh-${Date.now()}`,
        date: formatNow(),
        mode,
        durationSec,
        filesChecked,
        threatsFound,
        status: threatsFound > 0 ? 'Угрозы изолированы' : 'Завершено',
      },
      ...prev,
    ]);
    void playAlertSound(threatsFound > 0 ? 'threat' : 'scan_complete', settings);
  };

  const handleSimulateRansomwareRollback = () => {
    const event: BehavioralEvent = {
      id: `be-${Date.now()}`,
      timestamp: formatNow(),
      processName: 'crypt_sim_test.exe',
      pid: Math.floor(3000 + Math.random() * 5000),
      action: 'Массовое высокоэнтропийное изменение 5 файлов в папке «Документы»',
      rollbackCount: 5,
      blocked: true,
    };
    setBehavioralEvents((prev) => [event, ...prev]);
    pushSystemEvent({
      category: 'file-access',
      severity: 'critical',
      title: 'Блокировка массового шифрования и откат 5 критических файлов',
      target: 'C:\\Users\\Пользователь\\Documents\\*',
      processName: event.processName,
      outcome: 'Заблокировано',
      targetSection: 'realtime',
    });
    void playAlertSound('threat', settings);
    notifyUser(
      'Поведенческий монитор заблокировал процесс crypt_sim_test.exe и откатил 5 файлов.',
      true,
    );
  };

  const handleTestWebUrl = (url: string) => {
    if (!settings.webExtensionShield) {
      return { blocked: false };
    }
    const lower = url.toLowerCase();
    const matched = webBlocklist.find((entry) => lower.includes(entry.domain.toLowerCase()));
    if (matched) {
      setWebLogs((prev) => [
        {
          id: `wl-${Date.now()}`,
          timestamp: formatNow(),
          url,
          category: matched.category,
          browser: 'Microsoft Edge / Chrome',
          blocked: true,
        },
        ...prev,
      ]);
      return { blocked: true, matchedDomain: matched.domain, category: matched.category };
    }
    return { blocked: false };
  };

  const handleToggleFirewallRule = (id: string) => {
    const target = firewallRules.find((r) => r.id === id);
    if (!target) return;
    const nextBlocked = !target.blockInbound;
    setFirewallRules((prev) =>
      prev.map((rule) =>
        rule.id === id
          ? {
              ...rule,
              blockInbound: nextBlocked,
              lastActivity: nextBlocked ? formatNow() : 'Активно сейчас',
            }
          : rule,
      ),
    );
    const bridge = (window as unknown as {
      isiSecBridge?: {
        setFirewallRule?: (processName: string, blockInbound: boolean) => Promise<void>;
      };
    }).isiSecBridge;
    void bridge?.setFirewallRule?.(target.processName, nextBlocked);
    pushSystemEvent({
      category: 'service',
      severity: nextBlocked ? 'info' : 'warning',
      title: `Сетевой экран: входящие соединения для ${target.appName} ${
        nextBlocked ? 'заблокированы' : 'разрешены'
      }`,
      target: target.exePath,
      processName: target.processName,
      outcome: nextBlocked ? 'Заблокировано' : 'Разрешено',
      targetSection: 'settings',
    });
    notifyUser(
      `Сетевой экран: входящие для «${target.appName}» ${
        nextBlocked ? 'заблокированы' : 'разрешены'
      }.`,
    );
  };

  const handleAddFirewallRule = (appName: string, exePath: string, portProtocol: string) => {
    const segments = exePath.split(/[/\\]/).filter(Boolean);
    const processName = segments[segments.length - 1] || 'app.exe';
    const newRule: FirewallAppRule = {
      id: `fw-${Date.now()}`,
      appName,
      exePath,
      processName,
      portProtocol,
      activeInboundConnections: 1,
      rxBytesPerSec: 12_400,
      blockInbound: true,
      lastActivity: formatNow(),
      custom: true,
    };
    setFirewallRules((prev) => [newRule, ...prev]);
    pushSystemEvent({
      category: 'service',
      severity: 'info',
      title: `Сетевой экран: добавлена блокировка входящих для ${appName}`,
      target: exePath,
      processName,
      outcome: 'Заблокировано',
      targetSection: 'settings',
    });
    notifyUser(`Добавлено правило сетевого экрана: входящие для «${appName}» заблокированы.`);
  };

  const handleRemoveFirewallRule = (id: string) => {
    const target = firewallRules.find((r) => r.id === id);
    setFirewallRules((prev) => prev.filter((r) => r.id !== id));
    if (target) {
      notifyUser(`Правило сетевого экрана для «${target.appName}» удалено.`);
    }
  };

  const handleMinimizeToTray = () => {
    const bridge = (window as unknown as {
      isiSecBridge?: { minimizeToTray?: () => Promise<boolean> };
    }).isiSecBridge;
    if (bridge?.minimizeToTray) {
      void bridge.minimizeToTray();
    } else {
      setIsMinimizedToTray(true);
      setTrayMenuOpen(false);
    }
  };

  const handleUpdateSettingsWithAutostart = (patch: Partial<AppSettings>) => {
    const autoUpdateChanged = 'autoUpdateEnabled' in patch;
    const turningOnAutoUpdate =
      autoUpdateChanged && patch.autoUpdateEnabled === true && !settings.autoUpdateEnabled;

    setSettings((prev) => ({ ...prev, ...patch }));

    if ('autostartEnabled' in patch || 'autostartMinimized' in patch) {
      const nextEnabled =
        'autostartEnabled' in patch ? Boolean(patch.autostartEnabled) : settings.autostartEnabled;
      const nextMinimized =
        'autostartMinimized' in patch
          ? Boolean(patch.autostartMinimized)
          : settings.autostartMinimized;
      const bridge = (window as unknown as {
        isiSecBridge?: {
          setAutostart?: (enabled: boolean, startMinimized: boolean) => Promise<unknown>;
        };
      }).isiSecBridge;
      void bridge?.setAutostart?.(nextEnabled, nextMinimized);
      pushSystemEvent({
        category: 'autostart',
        severity: nextEnabled ? 'warning' : 'critical',
        title: nextEnabled
          ? `Изменение параметра автозапуска Windows (${nextMinimized ? 'свёрнуто в трей' : 'обычный запуск'})`
          : 'Удаление записи автозапуска исиSec из реестра Windows',
        target: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\isiSecDesktop',
        processName: 'isiSec.exe',
        outcome: 'Изменено',
        targetSection: 'settings',
      });
      notifyUser(
        nextEnabled
          ? `Автозапуск Windows активирован в реестре (${nextMinimized ? 'свёрнуто в трей' : 'обычный запуск'}).`
          : 'Параметр автозапуска удалён из реестра Windows.',
      );
    }

    if ('scanSchedule' in patch && patch.scanSchedule) {
      notifyUser(
        patch.scanSchedule.enabled
          ? `Расписание сканирования сохранено (${patch.scanSchedule.frequency === 'daily' ? 'ежедневно' : 'еженедельно'} в ${patch.scanSchedule.time}).`
          : 'Плановое сканирование по расписанию отключено.',
      );
    }

    if (autoUpdateChanged) {
      void syncAutoUpdatePreference(Boolean(patch.autoUpdateEnabled));
      if (turningOnAutoUpdate) {
        void handleUpdateDatabases('auto-activate');
      } else if (patch.autoUpdateEnabled === false) {
        notifyUser('Автоматическое обновление баз сигнатур отключено.');
      }
    }

    if ('quarantineAutoPurge30d' in patch) {
      const enabled = Boolean(patch.quarantineAutoPurge30d);
      void syncQuarantineAutoPurgePreference(enabled, QUARANTINE_RETENTION_DAYS);
      notifyUser(
        enabled
          ? `Включена фоновая автоочистка карантина для файлов старше ${QUARANTINE_RETENTION_DAYS} дней.`
          : 'Автоматическое удаление файлов из карантина старше 30 дней отключено.',
      );
    }

    if ('themeMode' in patch || 'themeSchedule' in patch) {
      const nextMode = patch.themeMode ?? settings.themeMode;
      const nextThemeSchedule = patch.themeSchedule ?? settings.themeSchedule;
      if (nextMode === 'schedule') {
        setTheme(resolveThemeForTime(nextThemeSchedule));
        if ('themeMode' in patch && patch.themeMode === 'schedule') {
          notifyUser(
            `Переключение темы по расписанию включено (день с ${nextThemeSchedule.dayStart}, ночь с ${nextThemeSchedule.nightStart}).`,
          );
        } else if ('themeSchedule' in patch) {
          notifyUser(
            `Расписание темы обновлено: светлая с ${nextThemeSchedule.dayStart}, тёмная с ${nextThemeSchedule.nightStart}.`,
          );
        }
      } else if ('themeMode' in patch && patch.themeMode === 'manual') {
        notifyUser('Переключено на ручной выбор темы оформления.');
      }
    }
  };

  const handleToggleTheme = () => {
    const nextTheme: AppTheme = theme === 'light' ? 'dark' : 'light';
    setTheme(nextTheme);
    if (settings.themeMode === 'schedule') {
      setSettings((prev) => ({ ...prev, themeMode: 'manual' }));
      notifyUser(
        `Автопереключение темы отключено — выбрана ${nextTheme === 'dark' ? 'тёмная' : 'светлая'} тема вручную.`,
      );
    }
  };

  const handleRunScheduledScanNow = () => {
    const stamp = formatNow();
    const modeLabel =
      settings.scanSchedule.scanMode === 'full'
        ? 'Полное'
        : settings.scanSchedule.scanMode === 'custom'
          ? 'Выборочное'
          : 'Быстрое';
    const filesCount =
      settings.scanSchedule.scanMode === 'full'
        ? 128450
        : settings.scanSchedule.scanMode === 'custom'
          ? 1120
          : 4650;
    handleRecordScanSession(modeLabel, filesCount, 0, 12);
    setSettings((prev) => ({
      ...prev,
      scanSchedule: { ...prev.scanSchedule, lastRunAt: stamp },
    }));
    notifyUser(
      `Проверка по расписанию (${modeLabel.toLowerCase()}, квота ЦП ≤ ${settings.scanSchedule.cpuCapPercent}%) завершена.`,
    );
  };

  const handleToggleDeferScheduledScans = () => {
    const next = !settings.scanSchedule.deferDuringGamingDnd;
    setSettings((prev) => ({
      ...prev,
      scanSchedule: { ...prev.scanSchedule, deferDuringGamingDnd: next },
    }));
    notifyUser(
      next
        ? 'Плановые сканирования будут автоматически отложены при активном Игровом режиме.'
        : 'Откладывание плановых сканирований в Игровом режиме отключено.',
    );
  };

  const handleSmartThresholdAlert = (alert: SmartThresholdAlertPayload) => {
    const attrPreview = alert.violatedAttributes
      .map((a) => `${a.id}: ${a.rawValue} (норма ${a.thresholdLabel})`)
      .join(', ');
    pushSystemEvent({
      category: 'service',
      severity: 'critical',
      title: alert.isSimulatedTest
        ? `Тест контроля S.M.A.R.T.: превышен критический порог (${attrPreview})`
        : `Риск выхода накопителя из строя: превышен критический порог S.M.A.R.T. (${attrPreview})`,
      target: `${alert.driveModel} (${alert.mountLabel})`,
      processName: 'isiSecSmartMonitor.sys',
      outcome: 'Превышен порог',
      targetSection: 'overview',
    });
    void playAlertSound('threat', settings);
    notifyUser(alert.summary, true);
  };

  if (isMinimizedToTray) {
    return (
      <SystemTrayOverlay
        isMinimized={true}
        trayMenuOpen={trayMenuOpen}
        settings={settings}
        dbVersion={dbVersion}
        quarantineCount={quarantineItems.length}
        trayNotification={trayToast}
        onDismissTrayNotification={() => setTrayToast(null)}
        onRestoreWindow={() => {
          setIsMinimizedToTray(false);
          setTrayMenuOpen(false);
        }}
        onToggleTrayMenu={() => setTrayMenuOpen((v) => !v)}
        onCloseTrayMenu={() => setTrayMenuOpen(false)}
        onQuickScanFromTray={() => {
          setIsMinimizedToTray(false);
          setActiveSection('scanner');
        }}
        onToggleSetting={handleToggleSetting}
        onUpdateDatabases={() => void handleUpdateDatabases('manual')}
      />
    );
  }

  return (
    <div className="min-h-screen flex bg-[#F3F6FA] dark:bg-[#13161C] text-slate-900 dark:text-slate-100">
      <SystemTrayOverlay
        isMinimized={false}
        trayMenuOpen={trayMenuOpen}
        settings={settings}
        dbVersion={dbVersion}
        quarantineCount={quarantineItems.length}
        trayNotification={trayToast}
        onDismissTrayNotification={() => setTrayToast(null)}
        onRestoreWindow={() => setTrayMenuOpen(false)}
        onToggleTrayMenu={() => setTrayMenuOpen((v) => !v)}
        onCloseTrayMenu={() => setTrayMenuOpen(false)}
        onQuickScanFromTray={() => setActiveSection('scanner')}
        onToggleSetting={handleToggleSetting}
        onUpdateDatabases={() => void handleUpdateDatabases('manual')}
      />

      {/* Боковая панель (Desktop) */}
      <div className="hidden lg:flex">
        <Sidebar
          activeSection={activeSection}
          onSelectSection={setActiveSection}
          theme={theme}
          themeMode={settings.themeMode}
          onToggleTheme={handleToggleTheme}
          gamingDnd={settings.gamingDndMode}
          onToggleDnd={() => handleToggleSetting('gamingDndMode')}
          quarantineCount={quarantineItems.length}
          onMinimizeToTray={handleMinimizeToTray}
          onOpenTrayMenu={() => setTrayMenuOpen((v) => !v)}
        />
      </div>

      {/* Боковая панель (Mobile drawer) */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="relative z-10 flex">
            <Sidebar
              activeSection={activeSection}
              onSelectSection={(sec) => {
                setActiveSection(sec);
                setMobileMenuOpen(false);
              }}
              theme={theme}
              themeMode={settings.themeMode}
              onToggleTheme={handleToggleTheme}
              gamingDnd={settings.gamingDndMode}
              onToggleDnd={() => handleToggleSetting('gamingDndMode')}
              quarantineCount={quarantineItems.length}
              onMinimizeToTray={() => {
                setMobileMenuOpen(false);
                handleMinimizeToTray();
              }}
              onOpenTrayMenu={() => {
                setMobileMenuOpen(false);
                setTrayMenuOpen(true);
              }}
            />
          </div>
          <div
            className="flex-1 bg-black/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      {/* Основной рабочий экран */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-6 border-b border-slate-200/90 dark:border-slate-800 bg-white/80 dark:bg-[#171A21]/90 backdrop-blur-md flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Открыть меню"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display text-base font-semibold text-slate-900 dark:text-slate-50 truncate">
              {SECTION_TITLES[activeSection]}
            </h1>
          </div>

          {isUpdatingDb ? (
            <button
              type="button"
              onClick={() => setActiveSection('settings')}
              role="status"
              aria-live="polite"
              title="Идёт фоновая проверка и загрузка новых сигнатур баз"
              className="flex items-center gap-2 text-xs font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline whitespace-nowrap shrink-0"
            >
              <span
                className="w-2.5 h-2.5 rounded-full bg-[#0067C0] dark:bg-[#4CC2FF] signature-blink-blue shrink-0"
                aria-hidden="true"
              />
              <CloudDownload className="w-4 h-4 signature-blink-blue shrink-0" />
              <span className="tabular-nums">
                {signatureDownloadInfo
                  ? `Новые сигнатуры (+${signatureDownloadInfo.signaturesAdded}): загрузка ${signatureDownloadInfo.targetVersion}...`
                  : 'Проверка новых сигнатур баз...'}
              </span>
            </button>
          ) : (
            <div className="hidden md:flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              <span>Служба SYSTEM активна</span>
              <span aria-hidden="true">·</span>
              <span>ЦП в фоне &le; 15%</span>
            </div>
          )}

          <button
            type="button"
            onClick={() => setActiveSection('scanner')}
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#0067C0] hover:bg-[#005BA8] dark:bg-[#0078D4] text-white flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            <span>Сканер угроз</span>
          </button>
        </header>

        <main className="flex-1 p-6 max-w-6xl w-full mx-auto space-y-5 overflow-y-auto">
          {notice && (
            <div className="rounded-xl bg-white dark:bg-[#1C2028] border border-[#0067C0]/40 dark:border-[#4CC2FF]/40 px-4 py-3 flex items-center justify-between gap-4 text-xs text-slate-800 dark:text-slate-100">
              <span>{notice}</span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                aria-label="Закрыть уведомление"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {activeSection === 'overview' && (
            <DashboardView
              settings={settings}
              onToggleSetting={handleToggleSetting}
              onToggleDeferScheduledScans={handleToggleDeferScheduledScans}
              onNavigate={(sec) => {
                if (sec !== 'quarantine') setFocusedQuarantineId(null);
                setActiveSection(sec);
              }}
              onStartQuickScan={() => setActiveSection('scanner')}
              onUpdateDatabases={() => void handleUpdateDatabases('manual')}
              dbVersion={dbVersion}
              lastDbUpdate={lastDbUpdate}
              isUpdatingDb={isUpdatingDb}
              quarantineCount={quarantineItems.length}
              quarantineItems={quarantineItems}
              behavioralEvents={behavioralEvents}
              webLogs={webLogs}
              webBlockedCount={webLogs.length}
              scanHistory={scanHistory}
              systemEvents={systemEvents}
              onInspectQuarantine={(itemId) => {
                setFocusedQuarantineId(itemId ?? null);
                setActiveSection('quarantine');
              }}
              onSmartThresholdAlert={handleSmartThresholdAlert}
            />
          )}

          {activeSection === 'scanner' && (
            <ScannerView
              sensitivity={settings.sensitivity}
              cloudOptIn={settings.cloudHashOptIn}
              exclusions={exclusions.map((e) => e.value)}
              trustedCertificates={trustedCertificates}
              onQuarantineResult={handleQuarantineResult}
              onAddExclusion={(value) => {
                setExclusions((prev) => [
                  { id: `ex-${Date.now()}`, kind: 'Путь', value, addedAt: formatNow() },
                  ...prev,
                ]);
                notifyUser(`Путь добавлен в исключения: ${value}`);
              }}
              onRecordScanSession={handleRecordScanSession}
            />
          )}

          {activeSection === 'realtime' && (
            <RealtimeShieldView
              fsGuardEnabled={settings.realtimeFsGuard}
              behavioralEnabled={settings.behavioralMonitor}
              ransomwareShieldEnabled={settings.ransomwareFolderShield}
              protectedFolders={protectedFolders}
              trustedApps={trustedApps}
              behavioralEvents={behavioralEvents}
              onToggleFolder={(id) => {
                const target = protectedFolders.find((f) => f.id === id);
                setProtectedFolders((prev) =>
                  prev.map((f) => (f.id === id ? { ...f, enabled: !f.enabled } : f)),
                );
                if (target) {
                  pushSystemEvent({
                    category: 'file-access',
                    severity: target.enabled ? 'critical' : 'info',
                    title: `${target.enabled ? 'Снята' : 'Включена'} защита критической папки «${target.label}»`,
                    target: target.path,
                    processName: 'isiSec.exe',
                    outcome: 'Изменено',
                    targetSection: 'realtime',
                  });
                }
              }}
              onAddFolder={(path, label) => {
                setProtectedFolders((prev) => [
                  { id: `pf-${Date.now()}`, path, label, enabled: true },
                  ...prev,
                ]);
                pushSystemEvent({
                  category: 'file-access',
                  severity: 'info',
                  title: `Добавлена защищённая от шифровальщиков папка «${label}»`,
                  target: path,
                  processName: 'isiSec.exe',
                  outcome: 'Изменено',
                  targetSection: 'realtime',
                });
              }}
              onRemoveFolder={(id) =>
                setProtectedFolders((prev) => prev.filter((f) => f.id !== id))
              }
              onAddTrustedApp={(name, exePath) =>
                setTrustedApps((prev) => [
                  {
                    id: `ta-${Date.now()}`,
                    name,
                    exePath,
                    sha256Prefix: 'проверено...',
                    addedAt: formatNow(),
                  },
                  ...prev,
                ])
              }
              onRemoveTrustedApp={(id) =>
                setTrustedApps((prev) => prev.filter((a) => a.id !== id))
              }
              onSimulateRansomwareRollback={handleSimulateRansomwareRollback}
            />
          )}

          {activeSection === 'quarantine' && (
            <QuarantineView
              items={quarantineItems}
              logs={quarantineLogs}
              onRestore={handleRestoreQuarantine}
              onDelete={handleDeleteQuarantine}
              onCloudCheckComplete={handleQuarantineCloudCheckComplete}
              onRestoreAndExclude={handleRestoreAndExcludeQuarantine}
              focusedItemId={focusedQuarantineId}
              onClearFocus={() => setFocusedQuarantineId(null)}
            />
          )}

          {activeSection === 'web' && (
            <WebProtectionView
              webShieldEnabled={settings.webExtensionShield}
              onToggleWebShield={() => handleToggleSetting('webExtensionShield')}
              blocklist={webBlocklist}
              webLogs={webLogs}
              onAddDomain={(domain) =>
                setWebBlocklist((prev) => [
                  {
                    id: `wb-${Date.now()}`,
                    domain,
                    category: 'Пользовательский',
                    addedAt: formatNow(),
                  },
                  ...prev,
                ])
              }
              onRemoveDomain={(id) =>
                setWebBlocklist((prev) => prev.filter((d) => d.id !== id))
              }
              onTestUrl={handleTestWebUrl}
            />
          )}

          {activeSection === 'reports' && (
            <ReportsView
              scanHistory={scanHistory}
              quarantineItems={quarantineItems}
              quarantineLogs={quarantineLogs}
              behavioralEvents={behavioralEvents}
              systemEvents={systemEvents}
              webBlockedCount={webLogs.length}
              behavioralBlockedCount={behavioralEvents.length}
            />
          )}

          {activeSection === 'settings' && (
            <SettingsView
              settings={settings}
              theme={theme}
              onChangeTheme={(nextTheme) => {
                setTheme(nextTheme);
                setSettings((prev) => ({ ...prev, themeMode: 'manual' }));
              }}
              onUpdateSettings={handleUpdateSettingsWithAutostart}
              onRunScheduledNow={handleRunScheduledScanNow}
              dbVersion={dbVersion}
              lastDbUpdate={lastDbUpdate}
              isUpdatingDb={isUpdatingDb}
              onCheckUpdatesNow={() => void handleUpdateDatabases('manual')}
              quarantineCount={quarantineItems.length}
              expiredQuarantineCount={
                findExpiredQuarantineItems(
                  quarantineItems,
                  Date.now(),
                  QUARANTINE_RETENTION_DAYS,
                ).length
              }
              lastQuarantinePurgeCheck={lastQuarantinePurgeCheck}
              isCheckingQuarantineRetention={isCheckingQuarantineRetention}
              onCheckQuarantineRetentionNow={() => void handleCheckQuarantineRetention('manual')}
              exclusions={exclusions}
              onAddExclusion={(kind, value) =>
                setExclusions((prev) => [
                  { id: `ex-${Date.now()}`, kind, value, addedAt: formatNow() },
                  ...prev,
                ])
              }
              onRemoveExclusion={(id) =>
                setExclusions((prev) => prev.filter((e) => e.id !== id))
              }
              trustedCertificates={trustedCertificates}
              onAddTrustedCertificate={(cert) => {
                setTrustedCertificates((prev) => [cert, ...prev]);
                void syncTrustedCertificateWithService('add', cert);
                notifyUser(
                  `Сертификат «${cert.subjectCn}» добавлен в доверенное хранилище PKI.`,
                );
              }}
              onToggleTrustedCertificate={(id) => {
                setTrustedCertificates((prev) =>
                  prev.map((c) => {
                    if (c.id !== id) return c;
                    const updated = { ...c, enabled: !c.enabled };
                    void syncTrustedCertificateWithService('toggle', updated);
                    return updated;
                  }),
                );
              }}
              onRemoveTrustedCertificate={(id) => {
                const target = trustedCertificates.find((c) => c.id === id);
                setTrustedCertificates((prev) => prev.filter((c) => c.id !== id));
                if (target) {
                  void syncTrustedCertificateWithService('remove', target);
                  notifyUser(`Сертификат «${target.subjectCn}» удалён из доверенных.`);
                }
              }}
              webBlockedCount={webLogs.length}
              firewallRules={firewallRules}
              onToggleFirewallRule={handleToggleFirewallRule}
              onAddFirewallRule={handleAddFirewallRule}
              onRemoveFirewallRule={handleRemoveFirewallRule}
              onTestInfoNotification={() =>
                notifyUser(
                  `Тестовое информационное сообщение: базы ${dbVersion} актуальны, защита работает в штатном режиме.`,
                  false,
                )
              }
              onTestTrayNotification={() =>
                dispatchTrayNotification(
                  'исиSec · Системный трей',
                  'Демонстрационное уведомление в области уведомлений Windows работает корректно.',
                  false,
                )
              }
            />
          )}

          {activeSection === 'architecture' && <ArchitectureView />}
        </main>
      </div>
    </div>
  );
}
