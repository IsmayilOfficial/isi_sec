import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CloudDownload,
  Menu,
  ScanSearch,
  X,
} from 'lucide-react';
import { ArchitectureView } from './components/ArchitectureView';
import { DashboardView } from './components/DashboardView';
import { QuarantineView } from './components/QuarantineView';
import { RealtimeShieldView } from './components/RealtimeShieldView';
import { ReportsView } from './components/ReportsView';
import { ScannerView } from './components/ScannerView';
import { SettingsView } from './components/SettingsView';
import { Sidebar } from './components/Sidebar';
import { SystemTrayOverlay } from './components/SystemTrayOverlay';
import { TamperPinModal } from './components/TamperPinModal';
import { WebProtectionView } from './components/WebProtectionView';
import {
  INITIAL_BEHAVIORAL_EVENTS,
  INITIAL_EXCLUSIONS,
  INITIAL_FIREWALL_RULES,
  INITIAL_PROTECTED_FOLDERS,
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
import {
  deleteQuarantineViaService,
  fetchQuarantineFromService,
  hasDesktopServiceBridge,
  quarantineFileViaService,
} from './utils/quarantineService';
import {
  dismissRealtimeAlertViaService,
  fetchRealtimeAlertsFromService,
  hasRealtimeServiceBridge,
  syncWatchRootsViaService,
  type RealtimeDetectionAlert,
} from './utils/realtimeService';
import { resolveThemeForTime, shouldTriggerScheduledScan } from './utils/scheduleUtils';
import { playAlertSound } from './utils/soundAlerts';
import {
  checkSignatureUpdatesInBackground,
  fetchServiceSignatureStatus,
  hasUpdaterServiceBridge,
  rollbackSignatureDatabase,
  syncAutoUpdatePreference,
} from './utils/updaterClient';
import {
  isProtectedSystemPath,
  isValidQuarantineId,
  sanitizeFirewallRulesFromStorage,
  sanitizeSettingsFromStorage,
  sanitizeTrustedCertsFromStorage,
  scrubSensitiveTamperKeysFromStorage,
} from './utils/storageSecurity';
import {
  authorizeProtectedOperation,
  configureTamperPin,
  fetchTamperStatus,
  setTamperProtectionEnabled,
} from './utils/tamperProtection';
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
  TamperActionDescriptor,
  TamperOperationResult,
  TamperStatus,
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
      return sanitizeSettingsFromStorage(JSON.parse(saved), INITIAL_SETTINGS);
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

  const isDemoMode = !hasDesktopServiceBridge();
  const [quarantineItems, setQuarantineItems] = useState<QuarantineItem[]>([]);
  const quarantineItemsRef = useRef<QuarantineItem[]>(quarantineItems);
  quarantineItemsRef.current = quarantineItems;

  const [quarantineLogs, setQuarantineLogs] = useState<QuarantineLogEntry[]>([]);
  const [quarantineServiceStatus, setQuarantineServiceStatus] = useState<
    'loading' | 'connected' | 'unavailable' | 'error'
  >(() => (hasDesktopServiceBridge() ? 'loading' : 'unavailable'));
  const [quarantineServiceError, setQuarantineServiceError] = useState<string | null>(null);
  const [quarantineBusyId, setQuarantineBusyId] = useState<string | null>(null);
  const [watchedRoots, setWatchedRoots] = useState<string[]>([]);
  const [realtimeAlerts, setRealtimeAlerts] = useState<RealtimeDetectionAlert[]>([]);
  const [realtimeWatcherEnabled, setRealtimeWatcherEnabled] = useState<boolean>(true);
  const [realtimeServiceStatus, setRealtimeServiceStatus] = useState<
    'loading' | 'connected' | 'unavailable' | 'error'
  >(() => (hasRealtimeServiceBridge() ? 'loading' : 'unavailable'));
  const [realtimeServiceError, setRealtimeServiceError] = useState<string | null>(null);
  const [busyRealtimeAlertId, setBusyRealtimeAlertId] = useState<string | null>(null);
  const seenPendingAlertIdsRef = useRef<Set<string>>(new Set());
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
      return saved
        ? sanitizeTrustedCertsFromStorage(JSON.parse(saved), INITIAL_TRUSTED_CERTIFICATES)
        : INITIAL_TRUSTED_CERTIFICATES;
    } catch {
      return INITIAL_TRUSTED_CERTIFICATES;
    }
  });
  const [firewallRules, setFirewallRules] = useState<FirewallAppRule[]>(() => {
    try {
      const saved = localStorage.getItem('isisec_firewall_rules');
      return saved
        ? sanitizeFirewallRulesFromStorage(JSON.parse(saved), INITIAL_FIREWALL_RULES)
        : INITIAL_FIREWALL_RULES;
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

  const [dbVersion, setDbVersion] = useState(() =>
    hasDesktopServiceBridge() ? 'Ожидание службы...' : 'DEMO · Встроенная YARA-X',
  );
  const dbVersionRef = useRef(dbVersion);
  dbVersionRef.current = dbVersion;
  const [lastDbUpdate, setLastDbUpdate] = useState(() =>
    hasDesktopServiceBridge() ? 'Ожидание проверки' : 'Нет связи (DEMO)',
  );
  const [isUpdatingDb, setIsUpdatingDb] = useState(false);
  const [isRollingBackDb, setIsRollingBackDb] = useState(false);
  const [signatureStats, setSignatureStats] = useState<{
    sequence?: number;
    signaturesTotal?: number;
    yaraRulesTotal?: number;
    feedConfigured?: boolean | null;
    error?: string | null;
  }>({});
  const didInitialBgCheckRef = useRef(false);
  const [lastQuarantinePurgeCheck, setLastQuarantinePurgeCheck] = useState<string | null>(null);
  const [isCheckingQuarantineRetention, setIsCheckingQuarantineRetention] = useState(false);
  const [focusedQuarantineId, setFocusedQuarantineId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [trayToast, setTrayToast] = useState<TrayNotificationToast | null>(null);
  const trayToastTimerRef = useRef<number | null>(null);
  const [isMinimizedToTray, setIsMinimizedToTray] = useState(false);
  const [trayMenuOpen, setTrayMenuOpen] = useState(false);
  const [autoTriggerQuickScan, setAutoTriggerQuickScan] = useState(false);

  const [tamperStatus, setTamperStatus] = useState<TamperStatus>({
    configured: false,
    enabled: false,
    lockedOut: false,
    lockoutRemainingSecs: 0,
    failedAttempts: 0,
    freeAttemptsRemaining: 3,
    nextBackoffSecs: 0,
    kdf: 'Argon2id',
    storage: 'SQLite',
    source: 'memory-preview',
  });
  const tamperStatusRef = useRef<TamperStatus>(tamperStatus);
  tamperStatusRef.current = tamperStatus;

  const [pendingTamperOp, setPendingTamperOp] = useState<{
    descriptor: TamperActionDescriptor;
    executeWithPin: (pin?: string) => Promise<TamperOperationResult>;
  } | null>(null);
  const [tamperModalError, setTamperModalError] = useState<string | null>(null);
  const [isTamperSubmitting, setIsTamperSubmitting] = useState(false);

  const refreshQuarantineFromService = async () => {
    if (!hasDesktopServiceBridge()) {
      setQuarantineItems([]);
      setQuarantineLogs([]);
      setQuarantineServiceStatus('unavailable');
      setQuarantineServiceError(
        'Системная служба Windows (isiSecService) недоступна в браузерном предпросмотре DEMO.',
      );
      return;
    }

    setQuarantineServiceStatus((prev) => (prev === 'connected' ? prev : 'loading'));
    const res = await fetchQuarantineFromService();
    if (res.ok) {
      setQuarantineItems(res.items);
      setQuarantineLogs(res.logs);
      setQuarantineServiceStatus('connected');
      setQuarantineServiceError(null);
    } else if (res.unavailable) {
      setQuarantineItems([]);
      setQuarantineLogs([]);
      setQuarantineServiceStatus('unavailable');
      setQuarantineServiceError(res.error ?? null);
    } else {
      setQuarantineItems([]);
      setQuarantineLogs([]);
      setQuarantineServiceStatus('error');
      setQuarantineServiceError(
        res.error ?? 'Не удалось получить список карантина от службы Windows.',
      );
    }
  };

  const refreshRealtimeAlerts = async () => {
    if (!hasRealtimeServiceBridge()) {
      setWatchedRoots([]);
      setRealtimeAlerts([]);
      setRealtimeServiceStatus('unavailable');
      setRealtimeServiceError(
        'Системный наблюдатель ФС (isiSecService) недоступен в браузерном режиме DEMO.',
      );
      return;
    }

    setRealtimeServiceStatus((prev) => (prev === 'connected' ? prev : 'loading'));
    const res = await fetchRealtimeAlertsFromService();
    if (res.ok) {
      setRealtimeWatcherEnabled(res.enabled);
      setWatchedRoots(res.watchedRoots);
      setRealtimeAlerts(res.alerts);
      setRealtimeServiceStatus('connected');
      setRealtimeServiceError(null);

      const newPending = res.alerts.filter(
        (a) => a.status === 'pending' && !seenPendingAlertIdsRef.current.has(a.id),
      );
      if (newPending.length > 0) {
        for (const alert of newPending) {
          seenPendingAlertIdsRef.current.add(alert.id);
        }
        const latest = newPending[0];
        void playAlertSound('threat', settings);
        notifyUser(
          `Обнаружена угроза «${latest.threatName}» в файле «${latest.fileName}». Файл не удалён — рекомендуем поместить в карантин.`,
          true,
        );
      }
    } else if (res.unavailable) {
      setRealtimeServiceStatus('unavailable');
      setRealtimeServiceError(res.error ?? null);
    } else {
      setRealtimeServiceStatus('error');
      setRealtimeServiceError(
        res.error ?? 'Не удалось получить статус наблюдателя ФС от службы.',
      );
    }
  };

  const refreshRealtimeAlertsRef = useRef(refreshRealtimeAlerts);
  refreshRealtimeAlertsRef.current = refreshRealtimeAlerts;

  useEffect(() => {
    scrubSensitiveTamperKeysFromStorage();
    localStorage.removeItem('isisec_quarantine');
    let cancelled = false;
    void refreshQuarantineFromService();
    if (hasRealtimeServiceBridge()) {
      void syncWatchRootsViaService().finally(() => {
        if (!cancelled) void refreshRealtimeAlertsRef.current();
      });
    } else {
      void refreshRealtimeAlertsRef.current();
    }
    void fetchTamperStatus().then((st) => {
      if (!cancelled) setTamperStatus(st);
    });
    if (hasUpdaterServiceBridge()) {
      void fetchServiceSignatureStatus().then((sig) => {
        if (cancelled) return;
        if (sig.ok) {
          if (sig.dbVersion) setDbVersion(sig.dbVersion);
          setSignatureStats((prev) => ({
            ...prev,
            sequence: sig.sequence,
            signaturesTotal: sig.signaturesTotal,
            yaraRulesTotal: sig.yaraRulesTotal,
            error: null,
          }));
        } else {
          setSignatureStats((prev) => ({
            ...prev,
            error: sig.error ?? 'Служба сигнатур недоступна.',
          }));
        }
      });
    }
    const timer = window.setInterval(() => {
      void fetchTamperStatus().then((st) => {
        if (!cancelled) setTamperStatus(st);
      });
    }, 5000);
    const rtTimer = window.setInterval(() => {
      if (!cancelled && hasRealtimeServiceBridge()) {
        void refreshRealtimeAlertsRef.current();
      }
    }, 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.clearInterval(rtTimer);
    };
  }, []);

  useEffect(() => {
    if (!tamperStatus.lockedOut || tamperStatus.lockoutRemainingSecs <= 0) return;
    const tick = window.setInterval(() => {
      setTamperStatus((prev) => {
        if (!prev.lockedOut || prev.lockoutRemainingSecs <= 1) {
          void fetchTamperStatus().then(setTamperStatus);
          return { ...prev, lockedOut: false, lockoutRemainingSecs: 0 };
        }
        return { ...prev, lockoutRemainingSecs: prev.lockoutRemainingSecs - 1 };
      });
    }, 1000);
    return () => window.clearInterval(tick);
  }, [tamperStatus.lockedOut, tamperStatus.lockoutRemainingSecs]);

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

  const toggleSettingRef = useRef<(key: keyof AppSettings) => void>(() => {});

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
      } else if (action.type === 'start-quick-scan') {
        setIsMinimizedToTray(false);
        setActiveSection('scanner');
        setAutoTriggerQuickScan(true);
      } else if (action.type === 'request-toggle-shield' && action.key) {
        setIsMinimizedToTray(false);
        toggleSettingRef.current(action.key as keyof AppSettings);
      } else if (action.type === 'toggle-setting' && action.key) {
        if (action.key === 'gamingDndMode') {
          setSettings((prev) => ({ ...prev, gamingDndMode: Boolean(action.value) }));
        } else {
          setIsMinimizedToTray(false);
          toggleSettingRef.current(action.key as keyof AppSettings);
        }
      } else if (action.type === 'update-databases') {
        void handleUpdateDatabases('manual');
      } else if (action.type === 'realtime-alert') {
        void refreshRealtimeAlertsRef.current();
      }
    });
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      const now = new Date();
      if (shouldTriggerScheduledScan(settings.scanSchedule, settings.gamingDndMode, now)) {
        if (isDemoMode) {
          return;
        }
        const stamp = formatNow();
        setSettings((prev) => ({
          ...prev,
          scanSchedule: { ...prev.scanSchedule, lastRunAt: stamp },
        }));
        setActiveSection('scanner');
        setAutoTriggerQuickScan(true);
        notifyUser('Запущено плановое сканирование через системную службу isiSecService.');
      }
    }, 30000);
    return () => window.clearInterval(timer);
  }, [settings.scanSchedule, settings.gamingDndMode, isDemoMode]);

  const dispatchTrayNotification = (title: string, message: string, critical: boolean) => {
    if (!settings.trayNotificationsEnabled) return;
    const bridge = (window as unknown as {
      isiSecBridge?: {
        showTrayNotification?: (payload: {
          title: string;
          body: string;
          section?: string;
          urgent?: boolean;
        }) => Promise<unknown>;
      };
    }).isiSecBridge;
    void bridge?.showTrayNotification?.({
      title,
      body: message,
      section: critical ? 'realtime' : 'overview',
      urgent: critical,
    });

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

  const SHIELD_META: Partial<
    Record<
      keyof AppSettings,
      { shieldId: string; label: string; targetSection: NavSection }
    >
  > = {
    realtimeFsGuard: {
      shieldId: 'realtime_fs_guard',
      label: 'Файловый экран в реальном времени',
      targetSection: 'overview',
    },
    behavioralMonitor: {
      shieldId: 'behavioral_monitor',
      label: 'Поведенческий монитор и откат',
      targetSection: 'realtime',
    },
    ransomwareFolderShield: {
      shieldId: 'ransomware_folder_shield',
      label: 'Защита папок от вымогателей',
      targetSection: 'realtime',
    },
    webExtensionShield: {
      shieldId: 'web_extension_shield',
      label: 'Веб-экран и блокировка фишинга',
      targetSection: 'web',
    },
    selfProtectionLocked: {
      shieldId: 'self_protection_locked',
      label: 'Самозащита службы DACL',
      targetSection: 'settings',
    },
  };

  const EXCLUSION_KIND_WIRE: Record<ExclusionEntry['kind'], 'path' | 'sha256' | 'extension'> = {
    Путь: 'path',
    'SHA-256': 'sha256',
    Расширение: 'extension',
  };

  const executeTamperGated = async (
    descriptor: TamperActionDescriptor,
    executeWithPin: (pin?: string) => Promise<TamperOperationResult>,
  ) => {
    const latestStatus = await fetchTamperStatus();
    setTamperStatus(latestStatus);
    if (latestStatus.enabled || latestStatus.lockedOut) {
      setTamperModalError(null);
      setPendingTamperOp({ descriptor, executeWithPin });
      if (latestStatus.lockedOut) {
        pushSystemEvent({
          category: descriptor.category,
          severity: 'critical',
          title: `Отклонено (блокировка Tamper PIN): ${descriptor.title}`,
          target: descriptor.target,
          processName: 'isiSecService.exe',
          outcome: 'Заблокировано',
          targetSection: descriptor.targetSection ?? 'settings',
        });
      }
      return;
    }

    const res = await executeWithPin(undefined);
    if (res.status) {
      setTamperStatus(res.status);
    }
    if (!res.ok) {
      if (res.code === 'PIN_REQUIRED' || res.code === 'TAMPER_LOCKED') {
        const refreshed = res.status ?? (await fetchTamperStatus());
        setTamperStatus(refreshed);
        setTamperModalError(res.message || null);
        setPendingTamperOp({ descriptor, executeWithPin });
        return;
      }
      notifyUser(res.message || 'Операция отклонена службой исиSec.', true);
    }
  };

  const handleTamperPinSubmit = async (pin: string) => {
    if (!pendingTamperOp) return;
    setIsTamperSubmitting(true);
    setTamperModalError(null);
    try {
      const res = await pendingTamperOp.executeWithPin(pin);
      const updatedStatus = res.status ?? (await fetchTamperStatus());
      setTamperStatus(updatedStatus);

      if (res.ok) {
        setPendingTamperOp(null);
        setTamperModalError(null);
        return;
      }

      const desc = pendingTamperOp.descriptor;
      pushSystemEvent({
        category: desc.category,
        severity: 'critical',
        title:
          res.code === 'TAMPER_LOCKED'
            ? `Блокировка ввода Tamper PIN (${updatedStatus.lockoutRemainingSecs}с): ${desc.title}`
            : `Неверный PIN-код защиты от изменений: ${desc.title}`,
        target: desc.target,
        processName: 'isiSecService.exe',
        outcome: 'Заблокировано',
        targetSection: desc.targetSection ?? 'settings',
      });
      setTamperModalError(
        res.message || 'Введён неверный PIN-код защиты от изменений.',
      );
    } finally {
      setIsTamperSubmitting(false);
    }
  };

  const handleToggleSetting = (key: keyof AppSettings) => {
    const currentVal = settings[key];
    if (typeof currentVal !== 'boolean') return;
    const nextVal = !currentVal;
    const shieldMeta = SHIELD_META[key];

    if (shieldMeta) {
      if (!nextVal) {
        void executeTamperGated(
          {
            title: `Отключение модуля: ${shieldMeta.label}`,
            description:
              'Для приостановки защитного экрана требуется подтверждение PIN-кодом администратора в системной службе.',
            target: `HKLM\\SYSTEM\\CurrentControlSet\\Services\\isiSecService (${shieldMeta.shieldId})`,
            category: 'service',
            targetSection: shieldMeta.targetSection,
          },
          async (pin) => {
            const res = await authorizeProtectedOperation('shield', pin, (bridge) =>
              bridge.setShieldState?.(shieldMeta.shieldId, false, pin) ?? Promise.resolve(undefined),
            );
            if (res.ok) {
              setSettings((prev) => ({ ...prev, [key]: false }));
              if (key === 'realtimeFsGuard') {
                setRealtimeWatcherEnabled(false);
                void refreshRealtimeAlerts();
              }
              pushSystemEvent({
                category: 'service',
                severity: 'critical',
                title: `${shieldMeta.label}: приостановлен пользователем`,
                target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\isiSecService',
                processName: 'isiSec.exe',
                outcome: 'Изменено',
                targetSection: shieldMeta.targetSection,
              });
              notifyUser(`Модуль «${shieldMeta.label}» отключён.`, true);
            }
            return res;
          },
        );
        return;
      }

      // Включение защитного модуля выполняется немедленно и синхронизируется со службой
      void authorizeProtectedOperation('shield', undefined, (bridge) =>
        bridge.setShieldState?.(shieldMeta.shieldId, true) ?? Promise.resolve(undefined),
      ).then((res) => {
        if (res.ok) {
          setSettings((prev) => ({ ...prev, [key]: true }));
          if (key === 'realtimeFsGuard') {
            setRealtimeWatcherEnabled(true);
            void refreshRealtimeAlerts();
          }
          pushSystemEvent({
            category: 'service',
            severity: 'info',
            title: `${shieldMeta.label}: включён`,
            target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\isiSecService',
            processName: 'isiSec.exe',
            outcome: 'Изменено',
            targetSection: shieldMeta.targetSection,
          });
        } else {
          notifyUser(res.message || 'Не удалось включить защитный модуль.', true);
        }
      });
      return;
    }

    setSettings((prev) => {
      const current = prev[key];
      if (typeof current === 'boolean') {
        return { ...prev, [key]: !current };
      }
      return prev;
    });
  };
  toggleSettingRef.current = handleToggleSetting;

  const handleUpdateDatabases = async (
    reason: 'manual' | 'auto-activate' | 'background' = 'manual',
  ) => {
    const currentVer = /^\d{4}\.\d{2}\.\d{2}-\d{1,4}$/.test(dbVersionRef.current)
      ? dbVersionRef.current
      : '2026.12.01-01';
    setIsUpdatingDb(true);
    try {
      const result = await checkSignatureUpdatesInBackground(currentVer);
      if (!result.ok) {
        setSignatureStats((prev) => ({
          ...prev,
          error: result.error ?? 'Не удалось проверить обновления сигнатур.',
        }));
        if (reason === 'manual') {
          notifyUser(
            result.error ?? 'Проверка обновлений недоступна (служба не запущена).',
            true,
          );
        }
        return;
      }

      setSignatureStats({
        sequence: result.sequence,
        signaturesTotal: result.signaturesTotal,
        yaraRulesTotal: result.yaraRulesTotal,
        feedConfigured: result.feedConfigured ?? null,
        error: null,
      });
      setLastDbUpdate(formatNow());

      if (result.updated && result.signatureVerified) {
        setDbVersion(result.newVersion);
        pushSystemEvent({
          category: 'service',
          severity: 'info',
          title: `Обновление баз сигнатур до ${result.newVersion} (YARA-X: ${result.yaraRulesTotal ?? '—'})`,
          target: 'C:\\ProgramData\\isiSec\\Databases\\active',
          processName: 'isiSecUpdater.exe',
          outcome: 'Изменено',
          targetSection: 'settings',
        });
        const prefix =
          reason === 'manual'
            ? 'Базы SHA-256 и правила YARA-X обновлены'
            : 'Фоновое обновление: загружена новая версия баз';
        notifyUser(
          `${prefix} до ${result.newVersion} (SHA-256: ${result.signaturesTotal ?? '—'}, YARA-X: ${result.yaraRulesTotal ?? '—'}, Ed25519 подтверждена).`,
        );
      } else if (reason === 'manual') {
        if (result.newVersion) {
          setDbVersion(result.newVersion);
        }
        if (result.feedConfigured === false) {
          notifyUser(
            `Удалённый канал обновлений не настроен (ISISEC_UPDATE_MANIFEST_URL). Активна локальная база ${result.newVersion} (YARA-X: ${result.yaraRulesTotal ?? 0}).`,
          );
        } else {
          notifyUser(`Установлена актуальная версия баз (${result.newVersion}).`);
        }
      }
    } finally {
      setIsUpdatingDb(false);
    }
  };

  const handleRollbackDatabases = async () => {
    setIsRollingBackDb(true);
    try {
      const res = await rollbackSignatureDatabase();
      if (!res.ok) {
        notifyUser(res.error ?? 'Не удалось выполнить откат баз сигнатур.', true);
        return;
      }
      if (res.newVersion) {
        setDbVersion(res.newVersion);
      }
      setLastDbUpdate(formatNow());
      setSignatureStats((prev) => ({
        ...prev,
        sequence: res.sequence ?? prev.sequence,
        signaturesTotal: res.signaturesTotal ?? prev.signaturesTotal,
        yaraRulesTotal: res.yaraRulesTotal ?? prev.yaraRulesTotal,
        error: null,
      }));
      notifyUser(
        `Выполнен откат баз сигнатур к версии ${res.newVersion ?? 'previous'} (YARA-X: ${res.yaraRulesTotal ?? '—'}).`,
      );
    } finally {
      setIsRollingBackDb(false);
    }
  };

  useEffect(() => {
    if (!settings.autoUpdateEnabled || !hasUpdaterServiceBridge()) return;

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

      if (result.via === 'unavailable') {
        if (reason === 'manual') {
          notifyUser(
            result.error ||
              'Автоочистка карантина недоступна без подключения к службе Windows.',
            true,
          );
        }
        return;
      }

      if (result.purgedFromServiceCount > 0) {
        await refreshQuarantineFromService();
        notifyUser(
          `Автоочистка карантина: удалено ${result.purgedFromServiceCount} файл(ов) старше ${QUARANTINE_RETENTION_DAYS} дней.`,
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

  const handleQuarantineResult = async (result: FileScanResult): Promise<boolean> => {
    if (!hasDesktopServiceBridge()) {
      notifyUser(
        'Перемещение файла в зашифрованный карантин недоступно в браузерном режиме DEMO (требуется служба Windows isiSecService).',
        true,
      );
      return false;
    }
    if (!result.filePath || result.filePath.startsWith('DEMO://')) {
      notifyUser(
        'Для помещения в карантин выберите реальный файл на диске — тестовые виртуальные образцы не имеют пути на диске.',
        true,
      );
      return false;
    }

    setQuarantineBusyId(result.id);
    try {
      const res = await quarantineFileViaService({
        path: result.filePath,
        threatName: result.threatName || undefined,
        detectionLayer: result.detectionLayer || undefined,
      });
      if (!res.ok) {
        notifyUser(
          res.error || 'Служба отклонила помещение файла в карантин.',
          true,
        );
        return false;
      }

      await Promise.all([refreshQuarantineFromService(), refreshRealtimeAlerts()]);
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
      notifyUser(`Файл «${result.fileName}» перемещён в зашифрованный карантин.`, true);
      return true;
    } finally {
      setQuarantineBusyId((curr) => (curr === result.id ? null : curr));
    }
  };

  const handleQuarantineRealtimeAlert = async (alert: RealtimeDetectionAlert) => {
    if (!hasDesktopServiceBridge()) {
      notifyUser(
        'Изоляция обнаруженного файла в карантин недоступна в браузерном режиме DEMO.',
        true,
      );
      return;
    }
    setBusyRealtimeAlertId(alert.id);
    try {
      const res = await quarantineFileViaService({
        path: alert.path,
        threatName: alert.threatName,
        detectionLayer: alert.detectionLayer,
      });
      if (!res.ok) {
        notifyUser(res.error || 'Служба отклонила помещение файла в карантин.', true);
        return;
      }
      await Promise.all([refreshQuarantineFromService(), refreshRealtimeAlerts()]);
      pushSystemEvent({
        category: 'file-access',
        severity: 'critical',
        title: `Изоляция угрозы реального времени (${alert.threatName})`,
        target: alert.path,
        processName: alert.fileName,
        outcome: 'Изолировано',
        targetSection: 'quarantine',
      });
      void playAlertSound('threat', settings);
      notifyUser(`Файл «${alert.fileName}» помещён в зашифрованный карантин.`);
    } finally {
      setBusyRealtimeAlertId((curr) => (curr === alert.id ? null : curr));
    }
  };

  const handleDismissRealtimeAlert = async (alert: RealtimeDetectionAlert) => {
    if (!hasRealtimeServiceBridge()) {
      return;
    }
    setBusyRealtimeAlertId(alert.id);
    try {
      const res = await dismissRealtimeAlertViaService(alert.id);
      if (!res.ok) {
        notifyUser(res.error || 'Не удалось скрыть оповещение.', true);
        return;
      }
      await refreshRealtimeAlerts();
    } finally {
      setBusyRealtimeAlertId((curr) => (curr === alert.id ? null : curr));
    }
  };

  const handleRestoreQuarantine = async (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target || !isValidQuarantineId(target.id)) return;
    if (!hasDesktopServiceBridge()) {
      notifyUser(
        'Восстановление из карантина недоступно в браузерном режиме DEMO.',
        true,
      );
      return;
    }
    if (isProtectedSystemPath(target.originalPath)) {
      pushSystemEvent({
        category: 'file-access',
        severity: 'critical',
        title: 'Восстановление в защищённую системную директорию заблокировано',
        target: target.originalPath,
        processName: 'isiSecService.exe',
        outcome: 'Заблокировано',
        targetSection: 'quarantine',
      });
      notifyUser(
        `Восстановление «${target.fileName}» отклонено: путь «${target.originalPath}» относится к защищённым системным директориям.`,
        true,
      );
      return;
    }

    await executeTamperGated(
      {
        title: `Восстановление из карантина: ${target.fileName}`,
        description:
          'Расшифровка и возврат потенциально опасного файла на диск требуют подтверждения PIN-кодом защиты от изменений.',
        target: target.originalPath,
        category: 'file-access',
        targetSection: 'quarantine',
      },
      async (pin) => {
        setQuarantineBusyId(id);
        try {
          const res = await authorizeProtectedOperation('quarantine', pin, (bridge) =>
            bridge.restoreQuarantine?.(id, pin) ?? Promise.resolve(undefined),
          );
          if (res.ok) {
            await refreshQuarantineFromService();
            pushSystemEvent({
              category: 'file-access',
              severity: 'warning',
              title: 'Восстановление изолированного файла из карантина',
              target: target.originalPath,
              processName: 'isiSecService.exe',
              outcome: 'Разрешено',
              targetSection: 'quarantine',
            });
            notifyUser(`Файл «${target.fileName}» расшифрован и восстановлен.`);
          }
          return res;
        } finally {
          setQuarantineBusyId((curr) => (curr === id ? null : curr));
        }
      },
    );
  };

  const handleDeleteQuarantine = async (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target || !isValidQuarantineId(target.id)) return;
    setQuarantineBusyId(id);
    try {
      const res = await deleteQuarantineViaService(id);
      if (!res.ok) {
        notifyUser(
          res.error || 'Не удалось удалить файл из хранилища карантина.',
          true,
        );
        return;
      }

      await refreshQuarantineFromService();
      pushSystemEvent({
        category: 'file-access',
        severity: 'warning',
        title: 'Безвозвратное удаление контейнера угрозы из карантина',
        target: target.originalPath,
        processName: 'isiSecService.exe',
        outcome: 'Изменено',
        targetSection: 'quarantine',
      });
      notifyUser(`Файл «${target.fileName}» окончательно удалён из хранилища службы.`);
    } finally {
      setQuarantineBusyId((curr) => (curr === id ? null : curr));
    }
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

  const handleRestoreAndExcludeQuarantine = async (id: string) => {
    const target = quarantineItems.find((i) => i.id === id);
    if (!target || !isValidQuarantineId(target.id)) return;
    if (!hasDesktopServiceBridge()) {
      notifyUser(
        'Восстановление и исключение недоступны в браузерном режиме DEMO.',
        true,
      );
      return;
    }
    if (isProtectedSystemPath(target.originalPath)) {
      notifyUser(
        `Восстановление и исключение «${target.fileName}» отклонено: защищённый системный путь.`,
        true,
      );
      return;
    }

    await executeTamperGated(
      {
        title: `Восстановление и добавление в исключения: ${target.fileName}`,
        description:
          'Возврат файла на диск и занесение его SHA-256 в исключения требуют подтверждения PIN-кодом.',
        target: target.originalPath,
        category: 'file-access',
        targetSection: 'quarantine',
      },
      async (pin) => {
        setQuarantineBusyId(id);
        try {
          const resRestore = await authorizeProtectedOperation('quarantine', pin, (bridge) =>
            bridge.restoreQuarantine?.(id, pin) ?? Promise.resolve(undefined),
          );
          if (!resRestore.ok) return resRestore;

          const resExcl = await authorizeProtectedOperation('exclusion', pin, (bridge) =>
            bridge.manageExclusion?.({
              action: 'add',
              kind: 'sha256',
              value: target.sha256,
              pin,
            }) ?? Promise.resolve(undefined),
          );
          await refreshQuarantineFromService();
          if (!resExcl.ok) return resExcl;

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
          pushSystemEvent({
            category: 'file-access',
            severity: 'warning',
            title: `Восстановление и исключение SHA-256 файла ${target.fileName}`,
            target: target.originalPath,
            processName: 'isiSecService.exe',
            outcome: 'Разрешено',
            targetSection: 'quarantine',
          });
          notifyUser(
            `Файл «${target.fileName}» восстановлен, а его SHA-256 добавлен в исключения.`,
          );
          return resExcl;
        } finally {
          setQuarantineBusyId((curr) => (curr === id ? null : curr));
        }
      },
    );
  };

  const handleRecordScanSession = (
    mode: ScanHistoryEntry['mode'],
    filesChecked: number,
    threatsFound: number,
    durationSec: number,
    details?: Pick<ScanHistoryEntry, 'targetPath' | 'directoryFindings' | 'status'>,
  ) => {
    const resolvedStatus: ScanHistoryEntry['status'] =
      details?.status ?? (threatsFound > 0 ? 'Угрозы изолированы' : 'Завершено');
    setScanHistory((prev) => [
      {
        id: `sh-${Date.now()}`,
        date: formatNow(),
        mode,
        durationSec,
        filesChecked,
        threatsFound,
        status: resolvedStatus,
        ...(details?.targetPath ? { targetPath: details.targetPath } : {}),
        ...(details?.directoryFindings ? { directoryFindings: details.directoryFindings } : {}),
      },
      ...prev,
    ]);
    if (resolvedStatus !== 'Отменено') {
      void playAlertSound(threatsFound > 0 ? 'threat' : 'scan_complete', settings);
    }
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

  const handleAddExclusion = (kind: ExclusionEntry['kind'], value: string) => {
    const cleanValue = value.trim();
    if (!cleanValue) return;
    const wireKind = EXCLUSION_KIND_WIRE[kind];

    void executeTamperGated(
      {
        title: `Добавление исключения [${kind}]`,
        description:
          'Добавление пути, хеша или расширения в исключения сканера требует подтверждения PIN-кодом.',
        target: cleanValue,
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await authorizeProtectedOperation('exclusion', pin, (bridge) =>
          bridge.manageExclusion?.({ action: 'add', kind: wireKind, value: cleanValue, pin }) ??
          Promise.resolve(undefined),
        );
        if (res.ok) {
          setExclusions((prev) => [
            { id: `ex-${Date.now()}`, kind, value: cleanValue, addedAt: formatNow() },
            ...prev,
          ]);
          pushSystemEvent({
            category: 'service',
            severity: 'warning',
            title: `Добавлено исключение сканера [${kind}]`,
            target: cleanValue,
            processName: 'isiSecService.exe',
            outcome: 'Изменено',
            targetSection: 'settings',
          });
          notifyUser(`Добавлено в исключения: ${cleanValue}`);
          void refreshRealtimeAlerts();
        }
        return res;
      },
    );
  };

  const handleRemoveExclusion = (id: string) => {
    const target = exclusions.find((e) => e.id === id);
    if (!target) return;
    const wireKind = EXCLUSION_KIND_WIRE[target.kind];

    void executeTamperGated(
      {
        title: `Удаление исключения [${target.kind}]`,
        description: 'Изменение списка исключений сканера защищено PIN-кодом.',
        target: target.value,
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await authorizeProtectedOperation('exclusion', pin, (bridge) =>
          bridge.manageExclusion?.({
            action: 'remove',
            kind: wireKind,
            value: target.value,
            pin,
          }) ?? Promise.resolve(undefined),
        );
        if (res.ok) {
          setExclusions((prev) => prev.filter((e) => e.id !== id));
          pushSystemEvent({
            category: 'service',
            severity: 'info',
            title: `Удалено исключение сканера [${target.kind}]`,
            target: target.value,
            processName: 'isiSecService.exe',
            outcome: 'Изменено',
            targetSection: 'settings',
          });
          notifyUser(`Исключение удалено: ${target.value}`);
        }
        return res;
      },
    );
  };

  const parseFirewallRulePortProto = (portProtocol: string) => {
    const upper = portProtocol.toUpperCase();
    const protocol: 'tcp' | 'udp' | 'any' = upper.includes('UDP')
      ? 'udp'
      : upper.includes('TCP')
        ? 'tcp'
        : 'any';
    const match = /\d+/.exec(upper);
    const portNum = match ? Math.min(65535, Math.max(0, Number(match[0]))) : 0;
    return { protocol, port: Number.isFinite(portNum) ? portNum : 0 };
  };

  const handleToggleFirewallRule = (id: string) => {
    const target = firewallRules.find((r) => r.id === id);
    if (!target) return;
    const nextBlocked = !target.blockInbound;
    const { protocol, port } = parseFirewallRulePortProto(target.portProtocol);

    void executeTamperGated(
      {
        title: `Изменение правила сетевого экрана: ${target.appName}`,
        description: `Смена режима входящего трафика (${nextBlocked ? 'блокировка' : 'разрешение'}) требует PIN-кода.`,
        target: target.exePath,
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await authorizeProtectedOperation('firewall', pin, (bridge) =>
          bridge.manageFirewallRule?.({
            action: 'toggle',
            id: target.id,
            name: target.appName,
            direction: 'inbound',
            protocol,
            remoteHost: '*',
            port,
            ruleAction: nextBlocked ? 'block' : 'allow',
            enabled: nextBlocked,
            pin,
          }) ?? Promise.resolve(undefined),
        );
        if (res.ok) {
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
        }
        return res;
      },
    );
  };

  const handleAddFirewallRule = (appName: string, exePath: string, portProtocol: string) => {
    const segments = exePath.split(/[/\\]/).filter(Boolean);
    const processName = segments[segments.length - 1] || 'app.exe';
    const newId = `fw-${Date.now()}`;
    const { protocol, port } = parseFirewallRulePortProto(portProtocol);

    void executeTamperGated(
      {
        title: `Новое правило сетевого экрана: ${appName}`,
        description: 'Добавление правила фильтрации сетевого экрана защищено PIN-кодом.',
        target: exePath,
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await authorizeProtectedOperation('firewall', pin, (bridge) =>
          bridge.manageFirewallRule?.({
            action: 'add',
            id: newId,
            name: appName,
            direction: 'inbound',
            protocol,
            remoteHost: '*',
            port,
            ruleAction: 'block',
            enabled: true,
            pin,
          }) ?? Promise.resolve(undefined),
        );
        if (res.ok) {
          const newRule: FirewallAppRule = {
            id: newId,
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
          notifyUser(
            `Добавлено правило сетевого экрана: входящие для «${appName}» заблокированы.`,
          );
        }
        return res;
      },
    );
  };

  const handleRemoveFirewallRule = (id: string) => {
    const target = firewallRules.find((r) => r.id === id);
    if (!target) return;

    void executeTamperGated(
      {
        title: `Удаление правила сетевого экрана: ${target.appName}`,
        description: 'Удаление правила сетевого экрана требует подтверждения PIN-кодом.',
        target: target.exePath,
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await authorizeProtectedOperation('firewall', pin, (bridge) =>
          bridge.manageFirewallRule?.({
            action: 'remove',
            id: target.id,
            enabled: false,
            pin,
          }) ?? Promise.resolve(undefined),
        );
        if (res.ok) {
          setFirewallRules((prev) => prev.filter((r) => r.id !== id));
          pushSystemEvent({
            category: 'service',
            severity: 'warning',
            title: `Сетевой экран: удалено правило для ${target.appName}`,
            target: target.exePath,
            processName: target.processName,
            outcome: 'Изменено',
            targetSection: 'settings',
          });
          notifyUser(`Правило сетевого экрана для «${target.appName}» удалено.`);
        }
        return res;
      },
    );
  };

  const handleConfigureTamperPin = async (newPin: string, currentPin?: string) => {
    const hadPin = tamperStatus.configured;
    const res = await configureTamperPin(newPin, currentPin);
    if (res.status) setTamperStatus(res.status);
    if (res.ok) {
      pushSystemEvent({
        category: 'service',
        severity: 'info',
        title: hadPin
          ? 'Обновлён PIN-код защиты от изменений (Argon2id)'
          : 'Активирован PIN-код защиты от изменений (Argon2id + SQLite)',
        target: 'SQLite/tamper_protection',
        processName: 'isiSecService.exe',
        outcome: 'Изменено',
        targetSection: 'settings',
      });
      notifyUser(
        hadPin
          ? 'PIN-код защиты от несанкционированных изменений обновлён.'
          : 'Защита от изменений (PIN + DACL) активирована.',
      );
    } else {
      pushSystemEvent({
        category: 'service',
        severity: 'critical',
        title: `Отклонена смена PIN-кода защиты от изменений (${res.code || 'ERROR'})`,
        target: 'SQLite/tamper_protection',
        processName: 'isiSecService.exe',
        outcome: 'Заблокировано',
        targetSection: 'settings',
      });
    }
    return res;
  };

  const handleToggleTamperEnabled = (nextEnabled: boolean) => {
    if (nextEnabled) {
      void setTamperProtectionEnabled(true).then((res) => {
        if (res.status) setTamperStatus(res.status);
        if (res.ok) {
          pushSystemEvent({
            category: 'service',
            severity: 'info',
            title: 'Защита от несанкционированных изменений включена',
            target: 'SQLite/tamper_protection',
            processName: 'isiSecService.exe',
            outcome: 'Изменено',
            targetSection: 'settings',
          });
          notifyUser('Защита от несанкционированных изменений включена.');
        } else {
          notifyUser(res.message || 'Не удалось включить защиту от изменений.', true);
        }
      });
      return;
    }

    void executeTamperGated(
      {
        title: 'Приостановка защиты от изменений (Tamper Protection)',
        description:
          'Отключение проверки PIN-кода для критических настроек требует ввода действующего PIN-кода.',
        target: 'SQLite/tamper_protection',
        category: 'service',
        targetSection: 'settings',
      },
      async (pin) => {
        const res = await setTamperProtectionEnabled(false, pin);
        if (res.status) setTamperStatus(res.status);
        if (res.ok) {
          pushSystemEvent({
            category: 'service',
            severity: 'critical',
            title: 'Защита от несанкционированных изменений приостановлена по PIN-коду',
            target: 'SQLite/tamper_protection',
            processName: 'isiSecService.exe',
            outcome: 'Изменено',
            targetSection: 'settings',
          });
          notifyUser('Защита от изменений приостановлена.', true);
        }
        return res;
      },
    );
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
    if (isDemoMode) {
      notifyUser(
        'Плановая проверка дисков недоступна в браузерном режиме DEMO (требуется служба Windows isiSecService).',
      );
      setActiveSection('scanner');
      return;
    }
    const stamp = formatNow();
    setSettings((prev) => ({
      ...prev,
      scanSchedule: { ...prev.scanSchedule, lastRunAt: stamp },
    }));
    setActiveSection('scanner');
    setAutoTriggerQuickScan(true);
    notifyUser(
      `Запущено плановое сканирование (квота ЦП ≤ ${settings.scanSchedule.cpuCapPercent}%).`,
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
      <>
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
            if (!isDemoMode) {
              setAutoTriggerQuickScan(true);
            }
          }}
          onToggleSetting={handleToggleSetting}
          onUpdateDatabases={() => void handleUpdateDatabases('manual')}
          isDemoMode={isDemoMode}
        />
        <TamperPinModal
          open={Boolean(pendingTamperOp)}
          action={pendingTamperOp?.descriptor ?? null}
          status={tamperStatus}
          errorMessage={tamperModalError}
          isSubmitting={isTamperSubmitting}
          onClose={() => {
            setPendingTamperOp(null);
            setTamperModalError(null);
          }}
          onSubmitPin={handleTamperPinSubmit}
        />
      </>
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
        onQuickScanFromTray={() => {
          setActiveSection('scanner');
          if (!isDemoMode) {
            setAutoTriggerQuickScan(true);
          }
        }}
        onToggleSetting={handleToggleSetting}
        onUpdateDatabases={() => void handleUpdateDatabases('manual')}
        isDemoMode={isDemoMode}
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
          isDemoMode={isDemoMode}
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
              isDemoMode={isDemoMode}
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
        <header className="h-16 px-6 border-b border-slate-200/90 dark:border-slate-800 bg-white/80 dark:bg-[#171A21]/90 backdrop-blur-md flex items-center justify-between gap-4 shrink-0">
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
            {isDemoMode && (
              <span
                title="Браузерный режим предпросмотра: служба Windows isiSecService не подключена"
                className="px-2 py-0.5 rounded border border-amber-400/80 bg-amber-100/90 dark:bg-amber-950/60 dark:border-amber-700/80 text-[11px] font-mono font-semibold text-amber-800 dark:text-amber-200 whitespace-nowrap shrink-0"
              >
                DEMO
              </span>
            )}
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
                Проверка подписанных баз (Ed25519 + YARA-X)...
              </span>
            </button>
          ) : (
            <div className="hidden md:flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {isDemoMode ? (
                <span>DEMO · Браузерный предпросмотр (нет связи с isiSecService)</span>
              ) : (
                <>
                  <span>Служба SYSTEM активна</span>
                  <span aria-hidden="true">·</span>
                  <span>ЦП в фоне &le; 15%</span>
                </>
              )}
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
          {isDemoMode && (
            <div
              role="note"
              className="rounded-xl border border-amber-300/80 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/30 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-950 dark:text-amber-100"
            >
              <span>
                <strong className="font-mono">DEMO</strong> · Приложение открыто в браузере без подключения к службе Windows{' '}
                <code className="font-mono">isiSecService</code>. Действия с реальной файловой системой и хранилищем карантина отключены.
              </span>
            </div>
          )}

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

          {(() => {
            const pendingAlerts = realtimeAlerts.filter((a) => a.status === 'pending');
            if (pendingAlerts.length === 0) return null;
            const latest = pendingAlerts[0];
            const isBusy = busyRealtimeAlertId === latest.id;
            return (
              <div
                role="alert"
                className="rounded-xl border border-red-300 dark:border-red-900/70 bg-red-50/90 dark:bg-red-950/35 px-4 py-3 flex flex-col md:flex-row md:items-center md:justify-between gap-3 text-xs"
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                  <div className="space-y-0.5 min-w-0">
                    <div className="font-semibold text-red-800 dark:text-red-200">
                      Монитор реального времени обнаружил угрозу: {latest.threatName}
                      {pendingAlerts.length > 1 ? ` (ещё ${pendingAlerts.length - 1})` : ''}
                    </div>
                    <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate" title={latest.path}>
                      {latest.path}
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleQuarantineRealtimeAlert(latest)}
                    className="px-3 py-1.5 rounded-lg font-medium bg-red-600 hover:bg-red-700 disabled:opacity-60 text-white flex items-center gap-1.5"
                  >
                    <Archive className="w-3.5 h-3.5" />
                    <span>{isBusy ? 'Изоляция...' : 'Поместить в карантин'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => handleAddExclusion('Путь', latest.path)}
                    className="px-3 py-1.5 rounded-lg font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#1C2028] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#252B36]"
                  >
                    В исключения
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveSection('realtime')}
                    className="px-2.5 py-1.5 rounded-lg font-medium text-[#0067C0] dark:text-[#4CC2FF] hover:underline"
                  >
                    Подробнее
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleDismissRealtimeAlert(latest)}
                    className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    aria-label="Скрыть предупреждение об угрозе"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })()}

          {activeSection === 'overview' && (
            <DashboardView
              settings={settings}
              onToggleSetting={handleToggleSetting}
              onToggleDeferScheduledScans={handleToggleDeferScheduledScans}
              onNavigate={(sec) => {
                if (sec !== 'quarantine') setFocusedQuarantineId(null);
                setActiveSection(sec);
              }}
              onStartQuickScan={() => {
                setActiveSection('scanner');
                if (!isDemoMode) {
                  setAutoTriggerQuickScan(true);
                }
              }}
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
              isDemoMode={isDemoMode}
              onQuarantineResult={handleQuarantineResult}
              onAddExclusion={(value) => handleAddExclusion('Путь', value)}
              onRecordScanSession={handleRecordScanSession}
              autoTriggerQuick={autoTriggerQuickScan}
              onConsumeAutoTrigger={() => setAutoTriggerQuickScan(false)}
            />
          )}

          {activeSection === 'realtime' && (
            <RealtimeShieldView
              fsGuardEnabled={
                realtimeServiceStatus === 'connected'
                  ? realtimeWatcherEnabled
                  : settings.realtimeFsGuard
              }
              behavioralEnabled={settings.behavioralMonitor}
              ransomwareShieldEnabled={settings.ransomwareFolderShield}
              protectedFolders={protectedFolders}
              trustedApps={trustedApps}
              behavioralEvents={behavioralEvents}
              isDemoMode={isDemoMode}
              realtimeServiceStatus={realtimeServiceStatus}
              realtimeServiceError={realtimeServiceError}
              watchedRoots={watchedRoots}
              realtimeAlerts={realtimeAlerts}
              busyAlertId={busyRealtimeAlertId}
              onQuarantineRealtimeAlert={(alert) => void handleQuarantineRealtimeAlert(alert)}
              onDismissRealtimeAlert={(alert) => void handleDismissRealtimeAlert(alert)}
              onExcludeRealtimeAlert={(alert) => handleAddExclusion('Путь', alert.path)}
              onRefreshRealtimeAlerts={() => {
                if (hasRealtimeServiceBridge()) {
                  void syncWatchRootsViaService().finally(() => void refreshRealtimeAlerts());
                } else {
                  void refreshRealtimeAlerts();
                }
              }}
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
              serviceStatus={quarantineServiceStatus}
              serviceError={quarantineServiceError}
              busyItemId={quarantineBusyId}
              onRefreshFromService={() => void refreshQuarantineFromService()}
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
              firewallRules={firewallRules}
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
              isDemoMode={isDemoMode}
              yaraEngineName="YARA-X"
              yaraRulesCount={signatureStats.yaraRulesTotal}
              sha256SignaturesCount={signatureStats.signaturesTotal}
              signatureSequence={signatureStats.sequence}
              signatureFeedConfigured={signatureStats.feedConfigured}
              signatureUpdateError={signatureStats.error}
              isRollingBackDb={isRollingBackDb}
              onRollbackDb={() => void handleRollbackDatabases()}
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
              onAddExclusion={handleAddExclusion}
              onRemoveExclusion={handleRemoveExclusion}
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
              tamperStatus={tamperStatus}
              onConfigureTamperPin={handleConfigureTamperPin}
              onToggleTamperEnabled={handleToggleTamperEnabled}
            />
          )}

          {activeSection === 'architecture' && <ArchitectureView />}
        </main>
      </div>

      <TamperPinModal
        open={Boolean(pendingTamperOp)}
        action={pendingTamperOp?.descriptor ?? null}
        status={tamperStatus}
        errorMessage={tamperModalError}
        isSubmitting={isTamperSubmitting}
        onClose={() => {
          setPendingTamperOp(null);
          setTamperModalError(null);
        }}
        onSubmitPin={handleTamperPinSubmit}
      />
    </div>
  );
}
