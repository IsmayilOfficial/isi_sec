import type {
  AppSettings,
  BehavioralEvent,
  ExclusionEntry,
  ProtectedFolder,
  QuarantineItem,
  QuarantineLogEntry,
  ScanHistoryEntry,
  ScanScheduleConfig,
  SystemLogEvent,
  ThemeScheduleConfig,
  TrustedApp,
  TrustedPkiCertificate,
  WebBlockedDomain,
  WebFilterLog,
} from '../types/antivirus';

export const DEFAULT_SCAN_SCHEDULE: ScanScheduleConfig = {
  enabled: true,
  frequency: 'daily',
  time: '03:00',
  weekdays: [1, 4],
  scanMode: 'quick',
  customPath: 'D:\\Проекты\\Загрузки',
  deferDuringGamingDnd: true,
  onlyOnAcPower: true,
  cpuCapPercent: 15,
  lastRunAt: '01.12.2026, 03:00',
};

export const DEFAULT_THEME_SCHEDULE: ThemeScheduleConfig = {
  dayStart: '07:00',
  nightStart: '19:00',
};

export const INITIAL_SETTINGS: AppSettings = {
  realtimeFsGuard: true,
  behavioralMonitor: true,
  ransomwareFolderShield: true,
  webExtensionShield: true,
  sensitivity: 'balanced',
  scanSchedule: DEFAULT_SCAN_SCHEDULE,
  notificationsEnabled: true,
  soundAlertsEnabled: true,
  gamingDndMode: false,
  cloudHashOptIn: false,
  autoUpdateEnabled: true,
  quarantineAutoPurge30d: false,
  selfProtectionLocked: true,
  minimizeToTray: true,
  autostartEnabled: true,
  autostartMinimized: true,
  telemetryEnabled: false,
  themeMode: 'manual',
  themeSchedule: DEFAULT_THEME_SCHEDULE,
};

export const INITIAL_QUARANTINE: QuarantineItem[] = [
  {
    id: 'q-101',
    fileName: 'Счет_фактура_декабрь.pdf.exe',
    originalPath: 'C:\\Users\\Пользователь\\Downloads\\Счет_фактура_декабрь.pdf.exe',
    vaultFile: 'C:\\ProgramData\\isiSec\\Quarantine\\8f91c2a0.isq',
    sha256: '4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b',
    threatName: 'Heur.Trojan.DoubleExtension',
    detectionLayer: 'Эвристика',
    sizeBytes: 348160,
    quarantinedAt: '01.12.2026, 09:14',
    encryptedAlg: 'AES-256-GCM',
  },
  {
    id: 'q-102',
    fileName: 'crypt_locker_stub.exe',
    originalPath: 'C:\\Users\\Пользователь\\AppData\\Local\\Temp\\crypt_locker_stub.exe',
    vaultFile: 'C:\\ProgramData\\isiSec\\Quarantine\\3c14b9e1.isq',
    sha256: '9b74c9897bac770ffc029102a200c5de9b74c9897bac770ffc029102a200c5de',
    threatName: 'Win32.Ransom.ShadowCopy.Tamper',
    detectionLayer: 'Поведенческий монитор',
    sizeBytes: 512000,
    quarantinedAt: '01.12.2026, 08:42',
    encryptedAlg: 'AES-256-GCM',
  },
  {
    id: 'q-103',
    fileName: 'driver_booster_bundle.exe',
    originalPath: 'C:\\Users\\Пользователь\\Downloads\\driver_booster_bundle.exe',
    vaultFile: 'C:\\ProgramData\\isiSec\\Quarantine\\7d22a11f.isq',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    threatName: 'PUP.Optional.AdwareBundler',
    detectionLayer: 'YARA',
    sizeBytes: 1245184,
    quarantinedAt: '30.11.2026, 19:20',
    encryptedAlg: 'AES-256-GCM',
  },
];

export const INITIAL_QUARANTINE_LOGS: QuarantineLogEntry[] = [
  {
    id: 'ql-1',
    timestamp: '01.12.2026, 09:14',
    action: 'Изоляция',
    fileName: 'Счет_фактура_декабрь.pdf.exe',
    details: 'Зашифрован в хранилище AES-256-GCM (слой: Эвристика)',
  },
  {
    id: 'ql-2',
    timestamp: '01.12.2026, 08:42',
    action: 'Изоляция',
    fileName: 'crypt_locker_stub.exe',
    details: 'Заблокирован при попытке удаления теневых копий (Поведенческий монитор)',
  },
  {
    id: 'ql-3',
    timestamp: '30.11.2026, 19:20',
    action: 'Изоляция',
    fileName: 'driver_booster_bundle.exe',
    details: 'Нежелательное рекламное ПО (слой: YARA)',
  },
];

export const INITIAL_SCAN_HISTORY: ScanHistoryEntry[] = [
  {
    id: 'sh-1',
    date: '01.12.2026, 08:30',
    mode: 'Быстрое',
    durationSec: 18,
    filesChecked: 4820,
    threatsFound: 1,
    status: 'Угрозы изолированы',
  },
  {
    id: 'sh-2',
    date: '29.11.2026, 03:00',
    mode: 'Полное',
    durationSec: 412,
    filesChecked: 142890,
    threatsFound: 0,
    status: 'Завершено',
  },
  {
    id: 'sh-3',
    date: '27.11.2026, 16:45',
    mode: 'Файл (Проводник)',
    durationSec: 1,
    filesChecked: 1,
    threatsFound: 0,
    status: 'Завершено',
  },
  {
    id: 'sh-4',
    date: '23.11.2026, 14:18',
    mode: 'Выборочное',
    durationSec: 64,
    filesChecked: 18420,
    threatsFound: 2,
    status: 'Угрозы изолированы',
  },
  {
    id: 'sh-5',
    date: '18.11.2026, 03:00',
    mode: 'Полное',
    durationSec: 398,
    filesChecked: 139410,
    threatsFound: 1,
    status: 'Угрозы изолированы',
  },
  {
    id: 'sh-6',
    date: '12.11.2026, 19:52',
    mode: 'Выборочное',
    durationSec: 27,
    filesChecked: 6140,
    threatsFound: 1,
    status: 'Отменено',
  },
  {
    id: 'sh-7',
    date: '07.11.2026, 11:10',
    mode: 'Быстрое',
    durationSec: 21,
    filesChecked: 5030,
    threatsFound: 2,
    status: 'Угрозы изолированы',
  },
];

export const INITIAL_PROTECTED_FOLDERS: ProtectedFolder[] = [
  { id: 'pf-1', path: 'C:\\Users\\Пользователь\\Documents', label: 'Документы', enabled: true },
  { id: 'pf-2', path: 'C:\\Users\\Пользователь\\Desktop', label: 'Рабочий стол', enabled: true },
  { id: 'pf-3', path: 'C:\\Users\\Пользователь\\Pictures', label: 'Изображения', enabled: true },
  { id: 'pf-4', path: 'D:\\Архив_проектов', label: 'Архив проектов', enabled: true },
];

export const INITIAL_TRUSTED_APPS: TrustedApp[] = [
  {
    id: 'ta-1',
    name: 'Microsoft Word',
    exePath: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
    sha256Prefix: '9f8e12a4b0...',
    addedAt: '20.11.2026',
  },
  {
    id: 'ta-2',
    name: 'Visual Studio Code',
    exePath: 'C:\\Users\\Пользователь\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
    sha256Prefix: '3c7d4190e2...',
    addedAt: '22.11.2026',
  },
  {
    id: 'ta-3',
    name: '7-Zip File Manager',
    exePath: 'C:\\Program Files\\7-Zip\\7zFM.exe',
    sha256Prefix: '71a904f8c1...',
    addedAt: '25.11.2026',
  },
];

export const INITIAL_BEHAVIORAL_EVENTS: BehavioralEvent[] = [
  {
    id: 'be-1',
    timestamp: '30.11.2026, 21:05',
    processName: 'unknown_sync_helper.exe',
    pid: 7412,
    action: 'Попытка выполнения vssadmin delete shadows /all',
    rollbackCount: 0,
    blocked: true,
  },
];

export const INITIAL_WEB_BLOCKLIST: WebBlockedDomain[] = [
  {
    id: 'wb-1',
    domain: 'phish-login-verify-example.invalid',
    category: 'Фишинг',
    addedAt: '01.12.2026',
  },
  {
    id: 'wb-2',
    domain: 'malware-dropper-cdn.invalid',
    category: 'Вредоносный CDN',
    addedAt: '01.12.2026',
  },
  {
    id: 'wb-3',
    domain: 'decrypt-pay-portal.invalid',
    category: 'Вымогатель',
    addedAt: '28.11.2026',
  },
];

export const INITIAL_WEB_LOGS: WebFilterLog[] = [
  {
    id: 'wl-1',
    timestamp: '01.12.2026, 10:12',
    url: 'https://phish-login-verify-example.invalid/auth',
    category: 'Фишинг',
    browser: 'Microsoft Edge',
    blocked: true,
  },
];

export const INITIAL_EXCLUSIONS: ExclusionEntry[] = [
  {
    id: 'ex-1',
    kind: 'Путь',
    value: 'D:\\Dev\\target\\debug',
    addedAt: '24.11.2026',
  },
];

export const INITIAL_TRUSTED_CERTIFICATES: TrustedPkiCertificate[] = [
  {
    id: 'cert-1',
    subjectCn: 'isiSec Enterprise Code Signing CA',
    issuerCn: 'isiSec Internal PKI Root G2',
    thumbprintSha256: '3f8a91c4e02b77d641098a5f21bc830de74f1290ab45c6789012de34fa56bc78',
    algorithm: 'RSA-4096 / SHA-256',
    validUntil: '31.12.2028',
    addedAt: '20.11.2026',
    enabled: true,
  },
];

export const INITIAL_SYSTEM_EVENTS: SystemLogEvent[] = [
  {
    id: 'se-1',
    timestamp: '01.12.2026, 09:42:18',
    category: 'autostart',
    severity: 'critical',
    title: 'Попытка изменения ветки автозагрузки Run в реестре Windows',
    target: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SyncHelper',
    processName: 'wscript.exe',
    outcome: 'Заблокировано',
    targetSection: 'settings',
  },
  {
    id: 'se-2',
    timestamp: '01.12.2026, 09:14:05',
    category: 'file-access',
    severity: 'critical',
    title: 'Перехват записи в критический файл конфигурации DNS (hosts)',
    target: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    processName: 'svchost_shim.exe',
    outcome: 'Заблокировано',
    targetSection: 'realtime',
  },
  {
    id: 'se-3',
    timestamp: '01.12.2026, 08:42:51',
    category: 'file-access',
    severity: 'critical',
    title: 'Блокировка обращения к теневым копиям тома и системным файлам',
    target: 'C:\\Windows\\System32\\vssadmin.exe',
    processName: 'crypt_locker_stub.exe',
    outcome: 'Изолировано',
    targetSection: 'quarantine',
  },
  {
    id: 'se-4',
    timestamp: '01.12.2026, 08:15:09',
    category: 'service',
    severity: 'warning',
    title: 'Верификация DACL и цифровых подписей службы SYSTEM',
    target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\isiSecService',
    processName: 'isiSecService.exe',
    outcome: 'Разрешено',
    targetSection: 'settings',
  },
  {
    id: 'se-5',
    timestamp: '30.11.2026, 21:05:33',
    category: 'file-access',
    severity: 'critical',
    title: 'Несанкционированное изменение защищённых файлов в папке «Документы»',
    target: 'C:\\Users\\Пользователь\\Documents\\Отчёт_Q4.docx',
    processName: 'unknown_sync_helper.exe',
    outcome: 'Заблокировано',
    targetSection: 'realtime',
  },
  {
    id: 'se-6',
    timestamp: '30.11.2026, 18:10:12',
    category: 'autostart',
    severity: 'warning',
    title: 'Обновление записи автозапуска исиSec в реестре',
    target: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\isiSecDesktop',
    processName: 'isiSec.exe',
    outcome: 'Изменено',
    targetSection: 'settings',
  },
];
