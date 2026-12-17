export type AppTheme = 'light' | 'dark';
export type ThemeMode = 'manual' | 'schedule';

export interface ThemeScheduleConfig {
  dayStart: string;
  nightStart: string;
}

export type NavSection =
  | 'overview'
  | 'scanner'
  | 'realtime'
  | 'quarantine'
  | 'web'
  | 'reports'
  | 'settings'
  | 'architecture';

export type ScanMode = 'quick' | 'full' | 'custom' | 'file';

export type SensitivityLevel = 'basic' | 'balanced' | 'strict';

export type DetectionLayer = 'SHA-256' | 'YARA' | 'Эвристика' | 'Облачный хеш';

export type ThreatVerdict = 'clean' | 'suspicious' | 'malicious';

export interface HeuristicBreakdown {
  score: number;
  entropy: number;
  packerDetected: string | null;
  suspiciousApis: string[];
  doubleExtension: boolean;
  officeMacroRisk: boolean;
  indicators: string[];
}

export interface FileScanResult {
  id: string;
  fileName: string;
  filePath: string;
  sizeBytes: number;
  sha256: string;
  verdict: ThreatVerdict;
  detectionLayer: DetectionLayer | null;
  threatName: string | null;
  yaraRules: string[];
  heuristic: HeuristicBreakdown;
  cloudChecked: boolean;
  scannedAt: string;
  quarantined?: boolean;
}

export interface QuarantineItem {
  id: string;
  fileName: string;
  originalPath: string;
  vaultFile: string;
  sha256: string;
  threatName: string;
  detectionLayer: DetectionLayer | 'Поведенческий монитор';
  sizeBytes: number;
  quarantinedAt: string;
  encryptedAlg: 'AES-256-GCM';
}

export interface QuarantineLogEntry {
  id: string;
  timestamp: string;
  action: 'Изоляция' | 'Восстановление' | 'Удаление' | 'Облачная проверка' | 'Автоочистка';
  fileName: string;
  details: string;
}

export interface CloudHashCheckResult {
  sha256: string;
  provider: string;
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  totalEngines: number;
  likelyFalsePositive: boolean;
  summary: string;
  checkedAt: string;
}

export interface ScanDirectoryFinding {
  directory: string;
  filesChecked: number;
  threatsFound: number;
}

export interface ScanHistoryEntry {
  id: string;
  date: string;
  mode: 'Быстрое' | 'Полное' | 'Выборочное' | 'Файл (Проводник)';
  durationSec: number;
  filesChecked: number;
  threatsFound: number;
  status: 'Завершено' | 'Угрозы изолированы' | 'Отменено';
  targetPath?: string;
  directoryFindings?: ScanDirectoryFinding[];
}

export interface ProtectedFolder {
  id: string;
  path: string;
  label: string;
  enabled: boolean;
}

export interface TrustedApp {
  id: string;
  name: string;
  exePath: string;
  sha256Prefix: string;
  addedAt: string;
}

export interface BehavioralEvent {
  id: string;
  timestamp: string;
  processName: string;
  pid: number;
  action: string;
  rollbackCount: number;
  blocked: boolean;
}

export type SystemEventCategory = 'autostart' | 'file-access' | 'service';
export type SystemEventSeverity = 'critical' | 'warning' | 'info';

export interface SystemLogEvent {
  id: string;
  timestamp: string;
  category: SystemEventCategory;
  severity: SystemEventSeverity;
  title: string;
  target: string;
  processName: string;
  outcome: 'Заблокировано' | 'Разрешено' | 'Изолировано' | 'Изменено' | 'Превышен порог';
  targetSection?: NavSection;
}

export interface FirewallAppRule {
  id: string;
  appName: string;
  exePath: string;
  processName: string;
  portProtocol: string;
  activeInboundConnections: number;
  rxBytesPerSec: number;
  blockInbound: boolean;
  lastActivity: string;
  custom?: boolean;
}

export interface WebBlockedDomain {
  id: string;
  domain: string;
  category: 'Фишинг' | 'Вредоносный CDN' | 'Вымогатель' | 'Пользовательский';
  addedAt: string;
}

export interface WebFilterLog {
  id: string;
  timestamp: string;
  url: string;
  category: string;
  browser: string;
  blocked: boolean;
}

export interface ExclusionEntry {
  id: string;
  kind: 'Путь' | 'SHA-256' | 'Расширение';
  value: string;
  addedAt: string;
}

export interface TrustedPkiCertificate {
  id: string;
  subjectCn: string;
  issuerCn: string;
  thumbprintSha256: string;
  algorithm: string;
  validUntil: string;
  addedAt: string;
  enabled: boolean;
}

export type ScheduleFrequency = 'daily' | 'weekly';
export type WeekdayCode = 0 | 1 | 2 | 3 | 4 | 5 | 6;
export type ScheduledScanType = 'quick' | 'full' | 'custom';

export interface ScanScheduleConfig {
  enabled: boolean;
  frequency: ScheduleFrequency;
  time: string;
  weekdays: WeekdayCode[];
  scanMode: ScheduledScanType;
  customPath: string;
  deferDuringGamingDnd: boolean;
  onlyOnAcPower: boolean;
  cpuCapPercent: 10 | 15;
  lastRunAt: string | null;
}

export interface AppSettings {
  realtimeFsGuard: boolean;
  behavioralMonitor: boolean;
  ransomwareFolderShield: boolean;
  webExtensionShield: boolean;
  sensitivity: SensitivityLevel;
  scanSchedule: ScanScheduleConfig;
  notificationsEnabled: boolean;
  criticalAlertsEnabled: boolean;
  criticalAlertsBypassDnd: boolean;
  trayNotificationsEnabled: boolean;
  soundAlertsEnabled: boolean;
  gamingDndMode: boolean;
  cloudHashOptIn: boolean;
  autoUpdateEnabled: boolean;
  quarantineAutoPurge30d: boolean;
  selfProtectionLocked: boolean;
  minimizeToTray: boolean;
  autostartEnabled: boolean;
  autostartMinimized: boolean;
  telemetryEnabled: false;
  themeMode: ThemeMode;
  themeSchedule: ThemeScheduleConfig;
}

export interface TrayNotificationToast {
  id: string;
  title: string;
  message: string;
  severity: 'critical' | 'info';
  timestamp: string;
}

export interface SystemResourceMetrics {
  cpuPercent: number;
  serviceCpuPercent: number;
  cpuCapPercent: number;
  ramUsedMb: number;
  ramTotalMb: number;
  ramPercent: number;
  serviceRamMb: number;
  activeThreads: number;
  cpuCores?: number;
  jsHeapUsedMb?: number;
  jsHeapLimitMb?: number;
  netTxBytesPerSec: number;
  netRxBytesPerSec: number;
  netSource: 'rust-service' | 'electron-host' | 'browser-telemetry';
  source: 'rust-service' | 'electron-host' | 'browser-telemetry';
  serviceStatus: string;
  sampledAt: string;
}

export interface HourlyBlockedPoint {
  hour: string;
  inbound: number;
  outbound: number;
  total: number;
}

export interface NetworkActivityMetrics {
  blockedConnections: number;
  txBytesTotal: number;
  rxBytesTotal: number;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  activeInterfaces: number;
  history24h: HourlyBlockedPoint[];
  source: 'rust-service' | 'electron-host' | 'browser-telemetry';
  sampledAt: string;
}

export type DiskSmartStatus = 'OK' | 'Внимание';

export interface SmartAttributeRow {
  id: string;
  name: string;
  current: number;
  worst: number;
  threshold: number;
  rawValue: string;
  status: DiskSmartStatus;
}

export interface DiskSmartHealth {
  status: DiskSmartStatus;
  rawStatus: string;
  driveModel: string;
  mountLabel: string;
  interfaceType: string;
  firmwareVersion?: string;
  serialNumber?: string;
  capacityGb?: number | null;
  temperatureC: number | null;
  wearPercent: number | null;
  powerOnHours?: number | null;
  powerCycles?: number | null;
  reallocatedSectors?: number | null;
  pendingSectors?: number | null;
  uncorrectableErrors?: number | null;
  readErrors?: number | null;
  writeErrors?: number | null;
  quotaGb?: number | null;
  smartAttributes?: SmartAttributeRow[];
  source: 'electron-wmi-smart' | 'electron-host' | 'rust-service' | 'browser-telemetry';
  checkedAt: string;
}

export interface SmartThresholdAlertPayload {
  driveModel: string;
  mountLabel: string;
  violatedAttributes: Array<{
    id: string;
    name: string;
    rawValue: string;
    thresholdLabel: string;
  }>;
  isSimulatedTest?: boolean;
  summary: string;
}

export type TamperErrorCode =
  | 'PIN_REQUIRED'
  | 'INVALID_PIN'
  | 'TAMPER_LOCKED'
  | 'VALIDATION_ERROR'
  | 'UNAUTHORIZED'
  | 'IPC_ERROR';

export interface TamperStatus {
  configured: boolean;
  enabled: boolean;
  lockedOut: boolean;
  lockoutRemainingSecs: number;
  failedAttempts: number;
  freeAttemptsRemaining: number;
  nextBackoffSecs: number;
  kdf: string;
  storage: string;
  source: 'rust-service' | 'memory-preview';
}

export interface TamperOperationResult<T = unknown> {
  ok: boolean;
  payload?: T;
  code?: TamperErrorCode | string;
  message?: string;
  status?: TamperStatus;
}

export interface TamperActionDescriptor {
  title: string;
  description: string;
  target: string;
  category: SystemEventCategory;
  targetSection?: NavSection;
}

