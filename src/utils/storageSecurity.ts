import type {
  AppSettings,
  FirewallAppRule,
  QuarantineItem,
  SensitivityLevel,
  TrustedPkiCertificate,
} from '../types/antivirus';

const PROTECTED_SYSTEM_PATH_PATTERNS = [
  /^[a-z]:\\windows(?:\\|$)/i,
  /^[a-z]:\\program files(?: \(x86\))?(?:\\|$)/i,
  /^[a-z]:\\programdata\\microsoft(?:\\|$)/i,
  /^[a-z]:\\programdata\\isisec(?:\\|$)/i,
  /^[a-z]:\\system volume information(?:\\|$)/i,
  /^[a-z]:\\\$recycle\.bin(?:\\|$)/i,
  /^\/(etc|usr|bin|sbin|boot|sys|proc|lib|lib64|var\/lib)(?:\/|$)/i,
];

const WINDOWS_RESERVED_NAME_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

export function stripControlChars(raw: unknown, maxLen = 256): string {
  if (typeof raw !== 'string') return '';
  let out = '';
  for (let i = 0; i < raw.length && out.length < maxLen; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += raw[i];
    }
  }
  return out.trim();
}

export function isProtectedSystemPath(rawPath: string): boolean {
  const cleaned = stripControlChars(rawPath, 512).replaceAll('/', '\\');
  if (!cleaned) return true;
  if (cleaned.startsWith('\\\\')) return true; // Reject UNC & device paths (\\server\share, \\.\)
  if (cleaned.includes('..')) return true;

  const segments = cleaned.split(/[\\/]+/).filter(Boolean);
  const baseName = segments[segments.length - 1] ?? '';
  if (WINDOWS_RESERVED_NAME_RE.test(baseName)) return true;

  const normalizedUnixOrWin = rawPath.trim().replaceAll('\\', '/');
  return PROTECTED_SYSTEM_PATH_PATTERNS.some(
    (re) => re.test(cleaned) || re.test(normalizedUnixOrWin),
  );
}

export function isValidQuarantineId(id: string): boolean {
  return /^[A-Za-z0-9_-]{3,64}$/.test(id);
}

const FORBIDDEN_STORAGE_KEY_FRAGMENTS = ['tamper', 'pinhash', 'pin_hash', 'installsalt', 'masterkey'];

export function scrubSensitiveTamperKeysFromStorage(): void {
  const stores: Storage[] = [];
  try {
    stores.push(window.localStorage);
  } catch {
    // ignore
  }
  try {
    stores.push(window.sessionStorage);
  } catch {
    // ignore
  }
  for (const store of stores) {
    try {
      const toDelete: string[] = [];
      for (let i = 0; i < store.length; i += 1) {
        const key = store.key(i);
        if (!key) continue;
        const lower = key.toLowerCase();
        if (FORBIDDEN_STORAGE_KEY_FRAGMENTS.some((frag) => lower.includes(frag))) {
          toDelete.push(key);
        }
      }
      for (const key of toDelete) {
        store.removeItem(key);
      }
    } catch {
      // ignore
    }
  }
}

const VALID_SENSITIVITY: SensitivityLevel[] = ['basic', 'balanced', 'strict'];

export function sanitizeSettingsFromStorage(
  raw: unknown,
  fallback: AppSettings,
): AppSettings {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return fallback;
  }
  const rec = raw as Record<string, unknown>;
  const rawSchedule =
    rec.scanSchedule && typeof rec.scanSchedule === 'object' && !Array.isArray(rec.scanSchedule)
      ? (rec.scanSchedule as Record<string, unknown>)
      : {};
  const rawThemeSchedule =
    rec.themeSchedule && typeof rec.themeSchedule === 'object' && !Array.isArray(rec.themeSchedule)
      ? (rec.themeSchedule as Record<string, unknown>)
      : {};

  const boolOr = (val: unknown, def: boolean): boolean =>
    typeof val === 'boolean' ? val : def;

  const sensitivity: SensitivityLevel = VALID_SENSITIVITY.includes(
    rec.sensitivity as SensitivityLevel,
  )
    ? (rec.sensitivity as SensitivityLevel)
    : fallback.sensitivity;

  const legacyScheduleEnabled =
    typeof rec.scheduleEnabled === 'boolean' ? rec.scheduleEnabled : fallback.scanSchedule.enabled;
  const legacyFrequency =
    rec.scheduleFrequency === 'weekly' || rec.scheduleFrequency === 'daily'
      ? rec.scheduleFrequency
      : fallback.scanSchedule.frequency;
  const legacyTime =
    typeof rec.scheduleTime === 'string' && /^\d{2}:\d{2}$/.test(rec.scheduleTime)
      ? rec.scheduleTime
      : fallback.scanSchedule.time;

  const weekdays = Array.isArray(rawSchedule.weekdays)
    ? rawSchedule.weekdays
        .filter((d): d is 0 | 1 | 2 | 3 | 4 | 5 | 6 => Number.isInteger(d) && d >= 0 && d <= 6)
        .slice(0, 7)
    : fallback.scanSchedule.weekdays;

  const customPathRaw = stripControlChars(rawSchedule.customPath, 260);
  const safeCustomPath =
    customPathRaw && !customPathRaw.startsWith('\\\\') && !customPathRaw.includes('..')
      ? customPathRaw
      : fallback.scanSchedule.customPath;

  const dayStart =
    typeof rawThemeSchedule.dayStart === 'string' && /^\d{2}:\d{2}$/.test(rawThemeSchedule.dayStart)
      ? rawThemeSchedule.dayStart
      : fallback.themeSchedule.dayStart;
  const nightStart =
    typeof rawThemeSchedule.nightStart === 'string' &&
    /^\d{2}:\d{2}$/.test(rawThemeSchedule.nightStart)
      ? rawThemeSchedule.nightStart
      : fallback.themeSchedule.nightStart;

  return {
    realtimeFsGuard: boolOr(rec.realtimeFsGuard, fallback.realtimeFsGuard),
    behavioralMonitor: boolOr(rec.behavioralMonitor, fallback.behavioralMonitor),
    ransomwareFolderShield: boolOr(rec.ransomwareFolderShield, fallback.ransomwareFolderShield),
    webExtensionShield: boolOr(rec.webExtensionShield, fallback.webExtensionShield),
    sensitivity,
    scanSchedule: {
      enabled: boolOr(rawSchedule.enabled, legacyScheduleEnabled),
      frequency:
        rawSchedule.frequency === 'weekly' || rawSchedule.frequency === 'daily'
          ? rawSchedule.frequency
          : legacyFrequency,
      time:
        typeof rawSchedule.time === 'string' && /^\d{2}:\d{2}$/.test(rawSchedule.time)
          ? rawSchedule.time
          : legacyTime,
      weekdays: weekdays.length > 0 ? weekdays : fallback.scanSchedule.weekdays,
      scanMode:
        rawSchedule.scanMode === 'full' ||
        rawSchedule.scanMode === 'custom' ||
        rawSchedule.scanMode === 'quick'
          ? rawSchedule.scanMode
          : fallback.scanSchedule.scanMode,
      customPath: safeCustomPath,
      deferDuringGamingDnd: boolOr(
        rawSchedule.deferDuringGamingDnd,
        fallback.scanSchedule.deferDuringGamingDnd,
      ),
      onlyOnAcPower: boolOr(rawSchedule.onlyOnAcPower, fallback.scanSchedule.onlyOnAcPower),
      cpuCapPercent: rawSchedule.cpuCapPercent === 10 ? 10 : 15,
      lastRunAt:
        typeof rawSchedule.lastRunAt === 'string'
          ? stripControlChars(rawSchedule.lastRunAt, 48)
          : null,
    },
    notificationsEnabled: boolOr(rec.notificationsEnabled, fallback.notificationsEnabled),
    criticalAlertsEnabled: boolOr(rec.criticalAlertsEnabled, fallback.criticalAlertsEnabled),
    criticalAlertsBypassDnd: boolOr(rec.criticalAlertsBypassDnd, fallback.criticalAlertsBypassDnd),
    trayNotificationsEnabled: boolOr(
      rec.trayNotificationsEnabled,
      fallback.trayNotificationsEnabled,
    ),
    soundAlertsEnabled: boolOr(rec.soundAlertsEnabled, fallback.soundAlertsEnabled),
    gamingDndMode: boolOr(rec.gamingDndMode, fallback.gamingDndMode),
    cloudHashOptIn: boolOr(rec.cloudHashOptIn, fallback.cloudHashOptIn),
    autoUpdateEnabled: boolOr(rec.autoUpdateEnabled, fallback.autoUpdateEnabled),
    quarantineAutoPurge30d: boolOr(rec.quarantineAutoPurge30d, fallback.quarantineAutoPurge30d),
    selfProtectionLocked: boolOr(rec.selfProtectionLocked, fallback.selfProtectionLocked),
    minimizeToTray: boolOr(rec.minimizeToTray, fallback.minimizeToTray),
    autostartEnabled: boolOr(rec.autostartEnabled, fallback.autostartEnabled),
    autostartMinimized: boolOr(rec.autostartMinimized, fallback.autostartMinimized),
    telemetryEnabled: false,
    themeMode: rec.themeMode === 'schedule' ? 'schedule' : 'manual',
    themeSchedule: { dayStart, nightStart },
  };
}

export function sanitizeQuarantineFromStorage(
  raw: unknown,
  fallback: QuarantineItem[],
): QuarantineItem[] {
  if (!Array.isArray(raw)) return fallback;
  const clean: QuarantineItem[] = [];
  for (const entry of raw.slice(0, 200)) {
    if (!entry || typeof entry !== 'object') continue;
    const r = entry as Record<string, unknown>;
    const id = stripControlChars(r.id, 64);
    const sha256 = stripControlChars(r.sha256, 64).toLowerCase();
    const originalPath = stripControlChars(r.originalPath, 512);
    const fileName = stripControlChars(r.fileName, 160);
    if (!isValidQuarantineId(id) || !/^[0-9a-f]{64}$/.test(sha256) || !originalPath || !fileName) {
      continue;
    }
    clean.push({
      id,
      fileName,
      originalPath,
      vaultFile: `C:\\ProgramData\\isiSec\\Quarantine\\${id}.isq`,
      sha256,
      threatName: stripControlChars(r.threatName, 128) || 'Обнаруженная угроза',
      detectionLayer:
        r.detectionLayer === 'SHA-256' ||
        r.detectionLayer === 'YARA' ||
        r.detectionLayer === 'Эвристика' ||
        r.detectionLayer === 'Облачный хеш' ||
        r.detectionLayer === 'Поведенческий монитор'
          ? r.detectionLayer
          : 'Эвристика',
      sizeBytes:
        typeof r.sizeBytes === 'number' && Number.isFinite(r.sizeBytes) && r.sizeBytes >= 0
          ? Math.min(r.sizeBytes, 1024 * 1024 * 1024)
          : 0,
      quarantinedAt: stripControlChars(r.quarantinedAt, 48) || '01.12.2026, 08:00',
      encryptedAlg: 'AES-256-GCM',
    });
  }
  return clean;
}

export function sanitizeTrustedCertsFromStorage(
  raw: unknown,
  fallback: TrustedPkiCertificate[],
): TrustedPkiCertificate[] {
  if (!Array.isArray(raw)) return fallback;
  const clean: TrustedPkiCertificate[] = [];
  for (const entry of raw.slice(0, 100)) {
    if (!entry || typeof entry !== 'object') continue;
    const r = entry as Record<string, unknown>;
    const id = stripControlChars(r.id, 64);
    const thumbprintSha256 = stripControlChars(r.thumbprintSha256, 64).toLowerCase();
    const subjectCn = stripControlChars(r.subjectCn, 128);
    if (!id || !/^[0-9a-f]{64}$/.test(thumbprintSha256) || !subjectCn) continue;
    clean.push({
      id,
      subjectCn,
      issuerCn: stripControlChars(r.issuerCn, 128) || 'Trusted CA',
      thumbprintSha256,
      algorithm: stripControlChars(r.algorithm, 48) || 'X.509 PKI / SHA-256',
      validUntil: stripControlChars(r.validUntil, 32) || '01.12.2028',
      addedAt: stripControlChars(r.addedAt, 32) || '01.12.2026',
      enabled: typeof r.enabled === 'boolean' ? r.enabled : true,
    });
  }
  return clean;
}

export function sanitizeFirewallRulesFromStorage(
  raw: unknown,
  fallback: FirewallAppRule[],
): FirewallAppRule[] {
  if (!Array.isArray(raw)) return fallback;
  const clean: FirewallAppRule[] = [];
  for (const entry of raw.slice(0, 200)) {
    if (!entry || typeof entry !== 'object') continue;
    const r = entry as Record<string, unknown>;
    const id = stripControlChars(r.id, 64);
    const appName = stripControlChars(r.appName, 120);
    const exePath = stripControlChars(r.exePath, 300);
    const processName = stripControlChars(r.processName, 120);
    if (!id || !appName || !exePath || !processName || exePath.startsWith('\\\\')) continue;
    clean.push({
      id,
      appName,
      exePath,
      processName,
      portProtocol: stripControlChars(r.portProtocol, 48) || 'TCP 443',
      activeInboundConnections:
        typeof r.activeInboundConnections === 'number' &&
        Number.isFinite(r.activeInboundConnections) &&
        r.activeInboundConnections >= 0
          ? Math.floor(r.activeInboundConnections)
          : 0,
      rxBytesPerSec:
        typeof r.rxBytesPerSec === 'number' &&
        Number.isFinite(r.rxBytesPerSec) &&
        r.rxBytesPerSec >= 0
          ? Math.floor(r.rxBytesPerSec)
          : 0,
      blockInbound: typeof r.blockInbound === 'boolean' ? r.blockInbound : true,
      lastActivity: stripControlChars(r.lastActivity, 48) || 'Активно',
      custom: typeof r.custom === 'boolean' ? r.custom : undefined,
    });
  }
  return clean;
}
