import type { TamperOperationResult, TamperStatus } from '../types/antivirus';

export const TAMPER_FREE_ATTEMPTS = 3;
export const TAMPER_BASE_BACKOFF_SECS = 30;
export const TAMPER_MAX_BACKOFF_SECS = 3600;

interface ServiceIpcEnvelope {
  ok?: boolean;
  payload?: Record<string, unknown>;
  error?: string | null;
  error_detail?: {
    code?: string;
    message?: string;
    retryable?: boolean;
  } | null;
}

interface TamperBridge {
  getTamperStatus?: () => Promise<ServiceIpcEnvelope>;
  configureTamperPin?: (params: {
    currentPin?: string;
    newPin: string;
  }) => Promise<ServiceIpcEnvelope>;
  setTamperEnabled?: (enabled: boolean, pin?: string) => Promise<ServiceIpcEnvelope>;
  verifyTamperPin?: (pin: string) => Promise<ServiceIpcEnvelope>;
  setShieldState?: (shield: string, enabled: boolean, pin?: string) => Promise<ServiceIpcEnvelope>;
  restoreQuarantine?: (id: string, pin?: string) => Promise<ServiceIpcEnvelope>;
  manageExclusion?: (params: {
    action: 'add' | 'remove';
    kind: 'path' | 'sha256' | 'extension';
    value: string;
    pin?: string;
  }) => Promise<ServiceIpcEnvelope>;
  manageFirewallRule?: (params: {
    action: 'add' | 'remove' | 'toggle';
    id: string;
    name?: string;
    direction?: 'inbound' | 'outbound';
    protocol?: 'tcp' | 'udp' | 'any';
    remoteHost?: string;
    port?: number;
    ruleAction?: 'allow' | 'block';
    enabled: boolean;
    pin?: string;
  }) => Promise<ServiceIpcEnvelope>;
}

// Хранится исключительно в оперативной памяти браузерного предпросмотра (НИКОГДА в localStorage/sessionStorage).
// В настольном приложении Windows (Electron + Rust) эталонное состояние хранится в SQLite службы SYSTEM (Argon2id).
interface InMemoryPreviewTamperState {
  installSalt: Uint8Array | null;
  derivedDigest: Uint8Array | null;
  enabled: boolean;
  failedAttempts: number;
  lockedUntilMs: number;
}

const memoryPreviewState: InMemoryPreviewTamperState = {
  installSalt: null,
  derivedDigest: null,
  enabled: false,
  failedAttempts: 0,
  lockedUntilMs: 0,
};

function getBridge(): TamperBridge | undefined {
  return (window as unknown as { isiSecBridge?: TamperBridge }).isiSecBridge;
}

export function computeTamperBackoffSeconds(failedAttempts: number): number {
  if (failedAttempts < TAMPER_FREE_ATTEMPTS) return 0;
  const exp = Math.min(failedAttempts - TAMPER_FREE_ATTEMPTS, 10);
  return Math.min(TAMPER_BASE_BACKOFF_SECS * 2 ** exp, TAMPER_MAX_BACKOFF_SECS);
}

export function validatePinFormat(pin: string): string | null {
  if (!pin || pin.length < 4 || pin.length > 32) {
    return 'PIN-код должен содержать от 4 до 32 символов.';
  }
  if (pin.trim() !== pin) {
    return 'PIN-код не должен начинаться или заканчиваться пробелом.';
  }
  for (let i = 0; i < pin.length; i += 1) {
    const code = pin.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return 'PIN-код содержит недопустимые управляющие символы.';
    }
  }
  return null;
}

export function mapServiceTamperStatus(
  raw: Record<string, unknown> | undefined,
  source: 'rust-service' | 'memory-preview' = 'rust-service',
): TamperStatus {
  const lockedOut = Boolean(raw?.locked_out ?? raw?.lockedOut ?? false);
  const lockoutRemainingSecs = Number(
    raw?.lockout_remaining_secs ?? raw?.lockoutRemainingSecs ?? 0,
  );
  const failedAttempts = Number(raw?.failed_attempts ?? raw?.failedAttempts ?? 0);
  const freeAttemptsRemaining = Number(
    raw?.free_attempts_remaining ??
      raw?.freeAttemptsRemaining ??
      Math.max(0, TAMPER_FREE_ATTEMPTS - 1 - failedAttempts),
  );
  const nextBackoffSecs = Number(
    raw?.next_backoff_secs ?? raw?.nextBackoffSecs ?? computeTamperBackoffSeconds(failedAttempts + 1),
  );

  return {
    configured: Boolean(raw?.configured ?? false),
    enabled: Boolean(raw?.enabled ?? false),
    lockedOut,
    lockoutRemainingSecs: Number.isFinite(lockoutRemainingSecs)
      ? Math.max(0, Math.floor(lockoutRemainingSecs))
      : 0,
    failedAttempts: Number.isFinite(failedAttempts) ? Math.max(0, Math.floor(failedAttempts)) : 0,
    freeAttemptsRemaining: Number.isFinite(freeAttemptsRemaining)
      ? Math.max(0, Math.floor(freeAttemptsRemaining))
      : 0,
    nextBackoffSecs: Number.isFinite(nextBackoffSecs) ? Math.max(0, Math.floor(nextBackoffSecs)) : 0,
    kdf: typeof raw?.kdf === 'string' ? raw.kdf : 'Argon2id',
    storage: typeof raw?.storage === 'string' ? raw.storage : 'SQLite',
    source,
  };
}

function getMemoryTamperStatus(nowMs = Date.now()): TamperStatus {
  const configured = memoryPreviewState.derivedDigest !== null;
  const remaining = Math.max(0, Math.ceil((memoryPreviewState.lockedUntilMs - nowMs) / 1000));
  const lockedOut = remaining > 0;
  return {
    configured,
    enabled: configured && memoryPreviewState.enabled,
    lockedOut,
    lockoutRemainingSecs: remaining,
    failedAttempts: memoryPreviewState.failedAttempts,
    freeAttemptsRemaining: Math.max(0, TAMPER_FREE_ATTEMPTS - 1 - memoryPreviewState.failedAttempts),
    nextBackoffSecs: computeTamperBackoffSeconds(memoryPreviewState.failedAttempts + 1),
    kdf: 'WebCrypto PBKDF2-SHA256 (в памяти сессии)',
    storage: 'RAM (без localStorage)',
    source: 'memory-preview',
  };
}

async function derivePreviewDigest(pin: string, salt: Uint8Array): Promise<Uint8Array> {
  const encoded = new TextEncoder().encode(pin);
  const keyMaterial = await window.crypto.subtle.importKey('raw', encoded, 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await window.crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt as unknown as BufferSource,
      iterations: 120_000,
      hash: 'SHA-256',
    },
    keyMaterial,
    256,
  );
  return new Uint8Array(bits);
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function verifyMemoryPin(pin: string | undefined, requireOnlyIfEnabled: boolean): Promise<TamperOperationResult> {
  const now = Date.now();
  const status = getMemoryTamperStatus(now);
  if (!memoryPreviewState.derivedDigest || !memoryPreviewState.installSalt) {
    return { ok: true, status };
  }
  if (requireOnlyIfEnabled && !memoryPreviewState.enabled) {
    return { ok: true, status };
  }
  if (status.lockedOut) {
    return {
      ok: false,
      code: 'TAMPER_LOCKED',
      message: `Превышено число попыток ввода PIN-кода. Повторите через ${status.lockoutRemainingSecs} сек.`,
      status,
    };
  }
  if (!pin) {
    return {
      ok: false,
      code: 'PIN_REQUIRED',
      message: 'Для изменения защищённых параметров требуется PIN-код защиты от изменений.',
      status,
    };
  }

  const candidate = await derivePreviewDigest(pin, memoryPreviewState.installSalt);
  if (constantTimeEqual(candidate, memoryPreviewState.derivedDigest)) {
    memoryPreviewState.failedAttempts = 0;
    memoryPreviewState.lockedUntilMs = 0;
    return { ok: true, status: getMemoryTamperStatus(Date.now()) };
  }

  memoryPreviewState.failedAttempts += 1;
  const backoff = computeTamperBackoffSeconds(memoryPreviewState.failedAttempts);
  if (backoff > 0) {
    memoryPreviewState.lockedUntilMs = Date.now() + backoff * 1000;
    const lockedStatus = getMemoryTamperStatus(Date.now());
    return {
      ok: false,
      code: 'TAMPER_LOCKED',
      message: `Неверный PIN-код (попытка №${memoryPreviewState.failedAttempts}). Блокировка на ${backoff} сек.`,
      status: lockedStatus,
    };
  }

  const updated = getMemoryTamperStatus(Date.now());
  return {
    ok: false,
    code: 'INVALID_PIN',
    message: `Неверный PIN-код. Осталось попыток до блокировки: ${TAMPER_FREE_ATTEMPTS - updated.failedAttempts}.`,
    status: updated,
  };
}

async function mapEnvelope(
  envelope: ServiceIpcEnvelope | undefined,
): Promise<TamperOperationResult<Record<string, unknown>>> {
  if (!envelope) {
    return { ok: false, code: 'IPC_ERROR', message: 'Пустой ответ от службы исиSec.' };
  }
  if (envelope.ok) {
    return {
      ok: true,
      payload: envelope.payload,
      status:
        envelope.payload && 'configured' in envelope.payload
          ? mapServiceTamperStatus(envelope.payload, 'rust-service')
          : undefined,
    };
  }
  const code = envelope.error_detail?.code || 'IPC_ERROR';
  const message =
    envelope.error_detail?.message ||
    envelope.error ||
    'Операция отклонена системной службой исиSec.';
  let freshStatus: TamperStatus | undefined;
  if (code === 'PIN_REQUIRED' || code === 'INVALID_PIN' || code === 'TAMPER_LOCKED') {
    const bridge = getBridge();
    try {
      const st = await bridge?.getTamperStatus?.();
      if (st?.ok && st.payload) {
        freshStatus = mapServiceTamperStatus(st.payload, 'rust-service');
      }
    } catch {
      // ignore
    }
  }
  return { ok: false, code, message, status: freshStatus };
}

export async function fetchTamperStatus(): Promise<TamperStatus> {
  const bridge = getBridge();
  if (bridge?.getTamperStatus) {
    try {
      const resp = await bridge.getTamperStatus();
      if (resp?.ok && resp.payload) {
        return mapServiceTamperStatus(resp.payload, 'rust-service');
      }
    } catch {
      // Переход к безопасному in-memory fallback в предпросмотре
    }
  }
  return getMemoryTamperStatus();
}

export async function configureTamperPin(
  newPin: string,
  currentPin?: string,
): Promise<TamperOperationResult<TamperStatus>> {
  const formatErr = validatePinFormat(newPin);
  if (formatErr) {
    return { ok: false, code: 'VALIDATION_ERROR', message: formatErr };
  }

  const bridge = getBridge();
  if (bridge?.configureTamperPin) {
    try {
      const res = await mapEnvelope(await bridge.configureTamperPin({ currentPin, newPin }));
      if (res.ok && res.payload) {
        const status = mapServiceTamperStatus(res.payload, 'rust-service');
        return { ok: true, payload: status, status };
      }
      return { ok: false, code: res.code, message: res.message, status: res.status };
    } catch {
      // Fallback в режиме автономного предпросмотра
    }
  }

  if (memoryPreviewState.derivedDigest) {
    const auth = await verifyMemoryPin(currentPin, false);
    if (!auth.ok) return { ok: false, code: auth.code, message: auth.message, status: auth.status };
  }

  const salt = new Uint8Array(32);
  window.crypto.getRandomValues(salt);
  const digest = await derivePreviewDigest(newPin, salt);
  memoryPreviewState.installSalt = salt;
  memoryPreviewState.derivedDigest = digest;
  memoryPreviewState.enabled = true;
  memoryPreviewState.failedAttempts = 0;
  memoryPreviewState.lockedUntilMs = 0;
  const status = getMemoryTamperStatus();
  return { ok: true, payload: status, status };
}

export async function setTamperProtectionEnabled(
  enabled: boolean,
  pin?: string,
): Promise<TamperOperationResult<TamperStatus>> {
  const bridge = getBridge();
  if (bridge?.setTamperEnabled) {
    try {
      const res = await mapEnvelope(await bridge.setTamperEnabled(enabled, pin));
      if (res.ok && res.payload) {
        const status = mapServiceTamperStatus(res.payload, 'rust-service');
        return { ok: true, payload: status, status };
      }
      return { ok: false, code: res.code, message: res.message, status: res.status };
    } catch {
      // Fallback для веб-предпросмотра
    }
  }

  if (!memoryPreviewState.derivedDigest) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Сначала установите PIN-код защиты от изменений.',
      status: getMemoryTamperStatus(),
    };
  }
  if (!enabled) {
    const auth = await verifyMemoryPin(pin, true);
    if (!auth.ok) return { ok: false, code: auth.code, message: auth.message, status: auth.status };
  }
  memoryPreviewState.enabled = enabled;
  const status = getMemoryTamperStatus();
  return { ok: true, payload: status, status };
}

export async function authorizeProtectedOperation(
  actionKind: 'shield' | 'quarantine' | 'exclusion' | 'firewall' | 'verify',
  pin: string | undefined,
  serviceInvoke: (bridge: TamperBridge) => Promise<ServiceIpcEnvelope | undefined>,
): Promise<TamperOperationResult> {
  const bridge = getBridge();
  if (bridge) {
    try {
      const raw = await serviceInvoke(bridge);
      if (raw) {
        const mapped = await mapEnvelope(raw);
        if (mapped.ok && !mapped.status) {
          mapped.status = await fetchTamperStatus();
        }
        return mapped;
      }
      return {
        ok: false,
        code: 'IPC_ERROR',
        message: 'Системная служба исиSec не вернула ответ.',
      };
    } catch (err) {
      return {
        ok: false,
        code: 'IPC_ERROR',
        message:
          err instanceof Error
            ? `Нет связи со службой исиSecService: ${err.message}`
            : 'Служба Windows (isiSecService) недоступна.',
      };
    }
  }

  if (actionKind === 'verify') {
    return verifyMemoryPin(pin, false);
  }
  return verifyMemoryPin(pin, true);
}
