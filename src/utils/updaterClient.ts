export interface SignatureUpdateCheckResult {
  ok: boolean;
  unavailable?: boolean;
  updated: boolean;
  previousVersion: string;
  newVersion: string;
  sequence?: number;
  signaturesTotal?: number;
  yaraRulesTotal?: number;
  signaturesAdded: number;
  signatureVerified: boolean;
  hotReloaded?: boolean;
  feedConfigured?: boolean;
  keyId?: string;
  engine?: string;
  via: string;
  error?: string;
}

export interface ServiceSignatureStatus {
  ok: boolean;
  unavailable?: boolean;
  dbVersion?: string;
  sequence?: number;
  signaturesTotal?: number;
  yaraRulesTotal?: number;
  error?: string;
}

export interface SignatureRollbackResult {
  ok: boolean;
  unavailable?: boolean;
  rolledBack: boolean;
  newVersion?: string;
  sequence?: number;
  signaturesTotal?: number;
  yaraRulesTotal?: number;
  hotReloaded?: boolean;
  engine?: string;
  error?: string;
}

interface UpdaterBridge {
  getServiceStatus?: () => Promise<{
    ok?: boolean;
    unavailable?: boolean;
    error?: string;
    error_detail?: { message?: string };
    payload?: Record<string, unknown>;
  }>;
  setAutoUpdate?: (flag: boolean) => Promise<{
    ok?: boolean;
    unavailable?: boolean;
    error?: string;
  }>;
  checkSignatureUpdates?: (ver: string) => Promise<{
    ok?: boolean;
    unavailable?: boolean;
    error?: string;
    error_detail?: { code?: string; message?: string };
    payload?: Record<string, unknown>;
  }>;
  rollbackSignatureUpdate?: () => Promise<{
    ok?: boolean;
    unavailable?: boolean;
    error?: string;
    error_detail?: { code?: string; message?: string };
    payload?: Record<string, unknown>;
  }>;
}

function getUpdaterBridge(): UpdaterBridge | undefined {
  if (typeof window === 'undefined') return undefined;
  return (window as unknown as { isiSecBridge?: UpdaterBridge }).isiSecBridge;
}

export function hasUpdaterServiceBridge(): boolean {
  return Boolean(getUpdaterBridge()?.checkSignatureUpdates);
}

export async function fetchServiceSignatureStatus(): Promise<ServiceSignatureStatus> {
  const bridge = getUpdaterBridge();
  if (!bridge?.getServiceStatus) {
    return {
      ok: false,
      unavailable: true,
      error: 'Служба isiSecService недоступна в браузерном режиме DEMO.',
    };
  }
  try {
    const res = await bridge.getServiceStatus();
    if (res?.ok && res.payload) {
      const p = res.payload;
      return {
        ok: true,
        dbVersion: typeof p.db_version === 'string' ? p.db_version : undefined,
        sequence: typeof p.signature_sequence === 'number' ? p.signature_sequence : undefined,
        signaturesTotal: typeof p.signatures === 'number' ? p.signatures : undefined,
        yaraRulesTotal: typeof p.yara_rules === 'number' ? p.yara_rules : undefined,
      };
    }
    return {
      ok: false,
      unavailable: Boolean(res?.unavailable),
      error: res?.error ?? res?.error_detail?.message ?? 'Не удалось получить статус баз сигнатур.',
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      error: err instanceof Error ? err.message : 'Сбой подключения к службе isiSecService.',
    };
  }
}

export async function syncAutoUpdatePreference(
  enabled: boolean,
): Promise<{ ok: boolean; unavailable?: boolean; error?: string }> {
  const bridge = getUpdaterBridge();
  if (!bridge?.setAutoUpdate) {
    return {
      ok: false,
      unavailable: true,
      error: 'Служба isiSecService недоступна в браузерном режиме DEMO.',
    };
  }
  try {
    const res = await bridge.setAutoUpdate(enabled);
    if (res?.ok) {
      return { ok: true };
    }
    return {
      ok: false,
      unavailable: Boolean(res?.unavailable),
      error: res?.error ?? 'Не удалось сохранить настройку автообновления в службе.',
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      error: err instanceof Error ? err.message : 'Сбой IPC при сохранении автообновления.',
    };
  }
}

export async function checkSignatureUpdatesInBackground(
  currentVersion: string,
): Promise<SignatureUpdateCheckResult> {
  const bridge = getUpdaterBridge();
  if (!bridge?.checkSignatureUpdates) {
    return {
      ok: false,
      unavailable: true,
      updated: false,
      previousVersion: currentVersion,
      newVersion: currentVersion,
      signaturesAdded: 0,
      signatureVerified: false,
      via: 'unavailable',
      error:
        'Проверка подписанных обновлений (Ed25519 + YARA-X) недоступна в браузерном режиме DEMO без службы isiSecService.',
    };
  }

  try {
    const res = await bridge.checkSignatureUpdates(currentVersion);
    if (res?.ok && res.payload) {
      const p = res.payload;
      return {
        ok: true,
        updated: Boolean(p.updated ?? false),
        previousVersion: String(p.previous_version ?? p.previousVersion ?? currentVersion),
        newVersion: String(p.new_version ?? p.newVersion ?? currentVersion),
        sequence: typeof p.sequence === 'number' ? p.sequence : undefined,
        signaturesTotal: typeof p.signatures_total === 'number' ? p.signatures_total : undefined,
        yaraRulesTotal: typeof p.yara_rules_total === 'number' ? p.yara_rules_total : undefined,
        signaturesAdded: Number(p.signatures_added ?? p.signaturesAdded ?? 0),
        signatureVerified: Boolean(p.signature_verified ?? p.signatureVerified ?? false),
        hotReloaded: typeof p.hot_reloaded === 'boolean' ? p.hot_reloaded : undefined,
        feedConfigured: typeof p.feed_configured === 'boolean' ? p.feed_configured : undefined,
        keyId: typeof p.key_id === 'string' ? p.key_id : undefined,
        engine: typeof p.engine === 'string' ? p.engine : undefined,
        via: String(p.via ?? 'rust-service-updater'),
      };
    }

    const msg =
      res?.error ??
      res?.error_detail?.message ??
      'Служба отклонила пакет обновлений (проверка Ed25519 или анти-отката).';
    return {
      ok: false,
      unavailable: Boolean(res?.unavailable),
      updated: false,
      previousVersion: currentVersion,
      newVersion: currentVersion,
      signaturesAdded: 0,
      signatureVerified: false,
      via: res?.unavailable ? 'service-unavailable' : 'rust-service-rejected',
      error: msg,
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      updated: false,
      previousVersion: currentVersion,
      newVersion: currentVersion,
      signaturesAdded: 0,
      signatureVerified: false,
      via: 'service-unavailable',
      error:
        err instanceof Error
          ? err.message
          : 'Системная служба isiSecService недоступна по Named Pipe.',
    };
  }
}

export async function rollbackSignatureDatabase(): Promise<SignatureRollbackResult> {
  const bridge = getUpdaterBridge();
  if (!bridge?.rollbackSignatureUpdate) {
    return {
      ok: false,
      unavailable: true,
      rolledBack: false,
      error: 'Откат сигнатурных баз недоступен в браузерном режиме DEMO.',
    };
  }
  try {
    const res = await bridge.rollbackSignatureUpdate();
    if (res?.ok && res.payload) {
      const p = res.payload;
      return {
        ok: true,
        rolledBack: Boolean(p.rolled_back ?? true),
        newVersion: typeof p.new_version === 'string' ? p.new_version : undefined,
        sequence: typeof p.sequence === 'number' ? p.sequence : undefined,
        signaturesTotal: typeof p.signatures_total === 'number' ? p.signatures_total : undefined,
        yaraRulesTotal: typeof p.yara_rules_total === 'number' ? p.yara_rules_total : undefined,
        hotReloaded: typeof p.hot_reloaded === 'boolean' ? p.hot_reloaded : undefined,
        engine: typeof p.engine === 'string' ? p.engine : undefined,
      };
    }
    return {
      ok: false,
      unavailable: Boolean(res?.unavailable),
      rolledBack: false,
      error:
        res?.error ??
        res?.error_detail?.message ??
        'Предыдущая версия сигнатур для отката недоступна.',
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      rolledBack: false,
      error: err instanceof Error ? err.message : 'Сбой IPC при откате баз сигнатур.',
    };
  }
}
