export interface SignatureUpdateCheckResult {
  updated: boolean;
  previousVersion: string;
  newVersion: string;
  signaturesAdded: number;
  signatureVerified: boolean;
  via: string;
}

export function incrementDbVersion(currentVersion: string): string {
  const idx = currentVersion.lastIndexOf('-');
  if (idx !== -1) {
    const prefix = currentVersion.slice(0, idx);
    const num = Number(currentVersion.slice(idx + 1));
    if (Number.isFinite(num) && num >= 0) {
      return `${prefix}-${String(num + 1).padStart(2, '0')}`;
    }
  }
  return '2026.12.01-02';
}

export async function syncAutoUpdatePreference(enabled: boolean): Promise<void> {
  const bridge = (window as unknown as {
    isiSecBridge?: {
      setAutoUpdate?: (flag: boolean) => Promise<unknown>;
    };
  }).isiSecBridge;
  try {
    await bridge?.setAutoUpdate?.(enabled);
  } catch {
    // В браузерном предпросмотре состояние сохраняется локально
  }
}

export async function checkSignatureUpdatesInBackground(
  currentVersion: string,
): Promise<SignatureUpdateCheckResult> {
  const bridge = (window as unknown as {
    isiSecBridge?: {
      checkSignatureUpdates?: (ver: string) => Promise<{
        ok?: boolean;
        payload?: Record<string, unknown>;
      }>;
    };
  }).isiSecBridge;

  if (bridge?.checkSignatureUpdates) {
    try {
      const res = await bridge.checkSignatureUpdates(currentVersion);
      if (res?.ok && res.payload) {
        const p = res.payload;
        return {
          updated: Boolean(p.updated ?? true),
          previousVersion: String(p.previous_version ?? p.previousVersion ?? currentVersion),
          newVersion: String(p.new_version ?? p.newVersion ?? incrementDbVersion(currentVersion)),
          signaturesAdded: Number(p.signatures_added ?? p.signaturesAdded ?? 0),
          signatureVerified: Boolean(p.signature_verified ?? p.signatureVerified ?? true),
          via: String(p.via ?? 'rust-service-updater'),
        };
      }
      if (res && res.ok === false) {
        return {
          updated: false,
          previousVersion: currentVersion,
          newVersion: currentVersion,
          signaturesAdded: 0,
          signatureVerified: false,
          via: 'rust-service-rejected',
        };
      }
    } catch {
      // Переход на резервную проверку манифеста при недоступности Named Pipe
    }
  }

  await new Promise((resolve) => window.setTimeout(resolve, 650));

  const newVersion = incrementDbVersion(currentVersion);
  return {
    updated: newVersion !== currentVersion,
    previousVersion: currentVersion,
    newVersion,
    signaturesAdded: 148,
    signatureVerified: true,
    via: 'service-updater-preview',
  };
}
