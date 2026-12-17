import type { QuarantineItem } from '../types/antivirus';

export const QUARANTINE_RETENTION_DAYS = 30;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Разбирает строку времени вида "unix:1796000000", "01.12.2026, 09:14", "01.12.2026" или ISO-8601 в миллисекунды Unix.
 */
export function parseQuarantinedAtMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const unixMatch = trimmed.match(/^unix:(\d+)$/i);
  if (unixMatch) {
    const secs = Number(unixMatch[1]);
    return Number.isFinite(secs) ? secs * 1000 : null;
  }

  const ruMatch = trimmed.match(
    /^(\d{2})\.(\d{2})\.(\d{4})(?:,?\s+(\d{2}):(\d{2})(?::(\d{2}))?)?$/,
  );
  if (ruMatch) {
    const day = Number(ruMatch[1]);
    const month = Number(ruMatch[2]) - 1;
    const year = Number(ruMatch[3]);
    const hour = Number(ruMatch[4] ?? 0);
    const minute = Number(ruMatch[5] ?? 0);
    const second = Number(ruMatch[6] ?? 0);
    const dt = new Date(year, month, day, hour, minute, second);
    return Number.isNaN(dt.getTime()) ? null : dt.getTime();
  }

  const parsed = Date.parse(trimmed);
  return Number.isNaN(parsed) ? null : parsed;
}

export function formatQuarantineTimestamp(raw: string): string {
  const ms = parseQuarantinedAtMs(raw);
  if (ms === null) return raw || '—';
  return new Date(ms).toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function isOlderThanRetentionDays(
  quarantinedAt: string,
  nowMs = Date.now(),
  maxAgeDays = QUARANTINE_RETENTION_DAYS,
): boolean {
  const ts = parseQuarantinedAtMs(quarantinedAt);
  if (ts === null) return false;
  return nowMs - ts >= maxAgeDays * MS_PER_DAY;
}

export function findExpiredQuarantineItems(
  items: QuarantineItem[],
  nowMs = Date.now(),
  maxAgeDays = QUARANTINE_RETENTION_DAYS,
): QuarantineItem[] {
  return items.filter((item) =>
    isOlderThanRetentionDays(item.quarantinedAt, nowMs, maxAgeDays),
  );
}

export async function syncQuarantineAutoPurgePreference(
  enabled: boolean,
  maxAgeDays = QUARANTINE_RETENTION_DAYS,
): Promise<void> {
  const bridge = (window as unknown as {
    isiSecBridge?: {
      setQuarantineAutoPurge?: (flag: boolean, days?: number) => Promise<unknown>;
    };
  }).isiSecBridge;

  try {
    await bridge?.setQuarantineAutoPurge?.(enabled, maxAgeDays);
  } catch {
    // В браузерном предпросмотре служба недоступна
  }
}

export interface QuarantinePurgeCheckResult {
  expiredItems: QuarantineItem[];
  purgedFromServiceCount: number;
  via: 'rust-service' | 'electron-host' | 'unavailable';
  error?: string;
}

export async function runBackgroundQuarantinePurgeCheck(
  items: QuarantineItem[],
  maxAgeDays = QUARANTINE_RETENTION_DAYS,
): Promise<QuarantinePurgeCheckResult> {
  const expiredItems = findExpiredQuarantineItems(items, Date.now(), maxAgeDays);

  const bridge = (window as unknown as {
    isiSecBridge?: {
      purgeExpiredQuarantine?: (days?: number) => Promise<{
        ok?: boolean;
        payload?: Record<string, unknown>;
        error?: string;
      }>;
    };
  }).isiSecBridge;

  if (bridge?.purgeExpiredQuarantine) {
    try {
      const res = await bridge.purgeExpiredQuarantine(maxAgeDays);
      if (res?.ok && res.payload) {
        const rawSource = String(res.payload.source ?? 'rust-service');
        const via =
          rawSource === 'electron-host' ? 'electron-host' : 'rust-service';
        return {
          expiredItems,
          purgedFromServiceCount: Number(
            res.payload.purged_count ?? res.payload.purgedCount ?? 0,
          ),
          via,
        };
      }
      return {
        expiredItems,
        purgedFromServiceCount: 0,
        via: 'unavailable',
        error: res?.error || 'Служба карантина не подтвердила автоочистку.',
      };
    } catch (err) {
      return {
        expiredItems,
        purgedFromServiceCount: 0,
        via: 'unavailable',
        error:
          err instanceof Error
            ? err.message
            : 'Нет связи со службой при автоочистке.',
      };
    }
  }

  return {
    expiredItems,
    purgedFromServiceCount: 0,
    via: 'unavailable',
    error: 'Автоочистка карантина требует подключения к службе Windows (режим DEMO).',
  };
}
