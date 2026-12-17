import { formatQuarantineTimestamp } from './quarantineRetention';
import { extractFileNameFromPath } from './quarantineService';

export type RealtimeAlertStatus = 'pending' | 'quarantined' | 'dismissed' | 'excluded';

export interface RealtimeDetectionAlert {
  id: string;
  path: string;
  fileName: string;
  sha256: string;
  sizeBytes: number;
  verdict: 'Malicious' | 'Suspicious' | 'Clean';
  threatName: string;
  detectionLayer: string;
  eventKind: 'created' | 'modified';
  detectedAt: string;
  status: RealtimeAlertStatus;
  quarantineId?: string;
}

export interface RealtimeAlertsSnapshot {
  ok: boolean;
  unavailable?: boolean;
  enabled: boolean;
  watchedRoots: string[];
  alerts: RealtimeDetectionAlert[];
  error?: string;
}

interface ServiceRealtimeAlertDto {
  id?: string;
  path?: string;
  file_name?: string;
  sha256?: string;
  size_bytes?: number;
  verdict?: string;
  threat_name?: string;
  detection_layer?: string;
  event_kind?: string;
  detected_at?: string;
  status?: string;
  quarantine_id?: string | null;
}

interface ServiceEnvelope {
  ok?: boolean;
  payload?: Record<string, unknown>;
  error?: string | null;
}

interface RealtimeBridge {
  getRealtimeAlerts?: () => Promise<ServiceEnvelope>;
  syncWatchRoots?: (userRoots?: string[]) => Promise<ServiceEnvelope>;
  dismissRealtimeAlert?: (id: string) => Promise<ServiceEnvelope>;
}

function getRealtimeBridge(): RealtimeBridge | undefined {
  const g = globalThis as unknown as {
    window?: { isiSecBridge?: RealtimeBridge };
  };
  return g.window?.isiSecBridge;
}

export function hasRealtimeServiceBridge(): boolean {
  const bridge = getRealtimeBridge();
  return typeof bridge?.getRealtimeAlerts === 'function';
}

function normalizeVerdict(raw?: string): 'Malicious' | 'Suspicious' | 'Clean' {
  if (raw === 'Malicious') return 'Malicious';
  if (raw === 'Suspicious') return 'Suspicious';
  return 'Clean';
}

function normalizeAlertStatus(raw?: string): RealtimeAlertStatus {
  if (raw === 'quarantined' || raw === 'dismissed' || raw === 'excluded') {
    return raw;
  }
  return 'pending';
}

export function mapRealtimeAlertDto(dto: ServiceRealtimeAlertDto): RealtimeDetectionAlert {
  const fullPath = typeof dto.path === 'string' ? dto.path : '';
  const fileName =
    typeof dto.file_name === 'string' && dto.file_name.trim().length > 0
      ? dto.file_name
      : extractFileNameFromPath(fullPath);

  return {
    id: typeof dto.id === 'string' ? dto.id : `rt-${Date.now()}`,
    path: fullPath,
    fileName,
    sha256: typeof dto.sha256 === 'string' ? dto.sha256 : '',
    sizeBytes: typeof dto.size_bytes === 'number' && Number.isFinite(dto.size_bytes) ? dto.size_bytes : 0,
    verdict: normalizeVerdict(dto.verdict),
    threatName:
      typeof dto.threat_name === 'string' && dto.threat_name.trim().length > 0
        ? dto.threat_name
        : 'Обнаружена потенциальная угроза',
    detectionLayer:
      typeof dto.detection_layer === 'string' && dto.detection_layer.trim().length > 0
        ? dto.detection_layer
        : 'Эвристика',
    eventKind: dto.event_kind === 'created' ? 'created' : 'modified',
    detectedAt: formatQuarantineTimestamp(dto.detected_at || ''),
    status: normalizeAlertStatus(dto.status),
    quarantineId: typeof dto.quarantine_id === 'string' ? dto.quarantine_id : undefined,
  };
}

export async function fetchRealtimeAlertsFromService(): Promise<RealtimeAlertsSnapshot> {
  const bridge = getRealtimeBridge();
  if (typeof bridge?.getRealtimeAlerts !== 'function') {
    return {
      ok: false,
      unavailable: true,
      enabled: false,
      watchedRoots: [],
      alerts: [],
      error:
        'Мониторинг папок в реальном времени недоступен в браузерном предпросмотре DEMO (требуется служба Windows isiSecService).',
    };
  }

  try {
    const res = await bridge.getRealtimeAlerts();
    if (!res?.ok || !res.payload) {
      return {
        ok: false,
        enabled: false,
        watchedRoots: [],
        alerts: [],
        error: res?.error || 'Не удалось получить события файлового экрана от службы.',
      };
    }

    const rawRoots = Array.isArray(res.payload.watched_roots) ? res.payload.watched_roots : [];
    const watchedRoots = rawRoots.filter((r): r is string => typeof r === 'string' && r.length > 0);
    const rawAlerts = Array.isArray(res.payload.alerts)
      ? (res.payload.alerts as ServiceRealtimeAlertDto[])
      : [];

    return {
      ok: true,
      enabled: Boolean(res.payload.enabled),
      watchedRoots,
      alerts: rawAlerts.map(mapRealtimeAlertDto),
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      enabled: false,
      watchedRoots: [],
      alerts: [],
      error:
        err instanceof Error
          ? err.message
          : 'Ошибка связи со службой файлового экрана.',
    };
  }
}

export async function syncWatchRootsViaService(
  userRoots?: string[],
): Promise<{ ok: boolean; unavailable?: boolean; watchedRoots: string[]; error?: string }> {
  const bridge = getRealtimeBridge();
  if (typeof bridge?.syncWatchRoots !== 'function') {
    return {
      ok: false,
      unavailable: true,
      watchedRoots: [],
      error: 'Синхронизация отслеживаемых папок недоступна в режиме DEMO.',
    };
  }

  try {
    const res = await bridge.syncWatchRoots(userRoots);
    if (!res?.ok || !res.payload) {
      return {
        ok: false,
        watchedRoots: [],
        error: res?.error || 'Служба отклонила синхронизацию папок мониторинга.',
      };
    }
    const rawRoots = Array.isArray(res.payload.watched_roots) ? res.payload.watched_roots : [];
    return {
      ok: true,
      watchedRoots: rawRoots.filter((r): r is string => typeof r === 'string' && r.length > 0),
    };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      watchedRoots: [],
      error: err instanceof Error ? err.message : 'Ошибка IPC SyncWatchRoots',
    };
  }
}

export async function dismissRealtimeAlertViaService(
  id: string,
): Promise<{ ok: boolean; unavailable?: boolean; error?: string }> {
  const bridge = getRealtimeBridge();
  if (typeof bridge?.dismissRealtimeAlert !== 'function') {
    return {
      ok: false,
      unavailable: true,
      error: 'Операция недоступна в браузерном режиме DEMO.',
    };
  }

  try {
    const res = await bridge.dismissRealtimeAlert(id);
    if (!res?.ok) {
      return {
        ok: false,
        error: res?.error || 'Не удалось скрыть оповещение файлового экрана.',
      };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      error: err instanceof Error ? err.message : 'Ошибка IPC DismissRealtimeAlert',
    };
  }
}
