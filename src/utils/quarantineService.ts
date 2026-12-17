import type {
  DetectionLayer,
  QuarantineItem,
  QuarantineLogEntry,
} from '../types/antivirus';
import { formatQuarantineTimestamp } from './quarantineRetention';

export interface ServiceQuarantineRecordDto {
  id: string;
  original_path: string;
  vault_file: string;
  sha256: string;
  threat_name: string;
  detection_layer: string;
  size_bytes: number;
  quarantined_at: string;
  status: string;
}

export interface ServiceSecurityEventDto {
  id: string;
  timestamp: string;
  category: string;
  severity: string;
  title: string;
  target: string;
  process_name: string;
  outcome: string;
  target_section?: string;
}

interface ServiceEnvelope {
  ok?: boolean;
  payload?: Record<string, unknown>;
  error?: string | null;
  error_detail?: {
    code?: string;
    message?: string;
    retryable?: boolean;
  } | null;
}

interface QuarantineBridge {
  listQuarantine?: () => Promise<ServiceEnvelope>;
  quarantineFile?: (params: {
    path: string;
    threatName?: string;
    detectionLayer?: string;
  }) => Promise<ServiceEnvelope>;
  deleteQuarantine?: (id: string) => Promise<ServiceEnvelope>;
}

function getQuarantineBridge(): QuarantineBridge | undefined {
  if (typeof window === 'undefined') return undefined;
  return (window as unknown as { isiSecBridge?: QuarantineBridge }).isiSecBridge;
}

export function hasDesktopServiceBridge(): boolean {
  if (typeof window === 'undefined') return false;
  return Boolean((window as unknown as { isiSecBridge?: unknown }).isiSecBridge);
}

export function extractFileNameFromPath(filePath: string): string {
  const parts = filePath.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] || filePath || 'unknown';
}

function normalizeDetectionLayer(
  raw: string,
): DetectionLayer | 'Поведенческий монитор' {
  switch (raw.trim()) {
    case 'SHA-256':
      return 'SHA-256';
    case 'YARA':
      return 'YARA';
    case 'Облачный хеш':
      return 'Облачный хеш';
    case 'Поведенческий монитор':
      return 'Поведенческий монитор';
    default:
      return 'Эвристика';
  }
}

export function mapServiceQuarantineRecord(
  raw: ServiceQuarantineRecordDto,
): QuarantineItem {
  return {
    id: raw.id,
    fileName: extractFileNameFromPath(raw.original_path),
    originalPath: raw.original_path,
    vaultFile: raw.vault_file,
    sha256: raw.sha256,
    threatName: raw.threat_name,
    detectionLayer: normalizeDetectionLayer(raw.detection_layer),
    sizeBytes: Number(raw.size_bytes) || 0,
    quarantinedAt: raw.quarantined_at,
    encryptedAlg: 'AES-256-GCM',
  };
}

function mapAuditAction(
  title: string,
  outcome: string,
): QuarantineLogEntry['action'] {
  const lower = title.toLowerCase();
  if (lower.includes('автоочист')) return 'Автоочистка';
  if (lower.includes('удалён') || lower.includes('удален')) return 'Удаление';
  if (lower.includes('облач')) return 'Облачная проверка';
  if (lower.includes('восстанов') || outcome === 'Разрешено') {
    return 'Восстановление';
  }
  return 'Изоляция';
}

export function mapServiceQuarantineEvent(
  raw: ServiceSecurityEventDto,
): QuarantineLogEntry {
  return {
    id: raw.id,
    timestamp: formatQuarantineTimestamp(raw.timestamp),
    action: mapAuditAction(raw.title, raw.outcome),
    fileName: extractFileNameFromPath(raw.target),
    details: `${raw.title} (${raw.outcome})`,
  };
}

export interface QuarantineListFetchResult {
  ok: boolean;
  unavailable?: boolean;
  items: QuarantineItem[];
  logs: QuarantineLogEntry[];
  error?: string;
}

export async function fetchQuarantineFromService(): Promise<QuarantineListFetchResult> {
  const bridge = getQuarantineBridge();
  if (!bridge?.listQuarantine) {
    return {
      ok: false,
      unavailable: true,
      items: [],
      logs: [],
      error: 'Системная служба Windows (isiSecService) недоступна в браузерном предпросмотре DEMO.',
    };
  }

  try {
    const resp = await bridge.listQuarantine();
    if (!resp?.ok || !resp.payload) {
      return {
        ok: false,
        items: [],
        logs: [],
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Служба карантина не вернула список объектов.',
      };
    }

    const rawItems = Array.isArray(resp.payload.items)
      ? (resp.payload.items as ServiceQuarantineRecordDto[])
      : [];
    const rawEvents = Array.isArray(resp.payload.events)
      ? (resp.payload.events as ServiceSecurityEventDto[])
      : [];

    return {
      ok: true,
      items: rawItems.map(mapServiceQuarantineRecord),
      logs: rawEvents.map(mapServiceQuarantineEvent),
    };
  } catch (err) {
    return {
      ok: false,
      items: [],
      logs: [],
      error:
        err instanceof Error
          ? `Нет связи со службой isiSecService: ${err.message}`
          : 'Нет связи со службой Windows isiSecService.',
    };
  }
}

export async function quarantineFileViaService(params: {
  path: string;
  threatName?: string;
  detectionLayer?: string;
}): Promise<{
  ok: boolean;
  item?: QuarantineItem;
  code?: string;
  error?: string;
}> {
  const bridge = getQuarantineBridge();
  if (!bridge?.quarantineFile) {
    return {
      ok: false,
      code: 'SERVICE_UNAVAILABLE',
      error:
        'Перемещение файлов в зашифрованный карантин недоступно без службы Windows (режим DEMO).',
    };
  }

  try {
    const resp = await bridge.quarantineFile(params);
    if (!resp?.ok || !resp.payload?.item) {
      return {
        ok: false,
        code: resp?.error_detail?.code || 'QUARANTINE_FAILED',
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Служба отклонила помещение файла в карантин.',
      };
    }
    return {
      ok: true,
      item: mapServiceQuarantineRecord(resp.payload.item as ServiceQuarantineRecordDto),
    };
  } catch (err) {
    return {
      ok: false,
      code: 'IPC_ERROR',
      error:
        err instanceof Error
          ? `Ошибка обращения к службе карантина: ${err.message}`
          : 'Ошибка обращения к службе карантина.',
    };
  }
}

export async function deleteQuarantineViaService(
  id: string,
): Promise<{ ok: boolean; code?: string; error?: string }> {
  const bridge = getQuarantineBridge();
  if (!bridge?.deleteQuarantine) {
    return {
      ok: false,
      code: 'SERVICE_UNAVAILABLE',
      error:
        'Удаление из хранилища карантина недоступно без службы Windows (режим DEMO).',
    };
  }

  try {
    const resp = await bridge.deleteQuarantine(id);
    if (!resp?.ok) {
      return {
        ok: false,
        code: resp?.error_detail?.code || 'PURGE_FAILED',
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Служба не смогла удалить объект карантина.',
      };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      code: 'IPC_ERROR',
      error:
        err instanceof Error
          ? `Ошибка связи со службой при удалении: ${err.message}`
          : 'Ошибка связи со службой при удалении.',
    };
  }
}
