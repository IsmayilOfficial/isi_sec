import type {
  DetectionLayer,
  FileScanResult,
  ScanDirectoryFinding,
  ScanHistoryEntry,
  ThreatVerdict,
} from '../types/antivirus';
import { extractFileNameFromPath } from './quarantineService';

export interface QuickScanRootInfo {
  label: string;
  path: string;
}

export type ServiceScanStatus =
  | 'running'
  | 'cancelling'
  | 'completed'
  | 'cancelled'
  | 'failed';

export interface ServiceScanFileResultDto {
  path: string;
  sha256: string;
  size_bytes: number;
  verdict: 'Clean' | 'Suspicious' | 'Malicious' | string;
  detection_layer?: string | null;
  threat_name?: string | null;
  yara_matches?: Array<{ rule_name: string }>;
  heuristic?: {
    score?: number;
    shannon_entropy?: number;
    packer_detected?: string | null;
    suspicious_apis?: string[];
    double_extension?: boolean;
    office_macro_risk?: boolean;
    indicators?: string[];
  };
}

export interface ServiceDirectorySummaryDto {
  directory: string;
  files_checked: number;
  threats_found: number;
}

export interface ServiceScanProgress {
  scanId: string;
  mode: 'quick' | 'full' | 'custom';
  target: string;
  targetRoots: string[];
  status: ServiceScanStatus;
  discoveryComplete: boolean;
  totalFiles: number;
  filesScanned: number;
  threatsFound: number;
  progressPercent: number;
  elapsedSeconds: number;
  currentFile: string;
  results: FileScanResult[];
  resultsOmitted: number;
  directoryFindings: ScanDirectoryFinding[];
  error?: string;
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

interface ScanBridge {
  startScan?: (params: {
    mode: 'quick' | 'full' | 'custom';
    path?: string;
  }) => Promise<ServiceEnvelope>;
  getScanProgress?: (scanId: string) => Promise<ServiceEnvelope>;
  cancelScan?: (scanId: string) => Promise<ServiceEnvelope>;
  getQuickScanRoots?: () => Promise<QuickScanRootInfo[]>;
}

function getScanBridge(): ScanBridge | undefined {
  if (typeof window === 'undefined') return undefined;
  return (window as unknown as { isiSecBridge?: ScanBridge }).isiSecBridge;
}

export function hasDesktopScanBridge(): boolean {
  const bridge = getScanBridge();
  return Boolean(
    bridge?.startScan && bridge?.getScanProgress && bridge?.cancelScan,
  );
}

function mapVerdict(raw: string): ThreatVerdict {
  const lower = raw.trim().toLowerCase();
  if (lower === 'malicious') return 'malicious';
  if (lower === 'suspicious') return 'suspicious';
  return 'clean';
}

function mapDetectionLayer(
  raw: string | null | undefined,
): DetectionLayer | null {
  if (!raw) return null;
  switch (raw.trim()) {
    case 'SHA-256':
      return 'SHA-256';
    case 'YARA':
      return 'YARA';
    case 'CloudHash':
    case 'Облачный хеш':
      return 'Облачный хеш';
    default:
      return 'Эвристика';
  }
}

export function mapServiceScanResult(
  dto: ServiceScanFileResultDto,
  index = 0,
): FileScanResult {
  const heur = dto.heuristic ?? {};
  return {
    id: `svc-${dto.sha256.slice(0, 12)}-${index}-${extractFileNameFromPath(dto.path)}`,
    fileName: extractFileNameFromPath(dto.path),
    filePath: dto.path,
    sizeBytes: Number(dto.size_bytes) || 0,
    sha256: dto.sha256 || '',
    verdict: mapVerdict(dto.verdict || 'Clean'),
    detectionLayer: mapDetectionLayer(dto.detection_layer),
    threatName: dto.threat_name ?? null,
    yaraRules: Array.isArray(dto.yara_matches)
      ? dto.yara_matches.map((m) => m.rule_name).filter(Boolean)
      : [],
    heuristic: {
      score: Number(heur.score) || 0,
      entropy: Number(heur.shannon_entropy) || 0,
      packerDetected: heur.packer_detected ?? null,
      suspiciousApis: Array.isArray(heur.suspicious_apis)
        ? heur.suspicious_apis
        : [],
      doubleExtension: Boolean(heur.double_extension),
      officeMacroRisk: Boolean(heur.office_macro_risk),
      indicators: Array.isArray(heur.indicators) ? heur.indicators : [],
    },
    cloudChecked: dto.detection_layer === 'CloudHash',
    scannedAt: new Date().toLocaleTimeString('ru-RU'),
  };
}

export function scanModeToHistoryLabel(
  mode: 'quick' | 'full' | 'custom',
): ScanHistoryEntry['mode'] {
  if (mode === 'full') return 'Полное';
  if (mode === 'custom') return 'Выборочное';
  return 'Быстрое';
}

export async function fetchQuickScanRoots(): Promise<{
  ok: boolean;
  unavailable?: boolean;
  roots: QuickScanRootInfo[];
}> {
  const bridge = getScanBridge();
  if (!bridge?.getQuickScanRoots) {
    return {
      ok: false,
      unavailable: true,
      roots: [],
    };
  }
  try {
    const roots = await bridge.getQuickScanRoots();
    return {
      ok: true,
      roots: Array.isArray(roots) ? roots : [],
    };
  } catch {
    return {
      ok: false,
      roots: [],
    };
  }
}

export async function startServiceScan(params: {
  mode: 'quick' | 'full' | 'custom';
  path?: string;
}): Promise<{
  ok: boolean;
  unavailable?: boolean;
  scanId?: string;
  targetRoots?: string[];
  code?: string;
  error?: string;
}> {
  const bridge = getScanBridge();
  if (!bridge?.startScan) {
    return {
      ok: false,
      unavailable: true,
      code: 'SERVICE_UNAVAILABLE',
      error:
        'Системная служба Windows (isiSecService) недоступна в браузерном предпросмотре DEMO.',
    };
  }

  try {
    const resp = await bridge.startScan(params);
    if (!resp?.ok || !resp.payload?.scan_id) {
      return {
        ok: false,
        code: resp?.error_detail?.code || 'SCAN_START_FAILED',
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Служба не смогла запустить сканирование.',
      };
    }
    const targetRoots = Array.isArray(resp.payload.target_roots)
      ? resp.payload.target_roots.map((r) => String(r))
      : [];
    return {
      ok: true,
      scanId: String(resp.payload.scan_id),
      targetRoots,
    };
  } catch (err) {
    return {
      ok: false,
      code: 'IPC_ERROR',
      error:
        err instanceof Error
          ? `Ошибка запуска сканирования через isiSecService: ${err.message}`
          : 'Ошибка запуска сканирования через isiSecService.',
    };
  }
}

export async function getServiceScanProgress(scanId: string): Promise<{
  ok: boolean;
  progress?: ServiceScanProgress;
  code?: string;
  error?: string;
}> {
  const bridge = getScanBridge();
  if (!bridge?.getScanProgress) {
    return {
      ok: false,
      code: 'SERVICE_UNAVAILABLE',
      error: 'Служба сканирования недоступна в браузерном режиме DEMO.',
    };
  }

  try {
    const resp = await bridge.getScanProgress(scanId);
    if (!resp?.ok || !resp.payload) {
      return {
        ok: false,
        code: resp?.error_detail?.code || 'SCAN_PROGRESS_FAILED',
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Не удалось получить прогресс сканирования от службы.',
      };
    }
    const p = resp.payload;
    const rawResults = Array.isArray(p.results)
      ? (p.results as ServiceScanFileResultDto[])
      : [];
    const rawDirs = Array.isArray(p.directory_findings)
      ? (p.directory_findings as ServiceDirectorySummaryDto[])
      : [];

    const modeRaw = String(p.mode || 'quick');
    const mode: 'quick' | 'full' | 'custom' =
      modeRaw === 'full' || modeRaw === 'custom' ? modeRaw : 'quick';

    const statusRaw = String(p.status || 'running');
    const status: ServiceScanStatus =
      statusRaw === 'cancelling' ||
      statusRaw === 'completed' ||
      statusRaw === 'cancelled' ||
      statusRaw === 'failed'
        ? statusRaw
        : 'running';

    return {
      ok: true,
      progress: {
        scanId: String(p.scan_id || scanId),
        mode,
        target: String(p.target || mode),
        targetRoots: Array.isArray(p.target_roots)
          ? p.target_roots.map((r) => String(r))
          : [],
        status,
        discoveryComplete: Boolean(p.discovery_complete),
        totalFiles: Number(p.total_files) || 0,
        filesScanned: Number(p.files_scanned) || 0,
        threatsFound: Number(p.threats_found) || 0,
        progressPercent: Number(p.progress_percent) || 0,
        elapsedSeconds: Number(p.elapsed_seconds) || 0,
        currentFile: String(p.current_file || ''),
        results: rawResults.map((item, idx) => mapServiceScanResult(item, idx)),
        resultsOmitted: Number(p.results_omitted) || 0,
        directoryFindings: rawDirs.map((d) => ({
          directory: d.directory,
          filesChecked: Number(d.files_checked) || 0,
          threatsFound: Number(d.threats_found) || 0,
        })),
        error: typeof p.error === 'string' && p.error ? p.error : undefined,
      },
    };
  } catch (err) {
    return {
      ok: false,
      code: 'IPC_ERROR',
      error:
        err instanceof Error
          ? `Потеряна связь со службой во время сканирования: ${err.message}`
          : 'Потеряна связь со службой во время сканирования.',
    };
  }
}

export async function cancelServiceScan(scanId: string): Promise<{
  ok: boolean;
  cancelRequested?: boolean;
  status?: string;
  error?: string;
}> {
  const bridge = getScanBridge();
  if (!bridge?.cancelScan) {
    return {
      ok: false,
      error: 'Служба сканирования недоступна в браузерном режиме DEMO.',
    };
  }

  try {
    const resp = await bridge.cancelScan(scanId);
    if (!resp?.ok) {
      return {
        ok: false,
        error:
          resp?.error_detail?.message ||
          resp?.error ||
          'Служба отклонила запрос на отмену сканирования.',
      };
    }
    return {
      ok: true,
      cancelRequested: Boolean(resp.payload?.cancel_requested ?? true),
      status:
        typeof resp.payload?.status === 'string'
          ? resp.payload.status
          : 'cancelling',
    };
  } catch (err) {
    return {
      ok: false,
      error:
        err instanceof Error
          ? `Ошибка отправки команды отмены: ${err.message}`
          : 'Ошибка отправки команды отмены.',
    };
  }
}
