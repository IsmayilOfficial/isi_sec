import { contextBridge, ipcRenderer, webUtils } from 'electron';

export type TrayActionEvent =
  | { type: 'navigate'; section: string }
  | { type: 'start-quick-scan' }
  | { type: 'toggle-setting'; key: string; value: boolean }
  | { type: 'request-toggle-shield'; key: string; value: boolean }
  | { type: 'update-databases' }
  | { type: 'realtime-alert'; alert: Record<string, unknown> };

contextBridge.exposeInMainWorld('isiSecBridge', {
  getServiceStatus: () => ipcRenderer.invoke('isisec:service-call', 'GetStatus', {}),
  scanPath: (targetPath: string) =>
    ipcRenderer.invoke('isisec:service-call', 'ScanPath', { path: targetPath }),
  startScan: (params: { mode: 'quick' | 'full' | 'custom'; path?: string }) =>
    ipcRenderer.invoke('isisec:service-call', 'StartScan', params),
  getScanProgress: (scanId: string) =>
    ipcRenderer.invoke('isisec:service-call', 'GetScanProgress', { scan_id: scanId }),
  cancelScan: (scanId: string) =>
    ipcRenderer.invoke('isisec:service-call', 'CancelScan', { scan_id: scanId }),
  getQuickScanRoots: () => ipcRenderer.invoke('isisec:get-quick-scan-roots'),
  quarantineFile: (params: { path: string; threatName?: string; detectionLayer?: string }) =>
    ipcRenderer.invoke('isisec:service-call', 'QuarantineFile', {
      path: params.path,
      threat_name: params.threatName,
      detection_layer: params.detectionLayer,
    }),
  listQuarantine: () => ipcRenderer.invoke('isisec:service-call', 'ListQuarantine', {}),
  getPathForFile: (file: File) => {
    try {
      return webUtils.getPathForFile(file);
    } catch {
      return '';
    }
  },
  restoreQuarantine: (id: string, pin?: string) =>
    ipcRenderer.invoke('isisec:service-call', 'RestoreQuarantine', { id, pin }),
  deleteQuarantine: (id: string) =>
    ipcRenderer.invoke('isisec:service-call', 'DeleteQuarantine', { id }),
  updateSettings: (settings: { sensitivity: string; dnd_mode: boolean; cloud_opt_in: boolean }) =>
    ipcRenderer.invoke('isisec:service-call', 'UpdateSettings', settings),
  getTamperStatus: () => ipcRenderer.invoke('isisec:service-call', 'GetTamperStatus', {}),
  configureTamperPin: (params: { currentPin?: string; newPin: string }) =>
    ipcRenderer.invoke('isisec:service-call', 'ConfigureTamperPin', {
      current_pin: params.currentPin,
      new_pin: params.newPin,
    }),
  setTamperEnabled: (enabled: boolean, pin?: string) =>
    ipcRenderer.invoke('isisec:service-call', 'SetTamperEnabled', { enabled, pin }),
  verifyTamperPin: (pin: string) =>
    ipcRenderer.invoke('isisec:service-call', 'VerifyTamperPin', { pin }),
  setShieldState: (shield: string, enabled: boolean, pin?: string) =>
    ipcRenderer.invoke('isisec:service-call', 'SetShieldState', { shield, enabled, pin }),
  getShieldStates: () => ipcRenderer.invoke('isisec:service-call', 'GetShieldStates', {}),
  getRealtimeAlerts: () => ipcRenderer.invoke('isisec:service-call', 'GetRealtimeAlerts', {}),
  syncWatchRoots: (userRoots?: string[]) =>
    ipcRenderer.invoke('isisec:service-call', 'SyncWatchRoots', {
      ...(userRoots ? { user_roots: userRoots } : {}),
    }),
  dismissRealtimeAlert: (id: string) =>
    ipcRenderer.invoke('isisec:service-call', 'DismissRealtimeAlert', { id }),
  showTrayNotification: (params: {
    title: string;
    body: string;
    section?: string;
    urgent?: boolean;
  }) => ipcRenderer.invoke('isisec:show-tray-notification', params),
  manageExclusion: (params: {
    action: 'add' | 'remove';
    kind: 'path' | 'sha256' | 'extension';
    value: string;
    pin?: string;
  }) => ipcRenderer.invoke('isisec:service-call', 'ManageExclusion', params),
  manageFirewallRule: (params: {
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
  }) => ipcRenderer.invoke('isisec:service-call', 'ManageFirewallRule', params),
  getSystemEvents: (limit = 50) => ipcRenderer.invoke('isisec:get-system-events', limit),
  minimizeToTray: () => ipcRenderer.invoke('isisec:minimize-to-tray'),
  syncTrayState: (state: {
    realtimeFsGuard: boolean;
    behavioralMonitor: boolean;
    ransomwareFolderShield: boolean;
    gamingDndMode: boolean;
    quarantineCount: number;
    dbVersion: string;
    minimizeToTray: boolean;
  }) => ipcRenderer.invoke('isisec:sync-tray-state', state),
  onTrayAction: (callback: (action: TrayActionEvent) => void) => {
    const listener = (_event: unknown, action: TrayActionEvent) => callback(action);
    ipcRenderer.on('isisec:tray-action', listener);
    return () => ipcRenderer.removeListener('isisec:tray-action', listener);
  },
  setAutostart: (enabled: boolean, startMinimized: boolean) =>
    ipcRenderer.invoke('isisec:set-autostart', { enabled, startMinimized }),
  getAutostart: () => ipcRenderer.invoke('isisec:get-autostart'),
  saveSchedule: (schedule: Record<string, unknown>) =>
    ipcRenderer.invoke('isisec:save-schedule', schedule),
  exportReportPdf: () => ipcRenderer.invoke('isisec:export-pdf'),
  printReportNative: () => ipcRenderer.invoke('isisec:print-native'),
  cloudCheckHash: (sha256: string) =>
    ipcRenderer.invoke('isisec:cloud-hash-check', sha256),
  getResourceMetrics: () => ipcRenderer.invoke('isisec:get-resource-metrics'),
  getDiskSmartHealth: () => ipcRenderer.invoke('isisec:get-disk-smart-health'),
  playSoundAlert: (kind: 'threat' | 'scan_complete' | 'test') =>
    ipcRenderer.invoke('isisec:play-sound-alert', { kind }),
  setAutoUpdate: (enabled: boolean) => ipcRenderer.invoke('isisec:set-auto-update', enabled),
  checkSignatureUpdates: (currentVersion: string) =>
    ipcRenderer.invoke('isisec:check-signature-updates', currentVersion),
  rollbackSignatureUpdate: () => ipcRenderer.invoke('isisec:rollback-signature-update'),
  getNetworkActivity: () => ipcRenderer.invoke('isisec:get-network-activity'),
  setQuarantineAutoPurge: (enabled: boolean, maxAgeDays = 30) =>
    ipcRenderer.invoke('isisec:set-quarantine-auto-purge', { enabled, maxAgeDays }),
  purgeExpiredQuarantine: (maxAgeDays = 30) =>
    ipcRenderer.invoke('isisec:purge-expired-quarantine', maxAgeDays),
  manageTrustedCertificate: (params: {
    action: 'add' | 'remove' | 'toggle';
    thumbprintSha256: string;
    subjectCn: string;
    enabled: boolean;
  }) => ipcRenderer.invoke('isisec:manage-trusted-certificate', params),
});
