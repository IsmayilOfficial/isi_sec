import { contextBridge, ipcRenderer } from 'electron';

export type TrayActionEvent =
  | { type: 'navigate'; section: string }
  | { type: 'toggle-setting'; key: string; value: boolean }
  | { type: 'update-databases' };

contextBridge.exposeInMainWorld('isiSecBridge', {
  getServiceStatus: () => ipcRenderer.invoke('isisec:service-call', 'GetStatus', {}),
  scanPath: (targetPath: string) =>
    ipcRenderer.invoke('isisec:service-call', 'ScanPath', { path: targetPath }),
  restoreQuarantine: (id: string) =>
    ipcRenderer.invoke('isisec:service-call', 'RestoreQuarantine', { id }),
  deleteQuarantine: (id: string) =>
    ipcRenderer.invoke('isisec:service-call', 'DeleteQuarantine', { id }),
  updateSettings: (settings: { sensitivity: string; dnd_mode: boolean; cloud_opt_in: boolean }) =>
    ipcRenderer.invoke('isisec:service-call', 'UpdateSettings', settings),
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
  playSoundAlert: (kind: 'threat' | 'scan_complete' | 'test', wavPath?: string) =>
    ipcRenderer.invoke('isisec:play-sound-alert', { kind, wavPath }),
  setAutoUpdate: (enabled: boolean) => ipcRenderer.invoke('isisec:set-auto-update', enabled),
  checkSignatureUpdates: (currentVersion: string) =>
    ipcRenderer.invoke('isisec:check-signature-updates', currentVersion),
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
