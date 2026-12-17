import assert from 'node:assert/strict';
import test from 'node:test';
import {
  cancelServiceScan,
  fetchQuickScanRoots,
  getServiceScanProgress,
  hasDesktopScanBridge,
  mapServiceScanResult,
  scanModeToHistoryLabel,
  startServiceScan,
} from '../scannerService.ts';

function setMockWindowBridge(bridge: Record<string, unknown> | undefined) {
  (globalThis as unknown as { window?: Record<string, unknown> }).window = bridge
    ? { isiSecBridge: bridge }
    : {};
}

test('DEMO mode fails honestly when isiSecBridge scanning methods are absent', async () => {
  setMockWindowBridge(undefined);
  assert.equal(hasDesktopScanBridge(), false);

  const roots = await fetchQuickScanRoots();
  assert.equal(roots.ok, false);
  assert.equal(roots.unavailable, true);
  assert.deepEqual(roots.roots, []);

  const started = await startServiceScan({ mode: 'quick' });
  assert.equal(started.ok, false);
  assert.equal(started.unavailable, true);
  assert.equal(started.code, 'SERVICE_UNAVAILABLE');

  const prog = await getServiceScanProgress('scan-1');
  assert.equal(prog.ok, false);
  assert.equal(prog.code, 'SERVICE_UNAVAILABLE');

  const cancelled = await cancelServiceScan('scan-1');
  assert.equal(cancelled.ok, false);
});

test('fetchQuickScanRoots returns Downloads, Desktop, Temp and Startup folders from Electron', async () => {
  setMockWindowBridge({
    getQuickScanRoots: async () => [
      { label: 'Загрузки (Downloads)', path: 'C:\\Users\\Alice\\Downloads' },
      { label: 'Рабочий стол (Desktop)', path: 'C:\\Users\\Alice\\Desktop' },
      { label: 'Временные файлы (Temp)', path: 'C:\\Users\\Alice\\AppData\\Local\\Temp' },
      {
        label: 'Автозагрузка (Startup)',
        path: 'C:\\Users\\Alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
      },
    ],
  });

  const res = await fetchQuickScanRoots();
  assert.equal(res.ok, true);
  assert.equal(res.roots.length, 4);
  assert.equal(res.roots[0].path, 'C:\\Users\\Alice\\Downloads');
  assert.equal(res.roots[3].label, 'Автозагрузка (Startup)');
});

test('startServiceScan, live getServiceScanProgress, mapServiceScanResult, and cancelServiceScan work over bridge', async () => {
  let pollCall = 0;
  setMockWindowBridge({
    startScan: async ({ mode }: { mode: string }) => {
      assert.equal(mode, 'quick');
      return {
        ok: true,
        payload: {
          scan_id: '550e8400-e29b-41d4-a716-446655440000',
          target_roots: [
            'C:\\Users\\Alice\\Downloads',
            'C:\\Users\\Alice\\Desktop',
            'C:\\Users\\Alice\\AppData\\Local\\Temp',
            'C:\\Users\\Alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
          ],
        },
      };
    },
    getScanProgress: async (scanId: string) => {
      pollCall += 1;
      if (pollCall === 1) {
        return {
          ok: true,
          payload: {
            scan_id: scanId,
            mode: 'quick',
            target: 'quick',
            target_roots: ['C:\\Users\\Alice\\Downloads'],
            status: 'running',
            discovery_complete: true,
            total_files: 10,
            files_scanned: 4,
            threats_found: 1,
            progress_percent: 40,
            elapsed_seconds: 1,
            current_file: 'C:\\Users\\Alice\\Downloads\\eicar.txt',
            results: [
              {
                path: 'C:\\Users\\Alice\\Downloads\\eicar.txt',
                sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
                size_bytes: 68,
                verdict: 'Malicious',
                detection_layer: 'SHA-256',
                threat_name: 'EICAR-Test-File',
                yara_matches: [],
                heuristic: {
                  score: 100,
                  shannon_entropy: 0,
                  indicators: ['Точное совпадение SHA-256 с базой угроз'],
                },
              },
            ],
            results_omitted: 0,
            directory_findings: [
              { directory: 'C:\\Users\\Alice\\Downloads', files_checked: 4, threats_found: 1 },
            ],
          },
        };
      }
      return {
        ok: true,
        payload: {
          scan_id: scanId,
          mode: 'quick',
          target: 'quick',
          status: 'cancelled',
          discovery_complete: true,
          total_files: 10,
          files_scanned: 5,
          threats_found: 1,
          progress_percent: 50,
          elapsed_seconds: 2,
          current_file: 'C:\\Users\\Alice\\Desktop\\report.docx',
          results: [],
          results_omitted: 0,
          directory_findings: [],
        },
      };
    },
    cancelScan: async (scanId: string) => ({
      ok: true,
      payload: {
        scan_id: scanId,
        cancel_requested: true,
        status: 'cancelling',
      },
    }),
  });

  assert.equal(hasDesktopScanBridge(), true);

  const started = await startServiceScan({ mode: 'quick' });
  assert.equal(started.ok, true);
  assert.equal(started.targetRoots?.length, 4);

  const p1 = await getServiceScanProgress(started.scanId!);
  assert.equal(p1.ok, true);
  assert.equal(p1.progress?.status, 'running');
  assert.equal(p1.progress?.filesScanned, 4);
  assert.equal(p1.progress?.totalFiles, 10);
  assert.equal(p1.progress?.progressPercent, 40);
  assert.equal(p1.progress?.results[0].verdict, 'malicious');
  assert.equal(p1.progress?.results[0].detectionLayer, 'SHA-256');
  assert.equal(p1.progress?.directoryFindings[0].threatsFound, 1);

  const cancelAck = await cancelServiceScan(started.scanId!);
  assert.equal(cancelAck.ok, true);
  assert.equal(cancelAck.cancelRequested, true);

  const p2 = await getServiceScanProgress(started.scanId!);
  assert.equal(p2.ok, true);
  assert.equal(p2.progress?.status, 'cancelled');
  assert.equal(p2.progress?.filesScanned, 5);
});

test('mapServiceScanResult and scanModeToHistoryLabel normalize verdicts and layers', () => {
  const mapped = mapServiceScanResult({
    path: 'C:\\Temp\\packed.bin',
    sha256: 'a'.repeat(64),
    size_bytes: 2048,
    verdict: 'Suspicious',
    detection_layer: 'Heuristics',
    threat_name: 'Heur.Suspicious.Behavior',
    heuristic: {
      score: 65,
      shannon_entropy: 7.82,
      packer_detected: 'UPX!',
      suspicious_apis: ['VirtualAlloc'],
      double_extension: false,
      office_macro_risk: false,
      indicators: ['Высокая энтропия 7.82'],
    },
  });

  assert.equal(mapped.fileName, 'packed.bin');
  assert.equal(mapped.verdict, 'suspicious');
  assert.equal(mapped.detectionLayer, 'Эвристика');
  assert.equal(mapped.heuristic.packerDetected, 'UPX!');
  assert.equal(scanModeToHistoryLabel('quick'), 'Быстрое');
  assert.equal(scanModeToHistoryLabel('full'), 'Полное');
  assert.equal(scanModeToHistoryLabel('custom'), 'Выборочное');
});

test('service scan helpers fail closed on IPC transport exceptions', async () => {
  setMockWindowBridge({
    startScan: async () => {
      throw new Error('Named pipe timeout');
    },
    getScanProgress: async () => {
      throw new Error('Pipe broken');
    },
    cancelScan: async () => {
      throw new Error('Pipe closed');
    },
  });

  const s = await startServiceScan({ mode: 'full' });
  assert.equal(s.ok, false);
  assert.equal(s.code, 'IPC_ERROR');

  const p = await getServiceScanProgress('scan-1');
  assert.equal(p.ok, false);
  assert.equal(p.code, 'IPC_ERROR');

  const c = await cancelServiceScan('scan-1');
  assert.equal(c.ok, false);
});
