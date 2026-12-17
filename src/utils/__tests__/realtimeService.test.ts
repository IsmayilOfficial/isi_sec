import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import {
  dismissRealtimeAlertViaService,
  fetchRealtimeAlertsFromService,
  hasRealtimeServiceBridge,
  mapRealtimeAlertDto,
  syncWatchRootsViaService,
} from '../realtimeService';

const g = globalThis as unknown as {
  window?: { isiSecBridge?: Record<string, unknown> };
};

afterEach(() => {
  delete g.window;
});

describe('realtimeService (Stage 4: Real-time folder protection IPC)', () => {
  it('returns unavailable DEMO error when Electron/Windows service bridge is absent', async () => {
    assert.equal(hasRealtimeServiceBridge(), false);

    const alertsRes = await fetchRealtimeAlertsFromService();
    assert.equal(alertsRes.ok, false);
    assert.equal(alertsRes.unavailable, true);
    assert.match(alertsRes.error ?? '', /DEMO/);

    const syncRes = await syncWatchRootsViaService(['C:\\Users\\Test\\Downloads']);
    assert.equal(syncRes.ok, false);
    assert.equal(syncRes.unavailable, true);

    const dismissRes = await dismissRealtimeAlertViaService('rt-test-1');
    assert.equal(dismissRes.ok, false);
    assert.equal(dismissRes.unavailable, true);
  });

  it('maps real-time alert DTOs cleanly from Rust service', () => {
    const mapped = mapRealtimeAlertDto({
      id: 'rt-123',
      path: 'C:\\Users\\User\\Downloads\\eicar.txt',
      sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      size_bytes: 68,
      verdict: 'Malicious',
      threat_name: 'EICAR-Test-File',
      detection_layer: 'SHA-256',
      event_kind: 'created',
      detected_at: 'unix:1735689600',
      status: 'pending',
      quarantine_id: null,
    });

    assert.equal(mapped.id, 'rt-123');
    assert.equal(mapped.fileName, 'eicar.txt');
    assert.equal(mapped.verdict, 'Malicious');
    assert.equal(mapped.threatName, 'EICAR-Test-File');
    assert.equal(mapped.eventKind, 'created');
    assert.equal(mapped.status, 'pending');
    assert.equal(mapped.quarantineId, undefined);
  });

  it('fetches watched roots and pending alerts and supports dismiss via IPC', async () => {
    const dismissed: string[] = [];
    g.window = {
      isiSecBridge: {
        getRealtimeAlerts: async () => ({
          ok: true,
          payload: {
            enabled: true,
            watched_roots: [
              'C:\\Users\\User\\Downloads',
              'C:\\Users\\User\\Desktop',
              'C:\\Users\\User\\AppData\\Local\\Temp',
            ],
            alerts: [
              {
                id: 'rt-alert-1',
                path: 'C:\\Users\\User\\Desktop\\eicar.com',
                file_name: 'eicar.com',
                sha256: '275a021b',
                size_bytes: 68,
                verdict: 'Malicious',
                threat_name: 'EICAR-Test-File',
                detection_layer: 'SHA-256',
                event_kind: 'modified',
                detected_at: 'unix:1735689600',
                status: 'pending',
              },
            ],
          },
        }),
        syncWatchRoots: async (roots?: string[]) => ({
          ok: true,
          payload: { watched_roots: roots ?? [] },
        }),
        dismissRealtimeAlert: async (id: string) => {
          dismissed.push(id);
          return { ok: true, payload: { id, status: 'dismissed' } };
        },
      },
    };

    assert.equal(hasRealtimeServiceBridge(), true);

    const syncRes = await syncWatchRootsViaService([
      'C:\\Users\\User\\Downloads',
      'C:\\Users\\User\\Desktop',
    ]);
    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.watchedRoots.length, 2);

    const snap = await fetchRealtimeAlertsFromService();
    assert.equal(snap.ok, true);
    assert.equal(snap.enabled, true);
    assert.equal(snap.watchedRoots.length, 3);
    assert.equal(snap.alerts.length, 1);
    assert.equal(snap.alerts[0].eventKind, 'modified');
    assert.equal(snap.alerts[0].status, 'pending');

    const dismissRes = await dismissRealtimeAlertViaService('rt-alert-1');
    assert.equal(dismissRes.ok, true);
    assert.deepEqual(dismissed, ['rt-alert-1']);
  });
});
