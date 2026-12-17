import assert from 'node:assert/strict';
import test from 'node:test';
import {
  findExpiredQuarantineItems,
  formatQuarantineTimestamp,
  parseQuarantinedAtMs,
  runBackgroundQuarantinePurgeCheck,
} from '../quarantineRetention.ts';
import {
  deleteQuarantineViaService,
  fetchQuarantineFromService,
  mapServiceQuarantineEvent,
  mapServiceQuarantineRecord,
  quarantineFileViaService,
} from '../quarantineService.ts';
import { authorizeProtectedOperation } from '../tamperProtection.ts';

function setMockWindowBridge(bridge: Record<string, unknown> | undefined) {
  (globalThis as unknown as { window?: Record<string, unknown> }).window = bridge
    ? { isiSecBridge: bridge }
    : {};
}

test('parseQuarantinedAtMs and formatQuarantineTimestamp handle unix:<secs> and RU dates', () => {
  const ms = parseQuarantinedAtMs('unix:1796000100');
  assert.equal(ms, 1796000100 * 1000);

  const ruMs = parseQuarantinedAtMs('01.12.2026, 09:14');
  assert.notEqual(ruMs, null);

  const formatted = formatQuarantineTimestamp('unix:1796000100');
  assert.ok(formatted.includes('2026'));

  const nowMs = (1796000100 + 35 * 86400) * 1000;
  const expired = findExpiredQuarantineItems(
    [
      {
        id: 'q-old',
        fileName: 'eicar.txt',
        originalPath: 'C:\\Users\\Alice\\Downloads\\eicar.txt',
        vaultFile: 'C:\\ProgramData\\isiSec\\Quarantine\\q-old.isq',
        sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        threatName: 'EICAR-Test-File',
        detectionLayer: 'SHA-256',
        sizeBytes: 68,
        quarantinedAt: 'unix:1796000100',
        encryptedAlg: 'AES-256-GCM',
      },
    ],
    nowMs,
    30,
  );
  assert.equal(expired.length, 1);
});

test('mapServiceQuarantineRecord and mapServiceQuarantineEvent convert service DTOs cleanly', () => {
  const item = mapServiceQuarantineRecord({
    id: 'q-123',
    original_path: 'C:\\Users\\Alice\\Downloads\\eicar.com.txt',
    vault_file: 'C:\\ProgramData\\isiSec\\Quarantine\\q-123.isq',
    sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    threat_name: 'EICAR-Test-File',
    detection_layer: 'SHA-256',
    size_bytes: 68,
    quarantined_at: 'unix:1796000100',
    status: 'isolated',
  });
  assert.equal(item.fileName, 'eicar.com.txt');
  assert.equal(item.detectionLayer, 'SHA-256');
  assert.equal(item.encryptedAlg, 'AES-256-GCM');

  const log = mapServiceQuarantineEvent({
    id: 'ev-1',
    timestamp: 'unix:1796000100',
    category: 'file-access',
    severity: 'critical',
    title: 'Файл помещён в карантин AES-256-GCM (EICAR-Test-File)',
    target: 'C:\\Users\\Alice\\Downloads\\eicar.com.txt',
    process_name: 'Administrator(pid=100)',
    outcome: 'Изолировано',
    target_section: 'quarantine',
  });
  assert.equal(log.action, 'Изоляция');
  assert.equal(log.fileName, 'eicar.com.txt');
});

test('fetchQuarantineFromService returns unavailable in DEMO mode and maps real items when bridge responds', async () => {
  setMockWindowBridge(undefined);
  const demoRes = await fetchQuarantineFromService();
  assert.equal(demoRes.ok, false);
  assert.equal(demoRes.unavailable, true);
  assert.deepEqual(demoRes.items, []);

  setMockWindowBridge({
    listQuarantine: async () => ({
      ok: true,
      payload: {
        items: [
          {
            id: 'q-real-1',
            original_path: 'C:\\Users\\Alice\\Downloads\\sample.txt',
            vault_file: 'C:\\ProgramData\\isiSec\\Quarantine\\q-real-1.isq',
            sha256: 'a'.repeat(64),
            threat_name: 'EICAR-Test-File',
            detection_layer: 'SHA-256',
            size_bytes: 68,
            quarantined_at: 'unix:1796000100',
            status: 'isolated',
          },
        ],
        events: [],
      },
    }),
  });
  const liveRes = await fetchQuarantineFromService();
  assert.equal(liveRes.ok, true);
  assert.equal(liveRes.items.length, 1);
  assert.equal(liveRes.items[0].id, 'q-real-1');
});

test('quarantineFileViaService, deleteQuarantineViaService, and authorizeProtectedOperation fail closed on bridge errors', async () => {
  setMockWindowBridge({
    quarantineFile: async () => ({
      ok: false,
      error_detail: { code: 'NOT_FOUND', message: 'Файл не найден' },
    }),
    deleteQuarantine: async () => {
      throw new Error('ENOENT pipe disconnected');
    },
    purgeExpiredQuarantine: async () => {
      throw new Error('ENOENT pipe disconnected');
    },
  });

  const qFail = await quarantineFileViaService({ path: 'C:\\temp\\missing.txt' });
  assert.equal(qFail.ok, false);
  assert.equal(qFail.code, 'NOT_FOUND');

  const dFail = await deleteQuarantineViaService('q-1');
  assert.equal(dFail.ok, false);
  assert.equal(dFail.code, 'IPC_ERROR');

  const purgeFail = await runBackgroundQuarantinePurgeCheck([], 30);
  assert.equal(purgeFail.via, 'unavailable');
  assert.equal(purgeFail.purgedFromServiceCount, 0);

  const tamperFail = await authorizeProtectedOperation('quarantine', undefined, async () => {
    throw new Error('pipe closed');
  });
  assert.equal(tamperFail.ok, false);
  assert.equal(tamperFail.code, 'IPC_ERROR');
});
