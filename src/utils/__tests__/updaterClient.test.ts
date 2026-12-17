import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import {
  checkSignatureUpdatesInBackground,
  fetchServiceSignatureStatus,
  hasUpdaterServiceBridge,
  rollbackSignatureDatabase,
  syncAutoUpdatePreference,
} from '../updaterClient';

const g = globalThis as unknown as {
  window?: { isiSecBridge?: Record<string, unknown> };
};

afterEach(() => {
  delete g.window;
});

describe('updaterClient (Stage 5: Ed25519 + YARA-X service updater IPC)', () => {
  it('returns honest unavailable DEMO errors instead of fake signature updates when bridge is absent', async () => {
    assert.equal(hasUpdaterServiceBridge(), false);

    const status = await fetchServiceSignatureStatus();
    assert.equal(status.ok, false);
    assert.equal(status.unavailable, true);
    assert.match(status.error ?? '', /DEMO/);

    const checkRes = await checkSignatureUpdatesInBackground('2026.12.01-01');
    assert.equal(checkRes.ok, false);
    assert.equal(checkRes.unavailable, true);
    assert.equal(checkRes.updated, false);
    assert.equal(checkRes.signaturesAdded, 0);
    assert.equal(checkRes.signatureVerified, false);
    assert.equal(checkRes.via, 'unavailable');
    assert.match(checkRes.error ?? '', /DEMO/);

    const rollbackRes = await rollbackSignatureDatabase();
    assert.equal(rollbackRes.ok, false);
    assert.equal(rollbackRes.unavailable, true);
    assert.equal(rollbackRes.rolledBack, false);

    const autoRes = await syncAutoUpdatePreference(true);
    assert.equal(autoRes.ok, false);
    assert.equal(autoRes.unavailable, true);
  });

  it('maps real signed Ed25519 + YARA-X update responses and status cleanly', async () => {
    g.window = {
      isiSecBridge: {
        getServiceStatus: async () => ({
          ok: true,
          payload: {
            db_version: '2026.12.10-02',
            signature_sequence: 2,
            signatures: 42,
            yara_rules: 6,
          },
        }),
        checkSignatureUpdates: async () => ({
          ok: true,
          payload: {
            updated: true,
            previous_version: '2026.12.10-02',
            new_version: '2026.12.17-03',
            sequence: 3,
            signatures_total: 48,
            yara_rules_total: 8,
            signatures_added: 6,
            signature_verified: true,
            hot_reloaded: true,
            feed_configured: true,
            key_id: 'isisec-root-2026-k1',
            engine: 'YARA-X',
          },
        }),
        rollbackSignatureUpdate: async () => ({
          ok: true,
          payload: {
            rolled_back: true,
            new_version: '2026.12.10-02',
            sequence: 2,
            signatures_total: 42,
            yara_rules_total: 6,
            hot_reloaded: true,
            engine: 'YARA-X',
          },
        }),
      },
    };

    assert.equal(hasUpdaterServiceBridge(), true);

    const st = await fetchServiceSignatureStatus();
    assert.equal(st.ok, true);
    assert.equal(st.dbVersion, '2026.12.10-02');
    assert.equal(st.sequence, 2);
    assert.equal(st.signaturesTotal, 42);
    assert.equal(st.yaraRulesTotal, 6);

    const upd = await checkSignatureUpdatesInBackground('2026.12.10-02');
    assert.equal(upd.ok, true);
    assert.equal(upd.updated, true);
    assert.equal(upd.newVersion, '2026.12.17-03');
    assert.equal(upd.sequence, 3);
    assert.equal(upd.signaturesAdded, 6);
    assert.equal(upd.yaraRulesTotal, 8);
    assert.equal(upd.signatureVerified, true);
    assert.equal(upd.hotReloaded, true);
    assert.equal(upd.engine, 'YARA-X');
    assert.equal(upd.keyId, 'isisec-root-2026-k1');

    const rb = await rollbackSignatureDatabase();
    assert.equal(rb.ok, true);
    assert.equal(rb.rolledBack, true);
    assert.equal(rb.newVersion, '2026.12.10-02');
    assert.equal(rb.yaraRulesTotal, 6);
  });

  it('fails closed when service rejects bad Ed25519 signature or downgrade attempt', async () => {
    g.window = {
      isiSecBridge: {
        checkSignatureUpdates: async () => ({
          ok: false,
          error_detail: {
            code: 'SIGNATURE_INVALID',
            message: 'Ed25519 verification failed for untrusted key',
          },
        }),
      },
    };

    const res = await checkSignatureUpdatesInBackground('2026.12.17-03');
    assert.equal(res.ok, false);
    assert.equal(res.updated, false);
    assert.equal(res.signatureVerified, false);
    assert.equal(res.via, 'rust-service-rejected');
    assert.match(res.error ?? '', /Ed25519/);
  });
});
