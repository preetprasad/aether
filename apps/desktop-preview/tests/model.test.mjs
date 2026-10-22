import assert from 'node:assert/strict';
import test from 'node:test';
import { parseSnapshot, validateSnapshot, deliveryPercentages, MAX_FILE_BYTES } from '../model.mjs';

function sample() {
  return {
    schema: 'aether.local-ui-snapshot.v1', app_version: '2.3.0', status: 'ok',
    storage: { engine: 'sqlcipher', integrity: 'ok' },
    delivery: { queued: 2, delivered: 5, received: 3 },
    ratchet: { outbox_packets: 7, inbox_packets: 3, accounts: 1, sessions: 2, cached_prekeys: 4 },
    limitations: ['not_live', 'not_a_security_audit', 'no_rollback_detection'],
  };
}
test('reads matching v2.3 aggregate status', () => {
  assert.equal(parseSnapshot(JSON.stringify(sample())).delivery.delivered, 5);
});
test('rejects extra sensitive values instead of displaying them', () => {
  const raw = sample(); raw.secret_message = 'do not show';
  assert.throws(() => validateSnapshot(raw), /unexpected fields/);
});
test('rejects unknown nested data', () => {
  const raw = sample(); raw.ratchet.peer_id = 'private';
  assert.throws(() => validateSnapshot(raw), /unexpected fields/);
});
test('rejects wrong schema, error state, plain SQLite', () => {
  const a=sample(); a.schema='old'; assert.throws(()=>validateSnapshot(a));
  const b=sample(); b.status='error'; assert.throws(()=>validateSnapshot(b));
  const c=sample(); c.storage.engine='sqlite'; assert.throws(()=>validateSnapshot(c));
});
test('rejects invalid numeric values and omitted limitations', () => {
  for (const value of [-1, 0.2, Number.MAX_SAFE_INTEGER+1, '2']) {
    const a=sample(); a.delivery.queued=value;
    assert.throws(()=>validateSnapshot(a));
  }
  const b=sample(); b.limitations=[]; assert.throws(()=>validateSnapshot(b));
});
test('rejects malformed and oversized JSON', () => {
  assert.throws(()=>parseSnapshot('<html>'), /not valid JSON/);
  assert.throws(()=>parseSnapshot('a'.repeat(MAX_FILE_BYTES+1)), /exceeds/);
});
test('computes percentages without division by zero', () => {
  assert.deepEqual(deliveryPercentages({queued:0,delivered:0,received:0}), {queued:0,delivered:0,received:0});
  assert.equal(deliveryPercentages({queued:1,delivered:3,received:0}).delivered,75);
});
