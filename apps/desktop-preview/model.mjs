/** Aether local-only UI contract. No browser APIs or network dependencies. */
export const SCHEMA = 'aether.local-ui-snapshot.v1';
export const MAX_FILE_BYTES = 64 * 1024;

const keys = (obj, expected, where) => {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`${where} must be a JSON object`);
  }
  const actual = Object.keys(obj).sort();
  const want = [...expected].sort();
  if (actual.length !== want.length || actual.some((key, i) => key !== want[i])) {
    throw new Error(`${where} contains missing or unexpected fields`);
  }
};
const nonnegativeInt = (num, field) => {
  if (!Number.isSafeInteger(num) || num < 0) {
    throw new Error(`${field} must be a non-negative safe integer`);
  }
  return num;
};
const deliveryKeys = ['queued', 'delivered', 'received'];
const ratchetKeys = ['outbox_packets', 'inbox_packets', 'accounts', 'sessions', 'cached_prekeys'];

/** Fail closed on unknown fields: never expose message bodies, identities or routes. */
export function validateSnapshot(raw) {
  keys(raw, ['schema', 'app_version', 'status', 'storage', 'delivery', 'ratchet', 'limitations'], 'snapshot');
  if (raw.schema !== SCHEMA) throw new Error('Unsupported Aether snapshot schema');
  if (typeof raw.app_version !== 'string' || !/^\d+\.\d+\.\d+$/.test(raw.app_version)) {
    throw new Error('Invalid version');
  }
  if (raw.status !== 'ok') throw new Error('Health check did not pass');
  keys(raw.storage, ['engine', 'integrity'], 'storage');
  if (raw.storage.engine !== 'sqlcipher' || raw.storage.integrity !== 'ok') {
    throw new Error('Unhealthy or unsupported local database');
  }
  keys(raw.delivery, deliveryKeys, 'delivery');
  keys(raw.ratchet, ratchetKeys, 'ratchet');
  for (const name of deliveryKeys) nonnegativeInt(raw.delivery[name], `delivery.${name}`);
  for (const name of ratchetKeys) nonnegativeInt(raw.ratchet[name], `ratchet.${name}`);
  if (!Array.isArray(raw.limitations) || raw.limitations.length !== 3 ||
      !['not_live', 'not_a_security_audit', 'no_rollback_detection']
        .every((item) => raw.limitations.includes(item)) ||
      raw.limitations.some((item) => typeof item !== 'string')) {
    throw new Error('Missing snapshot safety limitations');
  }
  return raw;
}

export function parseSnapshot(jsonText) {
  if (typeof jsonText !== 'string' || new TextEncoder().encode(jsonText).length > MAX_FILE_BYTES) {
    throw new Error('Snapshot exceeds 64 KiB');
  }
  let raw;
  try { raw = JSON.parse(jsonText); }
  catch { throw new Error('The selected file is not valid JSON'); }
  return validateSnapshot(raw);
}

export function deliveryPercentages(delivery) {
  const total = delivery.queued + delivery.delivered + delivery.received;
  if (total === 0) return { queued: 0, delivered: 0, received: 0 };
  return {
    queued: 100 * delivery.queued / total,
    delivered: 100 * delivery.delivered / total,
    received: 100 * delivery.received / total,
  };
}
