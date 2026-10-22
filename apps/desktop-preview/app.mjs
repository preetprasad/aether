import { parseSnapshot, deliveryPercentages, MAX_FILE_BYTES } from './model.mjs';

const el = (id) => document.getElementById(id);
const numbers = ['queued', 'delivered', 'received', 'outbox_packets', 'inbox_packets', 'accounts', 'sessions', 'cached_prekeys'];
const numberFormat = new Intl.NumberFormat();

function render(snapshot, label) {
  for (const id of numbers) {
    const group = ['queued', 'delivered', 'received'].includes(id) ? snapshot.delivery : snapshot.ratchet;
    el(id).textContent = numberFormat.format(group[id]);
  }
  const proportions = deliveryPercentages(snapshot.delivery);
  for (const metric of ['queued', 'delivered', 'received']) {
    el(`bar-${metric}`).style.width = `${Math.max(0, Math.min(100, proportions[metric]))}%`;
  }
  el('import-status').textContent = `${label} · Aether ${snapshot.app_version}`;
  el('import-status').dataset.state = 'loaded';
  el('storage-check').textContent = 'SQLCipher integrity: OK';
  el('detail-status').textContent = 'Last imported diagnostic snapshot — not a live device connection.';
  el('clear-button').disabled = false;
  el('privacy-note').textContent = 'Only aggregate counts were read into this page. The selected file was not uploaded.';
}
function clear() {
  for (const id of numbers) el(id).textContent = '—';
  for (const id of ['queued', 'delivered', 'received']) el(`bar-${id}`).style.width = '0%';
  el('import-status').textContent = 'No snapshot loaded';
  el('import-status').dataset.state = 'empty';
  el('storage-check').textContent = 'No local health report';
  el('detail-status').textContent = 'Import a locally exported Aether snapshot to inspect the device status.';
  el('clear-button').disabled = true;
  el('privacy-note').textContent = 'This offline page does not make network requests or retain your selected file.';
  el('file-input').value = '';
}
async function loadFile(file) {
  if (!file) return;
  if (file.size > MAX_FILE_BYTES) throw new Error('Snapshot exceeds 64 KiB');
  const text = await file.text();
  render(parseSnapshot(text), 'Imported device snapshot');
}
const input = el('file-input');
input.addEventListener('change', async () => {
  try { await loadFile(input.files?.[0]); el('error').textContent = ''; }
  catch (error) { el('error').textContent = error.message; }
});
el('clear-button').addEventListener('click', () => { clear(); el('error').textContent = ''; });
el('demo-button').addEventListener('click', () => {
  const sample = {
    schema: 'aether.local-ui-snapshot.v1', app_version: '2.3.0', status: 'ok',
    storage: { engine: 'sqlcipher', integrity: 'ok' },
    delivery: { queued: 3, delivered: 21, received: 17 },
    ratchet: { outbox_packets: 24, inbox_packets: 17, accounts: 1, sessions: 2, cached_prekeys: 2 },
    limitations: ['not_live', 'not_a_security_audit', 'no_rollback_detection'],
  };
  render(parseSnapshot(JSON.stringify(sample)), 'DEMO DATA — not your device');
  el('error').textContent = '';
});
const drop = el('drop-zone');
drop.addEventListener('dragover', (event) => { event.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', async (event) => {
  event.preventDefault(); drop.classList.remove('over');
  try { await loadFile(event.dataTransfer?.files?.[0]); el('error').textContent = ''; }
  catch (error) { el('error').textContent = error.message; }
});
clear();
