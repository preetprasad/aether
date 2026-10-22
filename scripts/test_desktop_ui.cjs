// Dependency-free simulation of the Tauri IPC boundary and DOM; does NOT
// execute Rust, native Tauri, SQLCipher or the cryptographic network engine.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { TextEncoder } = require('node:util');
class Element {
  constructor(id) {
    this.id=id; this.textContent=''; this.value=''; this.disabled=false;
    this.children=[]; this.listeners={}; this.className=''; this.classes=new Set(['hidden']);
    this.classList={add:n=>this.classes.add(n), remove:n=>this.classes.delete(n), contains:n=>this.classes.has(n)};
  }
  addEventListener(event, fn) { this.listeners[event]=fn; }
  append(...children) { this.children.push(...children); }
  replaceChildren() { this.children=[]; }
}
(async () => {
  const ids=new Map();
  const get=id=>{ if(!ids.has(id)) ids.set(id,new Element(id)); return ids.get(id); };
  const document={getElementById:get, createElement:tag=>new Element(tag)};
  const peer='b'.repeat(64), calls=[];
  let imported=false, queued=false, delivered=false, running=false;
  let pollCallback;
  let delayedInbox;
  let resolveDelayedInbox;
  const overview=()=>({schema:'aether.desktop.overview.v1',identity_fingerprint:'a'.repeat(64),queued:queued&&!delivered?1:0,delivered:delivered?1:0,received:1,sqlcipher_checked:true});
  const invoke=async (command, args) => {
    calls.push([command,args]);
    switch(command) {
      case 'unlock_profile': return overview();
      case 'get_overview': return overview();
      case 'get_contacts': return imported?[{fingerprint:peer}]:[{fingerprint:peer}];
      case 'get_recent_inbox': return delayedInbox || [{sender_id:peer,message_id:'m1',plaintext:'<img src=x onerror=alert(1)>'}];
      case 'get_recent_outbox': return queued?[{recipient_id:peer,message_id:'m2',status:delivered?'delivered':'queued'}]:[];
      case 'import_contact': imported=true; return null;
      case 'set_direct_route': return null;
      case 'queue_ratchet_message': queued=true; return {message_id:'m2',status:'queued'};
      case 'deliver_ratchet_now': delivered=true; return {delivered:1,remaining_total:0};
      case 'lock_profile': running=false; return null;
      case 'p2p_status': return {running,address:running?'127.0.0.1:7878':null,auto_retry:running};
      case 'start_p2p': running=true; return {running:true,address:args.bind,auto_retry:true};
      case 'stop_p2p': running=false; return {running:false,address:null,auto_retry:false};
      default: throw new Error('Unexpected IPC command: '+command);
    }
  };
  const window={__TAURI__:{core:{invoke}}};
  const context=vm.createContext({document,window,console,TextEncoder,setInterval:fn=>{pollCallback=fn;return 1;}});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../apps/desktop/web/app.js'),'utf8'),context);
  get('profile').value='/tmp/local'; get('secret').value='secret-for-test';
  await get('unlock-form').listeners.submit({preventDefault(){}});
  assert.equal(get('secret').value,'','passphrase input should clear immediately');
  assert.equal(get('fingerprint').textContent, 'a'.repeat(64));
  assert.equal(get('p2p-state').textContent.includes('Stopped'),true);
  get('p2p-bind').value='127.0.0.1:7878'; get('p2p-poll').value='1000';
  await get('p2p-form').listeners.submit({preventDefault(){}});
  assert.ok(calls.some(([name])=>name==='start_p2p'));
  assert.equal(get('p2p-state').textContent.includes('Running locally'),true);
  assert.equal(get('start-p2p').disabled,true, 'duplicate engine start should be disabled');
  await get('stop-p2p').listeners.click();
  assert.ok(calls.some(([name])=>name==='stop_p2p'));
  assert.equal(get('p2p-state').textContent.includes('Stopped'),true);
  assert.equal(get('stop-p2p').disabled,true);
  get('peer-select').value=peer;
  get('peer-select').listeners.change();
  const msg=get('conversation').children[0];
  assert.equal(msg.children[1].textContent,'<img src=x onerror=alert(1)>');
  assert.equal(msg.children[1].children.length,0,'plaintext must not parse as HTML');
  assert.equal(get('error').classes.has('hidden'),true);
  get('contact-fingerprint').value='NOT VERIFIED'; get('contact-json').value='{}';
  const beforeBad=calls.length;
  await get('contact-form').listeners.submit({preventDefault(){}});
  assert.equal(calls.length,beforeBad,'invalid expected fingerprint must not invoke native import');
  get('contact-fingerprint').value=peer; get('contact-json').value='{"signed":"public-test"}';
  await get('contact-form').listeners.submit({preventDefault(){}});
  assert.ok(calls.some(([name,args])=>name==='import_contact'&&args.expectedFingerprint===peer));
  get('peer-select').value=peer;
  get('peer-address').value='127.0.0.1:7878';
  await get('route-form').listeners.submit({preventDefault(){}});
  assert.ok(calls.some(([name,args])=>name==='set_direct_route'&&args.address==='127.0.0.1:7878'));
  get('compose').value='🙂'.repeat(513); // 2052 UTF-8 bytes
  const beforeLarge=calls.length;
  await get('send-form').listeners.submit({preventDefault(){}});
  assert.equal(calls.length,beforeLarge,'oversized UTF-8 must be rejected before IPC');
  get('compose').value='Hello, encrypted and offline!';
  await get('send-form').listeners.submit({preventDefault(){}});
  assert.equal(get('compose').value,'','message composer clears after successful queue');
  assert.ok(calls.some(([name,args])=>name==='queue_ratchet_message'&&args.recipientId===peer));
  assert.equal(get('conversation').children.at(-1).children[1].textContent,'Encrypted outgoing message');
  // The on-device retry daemon can change delivery status without a manual
  // `Deliver now` invocation. The next local IPC poll must display it.
  assert.equal(calls.filter(([name])=>name==='deliver_ratchet_now').length,0);
  delivered=true;
  pollCallback();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('delivered').textContent,'1');
  assert.equal(get('conversation').children.at(-1).children[0].textContent,'SENT · delivered');

  // Simulate a slow local database query that resolves AFTER lock. Epoch
  // invalidation must prevent its returned plaintext from repainting the DOM.
  delayedInbox=new Promise(resolve=>{resolveDelayedInbox=resolve;});
  pollCallback();
  await new Promise(resolve=>setImmediate(resolve));
  await get('lock').listeners.click();
  resolveDelayedInbox([{sender_id:peer,message_id:'m3',plaintext:'SHOULD NEVER REAPPEAR'}]);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('conversation').children.length,0,'plaintext must be removed from DOM on lock');
  assert.equal(get('contact-list').children.length,0,'contact data must be removed from DOM on lock');
  assert.equal(get('fingerprint').textContent,'');
  assert.equal(calls.at(-1)[0],'lock_profile');
  assert.equal(get('conversation').children.length,0,'late local reads must never repaint on lock');
  console.log('PASS: Aether 2.5 P2P start/stop, verified contacts, UTF-8 bounds, automatic delivery refresh, stale-read suppression, lock clearing');
})().catch(e=>{console.error(e);process.exit(1)});
