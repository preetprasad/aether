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
  const peer='b'.repeat(64), other='c'.repeat(64), calls=[];
  const savedRoutes=new Map();
  let imported=false, queued=false, delivered=false, running=false, extraIncoming=false;
  let probeResult="authenticated";
  let delayedBenchmark; let resolveDelayedBenchmark; let allProbesFail=false;
  let pollCallback;
  let delayedInbox;
  let resolveDelayedInbox;
  let delayedRoute;
  let resolveDelayedRoute;
  let delayedProbe;
  let resolveDelayedProbe;
  const overview=()=>({schema:'aether.desktop.overview.v1',identity_fingerprint:'a'.repeat(64),queued:queued&&!delivered?1:0,delivered:delivered?1:0,received:1,sqlcipher_checked:true});
  const invoke=async (command, args) => {
    calls.push([command,args]);
    switch(command) {
      case 'unlock_profile': return overview();
      case 'get_overview': return overview();
      case 'get_contacts': return [{fingerprint:peer},{fingerprint:other}];
      case 'get_recent_inbox': return delayedInbox || [
        ...(extraIncoming ? [{sender_id:peer,message_id:'m3',plaintext:'Arrived later',sent_at_ms:4000}]:[]),
        {sender_id:peer,message_id:'m1',plaintext:'<img src=x onerror=alert(1)>',sent_at_ms:1000},
        {sender_id:other,message_id:'m-other',plaintext:'Other device',sent_at_ms:2000}];
      case 'get_recent_outbox': return queued?[{recipient_id:peer,message_id:'m2',status:delivered?'delivered':'queued',sent_at_ms:3000}]:[];
      case 'import_contact': imported=true; return null;
      case 'set_direct_route': savedRoutes.set(args.recipientId,args.address); return null;
      case 'probe_peer': return delayedProbe || {schema:'aether.desktop.peer-probe.v1',result:probeResult,address:savedRoutes.get(args.recipientId)||null,rtt_ms:probeResult==='authenticated'?37:null};
      case 'benchmark_peer': return delayedBenchmark || {
        schema:'aether.bench.authenticated-probe.v1',metric:'tcp_connect_and_signed_challenge_rtt',
        requested:args.samples,succeeded:allProbesFail?0:args.samples-1,failed:allProbesFail?args.samples:1,
        min_us:allProbesFail?null:700,p50_us:allProbesFail?null:1250,
        p95_us:allProbesFail?null:3800,p99_us:allProbesFail?null:3800,max_us:allProbesFail?null:3800
      };
      case 'get_peer_route_status': return delayedRoute || {schema:'aether.desktop.peer-route.v1',
        configured:savedRoutes.has(args.recipientId),address:savedRoutes.get(args.recipientId)||null,
        reachability:'not_checked'};
      case 'queue_ratchet_message': queued=true; return {message_id:'m2',status:'queued'};
      case 'deliver_ratchet_now': delivered=true; return {delivered:1,remaining_total:0,attempt_ms:42};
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
  assert.equal(get('contact-list').children[0].children[1].textContent,other,'contacts sort by local message time');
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
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('peer-route-state').textContent.includes('No direct TCP route'),true);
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
  assert.equal(get('peer-route-state').textContent.includes('reachability not checked'),true);
  await get('probe-peer').listeners.click();
  assert.ok(calls.some(([name,args])=>name==='probe_peer'&&args.recipientId===peer));
  assert.equal(get('peer-probe-state').textContent.includes('challenge round trip 37 ms'), true,
    'challenge RTT is displayed as a measured transient probe, not delivery latency');
  assert.equal(get('peer-probe-state').textContent.includes('Authenticated just now'), true,
    'signed challenge proof, not saved address, indicates transient authenticated reachability');
  // A user-requested live benchmark measures signed-challenge RTT ONLY;
  // failures are visible and percentiles include successful probes only.
  get('peer-bench-samples').value='4';
  await get('benchmark-peer').listeners.click();
  assert.ok(calls.some(([name,args])=>name==='benchmark_peer'&&args.recipientId===peer&&args.samples===4));
  assert.equal(get('peer-bench-state').textContent.includes('3/4 authenticated'),true);
  assert.equal(get('peer-bench-state').textContent.includes('1 failed'),true);
  assert.equal(get('peer-bench-state').textContent.includes('P50 1.25 ms'),true);
  assert.equal(get('peer-bench-state').textContent.includes('NOT message latency'),true);
  allProbesFail=true;
  await get('benchmark-peer').listeners.click();
  assert.equal(get('peer-bench-state').textContent.includes('0/4 authenticated · 4 failed'),true);
  assert.equal(get('peer-bench-state').textContent.includes('no RTT percentile'),true);
  allProbesFail=false;
  get('peer-bench-samples').value='21';
  const beforeBadBench=calls.length;
  await get('benchmark-peer').listeners.click();
  assert.equal(calls.length,beforeBadBench,'more than 20 samples must not reach Rust');
  get('peer-bench-samples').value='4';
  // Do not publish a delayed benchmark for a different selected peer.
  delayedBenchmark = new Promise(resolve => { resolveDelayedBenchmark=resolve; });
  const pendingBench = get('benchmark-peer').listeners.click();
  await new Promise(resolve=>setImmediate(resolve));
  get('peer-select').value=other;
  get('peer-select').listeners.change();
  await new Promise(resolve=>setImmediate(resolve));
  resolveDelayedBenchmark({schema:'aether.bench.authenticated-probe.v1',
    metric:'tcp_connect_and_signed_challenge_rtt',requested:4,succeeded:4,failed:0,
    p50_us:100,p95_us:100,p99_us:100});
  await pendingBench;
  assert.equal(get('peer-bench-state').textContent,'No local probe benchmark performed.');
  assert.equal(get('benchmark-peer').disabled,true);
  delayedBenchmark=null;
  get('peer-select').value=peer;
  get('peer-select').listeners.change();
  await new Promise(resolve=>setImmediate(resolve));
  probeResult='not_verified';
  await get('probe-peer').listeners.click();
  assert.equal(get('peer-probe-state').textContent.includes('Could not authenticate'), true,
    'unavailable or impostor socket must not look online');
  // A slow probe must not re-label a DIFFERENT selected contact as verified.
  delayedProbe = new Promise(resolve => { resolveDelayedProbe=resolve; });
  const pendingPeerProbe = get('probe-peer').listeners.click();
  await new Promise(resolve=>setImmediate(resolve));
  get('peer-select').value=other;
  get('peer-select').listeners.change();
  await new Promise(resolve=>setImmediate(resolve));
  resolveDelayedProbe({schema:'aether.desktop.peer-probe.v1',result:'authenticated',address:'127.0.0.1:7878'});
  await pendingPeerProbe;
  assert.equal(get('peer-probe-state').textContent,'No authenticated connectivity check performed.',
    'late signed proof from another contact must not paint stale success');
  assert.equal(get('probe-peer').disabled,true,'no route for newly selected contact');
  delayedProbe=null;
  get('peer-select').value=peer;
  get('peer-select').listeners.change();
  await new Promise(resolve=>setImmediate(resolve));
  get('compose').value='🙂'.repeat(513); // 2052 UTF-8 bytes
  const beforeLarge=calls.length;
  await get('send-form').listeners.submit({preventDefault(){}});
  assert.equal(calls.length,beforeLarge,'oversized UTF-8 must be rejected before IPC');
  get('compose').value='Hello, encrypted and offline!';
  await get('send-form').listeners.submit({preventDefault(){}});
  assert.equal(get('compose').value,'','message composer clears after successful queue');
  assert.ok(calls.some(([name,args])=>name==='queue_ratchet_message'&&args.recipientId===peer));
  assert.equal(get('conversation').children.at(-1).children[1].textContent,'Encrypted outgoing message');
  assert.equal(get('conversation').children[0].children[1].textContent,'<img src=x onerror=alert(1)>', 'timeline interleaves by packet time');
  assert.equal(get('contact-list').children[0].children[1].textContent,peer,'recent send reorders contacts');
  assert.ok(get('contact-list').children[0].children[2].textContent.includes('recently queued'));
  assert.ok(get('conversation').children.at(-1).children[0].textContent.includes('queued · on this device'));
  // The on-device retry daemon can change delivery status without a manual
  // `Deliver now` invocation. The next local IPC poll must display it.
  assert.equal(calls.filter(([name])=>name==='deliver_ratchet_now').length,0);
  delivered=true; extraIncoming=true;
  pollCallback();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('delivered').textContent,'1');
  assert.equal(get('conversation').children.length,3);
  assert.equal(get('conversation').children[0].children[2].textContent.includes('m1'),true);
  assert.equal(get('conversation').children[1].children[2].textContent.includes('m2'),true);
  assert.equal(get('conversation').children[2].children[2].textContent.includes('m3'),true);
  assert.equal(get('conversation').children[1].children[0].textContent,'SENT · delivered · signed receipt');

  // Simulate a slow local database query that resolves AFTER lock. Epoch
  // invalidation must prevent its returned plaintext from repainting the DOM.
  delayedInbox=new Promise(resolve=>{resolveDelayedInbox=resolve;});
  delayedRoute=new Promise(resolve=>{resolveDelayedRoute=resolve;});
  get('peer-select').listeners.change();
  pollCallback();
  await new Promise(resolve=>setImmediate(resolve));
  // Even a still-in-flight probe cannot restore authenticated status or its
  // clickable control once Lock has removed the UI and invalidated the epoch.
  delayedProbe=new Promise(resolve => { resolveDelayedProbe=resolve; });
  get('probe-peer').disabled=false; // route is configured at start of test
  delayedBenchmark = new Promise(resolve => {resolveDelayedBenchmark=resolve;});
  get('benchmark-peer').disabled=false;
  const pendingLockBenchmark = get('benchmark-peer').listeners.click();
  const pendingLockProbe = get('probe-peer').listeners.click();
  await new Promise(resolve=>setImmediate(resolve));
  await get('lock').listeners.click();
  resolveDelayedBenchmark({schema:'aether.bench.authenticated-probe.v1',
    metric:'tcp_connect_and_signed_challenge_rtt',requested:4,succeeded:4,failed:0,
    p50_us:1,p95_us:1,p99_us:1});
  await pendingLockBenchmark;
  resolveDelayedProbe({schema:'aether.desktop.peer-probe.v1',result:'authenticated',address:'192.0.2.4:7878'});
  await pendingLockProbe;
  assert.equal(get('probe-peer').disabled,true,'late completion must not re-enable locked control');
  resolveDelayedInbox([{sender_id:peer,message_id:'m3',plaintext:'SHOULD NEVER REAPPEAR'}]);
  resolveDelayedRoute({schema:'aether.desktop.peer-route.v1', configured:true,
    address:'192.0.2.5:1234',reachability:'not_checked'});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('conversation').children.length,0,'plaintext must be removed from DOM on lock');
  assert.equal(get('contact-list').children.length,0,'contact data must be removed from DOM on lock');
  assert.equal(get('fingerprint').textContent,'');
  assert.equal(get('peer-probe-state').textContent,'No authenticated connectivity check performed.',
    'stale reachability state must be removed on lock');
  assert.equal(get('peer-bench-state').textContent,'No local probe benchmark performed.');
  assert.equal(get('benchmark-peer').disabled,true);
  assert.equal(get('peer-route-state').textContent,'Unlock and select a trusted contact.',
    'late route result must never reveal old peer address after lock');
  assert.equal(calls.at(-1)[0],'lock_profile');
  assert.equal(get('conversation').children.length,0,'late local reads must never repaint on lock');
  console.log('PASS: Aether 2.8 bounded authenticated benchmark, rejection/lock race protection, direct messaging UI and safe rendering');
})().catch(e=>{console.error(e);process.exit(1)});
