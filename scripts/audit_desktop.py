#!/usr/bin/env python3
"""Static desktop privacy/API consistency checks (NOT a Rust build)."""
import json
import sqlite3
import tempfile
import tomllib
from pathlib import Path

root=Path(__file__).resolve().parents[1]
for path in root.rglob('Cargo.toml'):
    with path.open('rb') as fp: tomllib.load(fp)
conf=json.loads((root/'apps/desktop/src-tauri/tauri.conf.json').read_text())
cap=json.loads((root/'apps/desktop/src-tauri/capabilities/main.json').read_text())
assert conf['app']['security']['capabilities']==['main']
assert conf['build']['frontendDist']=='../web'
assert cap['permissions']==[]
assert conf['bundle']['active'] is False
js=(root/'apps/desktop/web/app.js').read_text()
assert 'innerHTML' not in js and 'localStorage' not in js and 'sessionStorage' not in js
assert 'http://' not in js and 'https://' not in js
assert 'textContent' in js and 'viewEpoch' in js
bridge=(root/'apps/desktop/src-tauri/src/lib.rs').read_text()
required=['unlock_profile','lock_profile','get_recent_inbox','get_recent_outbox','get_contacts',
          'import_contact','set_direct_route','queue_ratchet_message','deliver_ratchet_now',
          'spawn_blocking','epoch','add_verified_contact','prepare_ratchet_prekeys','flush_ratchet_for',
          'start_p2p','stop_p2p','p2p_status','terminate_session','finish_service']
assert all(name in bridge for name in required)
assert 'MAX_RATCHET_PLAINTEXT' in bridge and 'SocketAddr' in bridge
peer=(root/'crates/aether-peer/src/lib.rs').read_text()
assert 'serve_tcp_until' in peer and 'ratchet_outbound_until' in peer
assert 'connections.abort_all()' in peer
assert 'watch::Receiver<bool>' in peer
assert '127.0.0.1:7878' in (root/'apps/desktop/web/index.html').read_text()
ratchet=(root/'crates/aether-ratchet/src/lib.rs').read_text()
assert 'recent_inbox_timeline(50)' in bridge
assert 'recent_outbox_timeline(50)' in bridge
assert 'get_peer_route_status' in bridge
assert 'authenticate_discovered_peer' in bridge and 'probe_peer' in bridge
assert 'Duration::from_secs(5)' in bridge and 'rtt_ms' in bridge
assert 'peer-probe-state' in js and 'probeSequence' in js
assert 'benchmark_peer' in bridge and 'benchmark_authenticated_peer' in bridge
assert 'peer-bench-state' in js and 'benchmarkSequence' in js
assert 'viewEpoch' in js and 'MAX_PROBE_SAMPLES' in (root/'crates/aether-metrics/src/lib.rs').read_text()
assert 'reachability: "not_checked"' in bridge
assert 'packetTime' in js and 'loadPeerRoute' in js
assert 'routeSequence' in js and 'sort(' in js
assert 'ORDER BY rowid DESC LIMIT ?1' in ratchet and 'recent_inbox_timeline' in ratchet
assert 'packet.message_id != message_id' in ratchet and 'packet.from != peer_id' in ratchet
# Test bounded query against vanilla SQLite for SQL semantics only.
with tempfile.TemporaryDirectory() as d:
    db=sqlite3.connect(str(Path(d)/'fixture.db'))
    db.execute('CREATE TABLE ratchet_outbox(message_id TEXT,peer_id TEXT,status TEXT)')
    db.execute('CREATE TABLE ratchet_inbox(message_id TEXT,peer_id TEXT,plaintext TEXT)')
    for i in range(120):
        db.execute('INSERT INTO ratchet_outbox VALUES (?,?,?)',(str(i),'peer','queued'))
        db.execute('INSERT INTO ratchet_inbox VALUES (?,?,?)',(str(i),'peer','private'))
    out=db.execute('SELECT message_id,peer_id,status FROM ratchet_outbox ORDER BY rowid DESC LIMIT ?1',(50,)).fetchall()
    inc=db.execute('SELECT message_id,peer_id,plaintext FROM ratchet_inbox ORDER BY rowid DESC LIMIT ?1',(50,)).fetchall()
    assert len(out)==len(inc)==50 and out[0][0]=='119' and inc[-1][0]=='70'
print('PASS: Aether 2.8 static Tauri bridge/privacy checks and SQLite query semantics (not a native build)')
