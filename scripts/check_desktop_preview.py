#!/usr/bin/env python3
"""Dependency-free checks; NOT an actual browser or Rust compilation test."""
import json
from html.parser import HTMLParser
from pathlib import Path

root = Path(__file__).resolve().parents[1]
app = root / 'apps/desktop-preview'
for name in ('index.html','styles.css','app.mjs','model.mjs','tests/model.test.mjs'):
    assert (app / name).is_file(), f'missing offline desktop asset {name}'

class SourceScanner(HTMLParser):
    def __init__(self):
        super().__init__()
        self.resources = []
        self.csp = None
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == 'meta' and d.get('http-equiv') == 'Content-Security-Policy':
            self.csp = d.get('content')
        if tag in ('script','link'):
            self.resources.append(d.get('src', d.get('href', '')))

html=(app/'index.html').read_text()
scan=SourceScanner(); scan.feed(html)
assert scan.csp and "connect-src 'none'" in scan.csp and "default-src 'none'" in scan.csp
assert scan.resources == ['styles.css', 'app.mjs'], scan.resources
for name in ('app.mjs','model.mjs'):
    code = (app/name).read_text()
    for banned in ['fetch(', 'XMLHttpRequest', 'WebSocket(', 'EventSource(', 'localStorage', 'sessionStorage', 'sendBeacon(', 'eval(', 'innerHTML', 'window.open(']:
        assert banned not in code, (name, banned)
cli = (root / 'crates/aether-cli/src/main.rs').read_text()
assert 'Command::Snapshot { dir }' in cli
assert '"aether.local-ui-snapshot.v1"' in cli
assert 'ui_snapshot_json(&audit, counts)' in cli
print('Offline desktop source boundary checks: PASS (not a Rust compile or security audit).')
