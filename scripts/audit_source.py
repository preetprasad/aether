#!/usr/bin/env python3
"""Dependency-free source/package sanity checks; NOT a Rust build or security audit."""
from __future__ import annotations
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIRED_CRATES = {
    'aether-core', 'aether-storage', 'aether-peer', 'aether-cli',
    'aether-transport', 'aether-vault', 'aether-discovery',
    'aether-session', 'aether-ratchet', 'aether-metrics',
}

def fail(message: str) -> None:
    raise AssertionError(message)

def run() -> None:
    workspace = tomllib.loads((ROOT / 'Cargo.toml').read_text())
    members = workspace['workspace']['members']
    names: set[str] = set()
    for item in members:
        crate_dir = (ROOT / item).resolve()
        if not crate_dir.is_relative_to(ROOT):
            fail(f'workspace member escapes repository: {item}')
        manifest = tomllib.loads((crate_dir / 'Cargo.toml').read_text())
        names.add(manifest['package']['name'])
        if not (crate_dir / 'src').exists():
            fail(f'crate missing sources: {crate_dir}')
        for label in ('dependencies', 'dev-dependencies', 'build-dependencies'):
            for dep, spec in manifest.get(label, {}).items():
                if isinstance(spec, dict) and 'path' in spec:
                    p = (crate_dir / spec['path'] / 'Cargo.toml').resolve()
                    if not p.is_relative_to(ROOT) or not p.exists():
                        fail(f'broken local dependency: {item}: {dep}')
    if names != REQUIRED_CRATES:
        fail(f'unexpected or missing crates: {names ^ REQUIRED_CRATES}')
    if workspace['workspace']['package']['version'] != '3.2.0':
        fail('workspace version is not 3.2.0')
    # Both local diagnostic commands are intentionally opt-in machine-readable
    # outputs for future desktop UI integrations. This is a source guard, not
    # an assertion of Rust type correctness or runtime security.
    cli_source = (ROOT / 'crates/aether-cli/src/main.rs').read_text()
    # 2.9 source contract: real queue and signed-receipt delivery timing.
    for token in ('Command::BenchQueue', 'Command::BenchDelivery'):
        if token not in cli_source:
            fail(f'missing opt-in benchmark command: {token}')
    if 'benchmark_one_ratchet_delivery' not in (ROOT / 'crates/aether-peer/src/lib.rs').read_text():
        fail('missing real signed-receipt delivery profiler')
    required_tokens = (
        '"aether.local-diagnostics.v1"',
        '"aether.local-ratchet-status.v1"',
        'Command::Doctor { dir, json }',
        'Command::StatusRatchet { dir, json }',
    )
    for token in required_tokens:
        if token not in cli_source:
            fail(f'missing MVP 2.2 local-only diagnostic API marker: {token}')
    forbidden_dirs = ('relay', 'central-server', 'mailbox-server')
    if any((ROOT / 'crates' / d).exists() for d in forbidden_dirs):
        fail('unexpected central relay/server crate')
    # All sample imports must model the new fail-closed CLI pinning requirement.
    for p in sorted((ROOT / 'examples').glob('*.sh')):
        for line in p.read_text().splitlines():
            if ' add-contact ' in line and not line.lstrip().startswith('#') and '--expect-fingerprint' not in line and '--expect-safety-number' not in line and '--expect-pairing-code' not in line:
                # Explicit negative case is valid only in the verification smoke test.
                if p.name != 'mvp-2.1-contact-verification-smoke.sh':
                    fail(f'demo imports contact without independent fingerprint argument: {p.name}')
    for p in sorted((ROOT / 'examples').glob('*.sh')):
        subprocess.run(['bash', '-n', str(p)], check=True)
    for p in sorted((ROOT / 'scripts').glob('*.sh')):
        subprocess.run(['bash', '-n', str(p)], check=True)
    for sensitive in ('identity.vault', 'identity.json', 'messages.sqlite3'):
        if list(ROOT.rglob(sensitive)):
            fail(f'private profile data in source tree: {sensitive}')
    print(f'Source audit passed: {len(names)} crates, {len(list((ROOT / "examples").glob("*.sh")))} example scripts; no bundled user database/keys.')
    print('NOTE: Static checks cannot establish Rust compilation, operational security, or absence of external network calls.')

if __name__ == '__main__':
    try:
        run()
    except (AssertionError, OSError, KeyError, subprocess.CalledProcessError) as e:
        print(f'SOURCE AUDIT FAILED: {e}', file=sys.stderr)
        sys.exit(1)
