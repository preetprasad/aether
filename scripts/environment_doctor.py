#!/usr/bin/env python3
"""Local-only Aether native-build readiness report (not a compiler substitute).

No network connection is opened by default. --check-dns performs DNS lookups
only for official Rust distribution and crate-index hosts.
"""
from __future__ import annotations
import argparse
import json
import os
import platform
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def lookup_version(executable: str | None, args: tuple[str, ...] = ('--version',)) -> str | None:
    if not executable:
        return None
    try:
        p = subprocess.run([executable, *args], capture_output=True, text=True, timeout=12)
        return (p.stdout or p.stderr).strip().splitlines()[0][:200] if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return None


def diagnose(check_dns: bool = False) -> dict:
    manifest = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))
    cargo, rustc, rustfmt = (shutil.which(n) for n in ('cargo', 'rustc', 'rustfmt'))
    result = {
        'schema': 'aether.environment.v1',
        'version': manifest['workspace']['package']['version'],
        'host_os': platform.system().lower(),
        'host_arch': platform.machine(),
        'cargo': {'available': bool(cargo), 'version': lookup_version(cargo)},
        'rustc': {'available': bool(rustc), 'version': lookup_version(rustc)},
        'rustfmt': {'available': bool(rustfmt)},
        'node': {'available': bool(shutil.which('node'))},
        'python': sys.version.split()[0],
        'lockfiles': {
            'core': (ROOT / 'Cargo.lock').is_file(),
            'desktop': (ROOT / 'apps/desktop/src-tauri/Cargo.lock').is_file(),
        },
        'native_build_possible_here': bool(cargo and rustc),
        'blockers': [],
    }
    if not cargo: result['blockers'].append('cargo_missing')
    if not rustc: result['blockers'].append('rustc_missing')
    if platform.system() == 'Darwin':
        xcode_select = shutil.which('xcode-select')
        result['macos_xcode_command_line_tools'] = bool(
            xcode_select and lookup_version(xcode_select, ('-p',)))
        if not result['macos_xcode_command_line_tools']:
            result['blockers'].append('macos_xcode_command_line_tools_missing')
    if check_dns:
        result['dns'] = {}
        for host in ('static.rust-lang.org', 'index.crates.io'):
            try:
                socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                result['dns'][host] = 'resolvable'
            except OSError as ex:
                result['dns'][host] = f'failed:{type(ex).__name__}'
        if any(v != 'resolvable' for v in result['dns'].values()):
            result['blockers'].append('rust_dependency_hosts_unresolvable')
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path, help='local output path for JSON report')
    parser.add_argument('--check-dns', action='store_true', help='perform DNS-only checks for Rust distribution hosts')
    args = parser.parse_args()
    result = diagnose(check_dns=args.check_dns)
    output = json.dumps(result, indent=2) + '\n'
    if args.json:
        path = args.json if args.json.is_absolute() else ROOT / args.json
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output)
        print(f'Environment report written: {path}')
    else:
        print(output, end='')
    return 0 if result['native_build_possible_here'] and 'macos_xcode_command_line_tools_missing' not in result['blockers'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
