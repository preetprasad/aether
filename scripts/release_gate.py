#!/usr/bin/env python3
"""Aether 3.2 build-verification gate. Standard library only.

Source-only mode NEVER claims a native build. Native mode fails closed when
Cargo, rustc, or the required lockfile is missing. No network/telemetry service
is contacted by this script; Cargo may fetch dependencies in native mode.

Usage:
    python3 scripts/release_gate.py --source-only --json target/source-report.json
    python3 scripts/release_gate.py --native --smoke --json target/release-gate.json
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from build_evidence import inspect_lockfiles

ROOT = Path(__file__).resolve().parents[1]


def command_status(name: str, argv: list[str], timeout_seconds: int = 900,
                   log_dir: Path | None = None) -> dict:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors='replace', timeout=timeout_seconds,
            env={**os.environ, 'CARGO_TERM_COLOR': 'never'},
        )
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / (name + '.log')
            # Locally stored diagnostics only. Do not include private credentials
            # in test arguments or print production keys in test binaries.
            log_path.write_text(proc.stdout + '\n=== STDERR ===\n' + proc.stderr, encoding='utf-8')
        status = 'passed' if proc.returncode == 0 else 'failed'
        if status == 'failed':
            print(f'FAIL {name} (exit={proc.returncode})', file=sys.stderr)
            print((proc.stdout + '\n' + proc.stderr)[-5000:], file=sys.stderr)
        else:
            print(f'PASS {name}')
        result = {'name': name, 'status': status, 'exit_code': proc.returncode,
                  'elapsed_seconds': round(time.monotonic() - t0, 3)}
        if log_dir is not None:
            result['local_log'] = str(log_path.relative_to(ROOT)) if log_path.is_relative_to(ROOT) else str(log_path)
        return result
    except subprocess.TimeoutExpired:
        print(f'TIMEOUT {name}', file=sys.stderr)
        return {'name': name, 'status': 'failed', 'reason': 'timeout',
                'elapsed_seconds': round(time.monotonic() - t0, 3)}
    except OSError as e:
        print(f'FAIL {name}: unable to execute {argv[0]} ({type(e).__name__})', file=sys.stderr)
        return {'name': name, 'status': 'failed', 'reason': 'executable_unavailable',
                'elapsed_seconds': round(time.monotonic() - t0, 3)}


def gate(native: bool, smoke: bool, validation_only: bool = False) -> tuple[dict, int]:
    from environment_doctor import diagnose
    lockfiles = inspect_lockfiles(ROOT)
    result = {
        'environment': diagnose(check_dns=False),
        'schema': 'aether.release-verification.v1',
        'version': '3.2.0',
        'platform': platform.system().lower(),
        'storage_policy': 'device_only_no_central_server',
        'stages': [],
        'rust_compilation_verified': False,
        'desktop_compilation_verified': False,
        'real_p2p_delivery_verified': False,
        'lockfiles': lockfiles,
        'reproducible_lockfile_present': lockfiles['both_committed_unchanged'],
        'release_ready': False,
    }
    source_commands = [
        ('source_audit', [sys.executable, 'scripts/audit_source.py']),
        ('desktop_privacy_audit', [sys.executable, 'scripts/audit_desktop.py']),
        ('desktop_preview_check', [sys.executable, 'scripts/check_desktop_preview.py']),
        ('trace_summary_unit_tests', [sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts/tests', '-v']),
    ]
    if shutil.which('node'):
        source_commands.extend([
            ('desktop_frontend_tests', ['node', 'scripts/test_desktop_ui.cjs']),
            ('desktop_preview_tests', ['node', '--test'] + [
                str(p.relative_to(ROOT)) for p in sorted((ROOT / 'apps/desktop-preview/tests').glob('*.test.mjs'))
            ]),
        ])
    for label, argv in source_commands:
        result['stages'].append(command_status(label, argv, 120))
    source_ok = all(s['status'] == 'passed' for s in result['stages'])
    if not source_ok:
        result['native_status'] = 'not_run_source_failed'
        return result, 1

    if not native:
        result['native_status'] = 'not_run_source_only'
        return result, 0

    if not result['environment']['native_build_possible_here']:
        result['native_status'] = 'blocked_missing_cargo_or_rustc'
        result['release_blockers'] = result['environment']['blockers']
        print('BLOCKED: native tests cannot run: Cargo/Rustc missing.', file=sys.stderr)
        return result, 2

    # Supply chain: any unignored RustSec vulnerability in either lockfile fails
    # the gate. Missing cargo-audit also fails (never a silent pass).
    if shutil.which('cargo-audit') is None:
        print('FAIL supply_chain_audit: cargo-audit not installed; run: cargo install cargo-audit --locked',
              file=sys.stderr)
        result['stages'].append({'name': 'supply_chain_audit', 'status': 'failed',
                                 'reason': 'cargo_audit_missing',
                                 'hint': 'cargo install cargo-audit --locked'})
        result['native_status'] = 'failed'
        return result, 1
    stage = command_status('supply_chain_audit', [
        'bash', '-c',
        'cargo audit && cargo audit --file apps/desktop/src-tauri/Cargo.lock'
        ' && python3 scripts/check_vendored_advisories.py'],
        log_dir=ROOT / 'target/native-logs')
    result['stages'].append(stage)
    if stage['status'] != 'passed':
        result['native_status'] = 'failed'
        return result, 1

    # Compile FIRST, so genuine compiler errors remain visible even when the
    # previously unformatted source would fail a formatting-only lint.
    native_commands = [
        ('rust_compile', ['cargo', 'check', '--workspace', '--all-targets']),
        ('rust_tests', ['cargo', 'test', '--workspace', '--all-targets']),
        ('rust_clippy', ['cargo', 'clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']),
        ('rust_format', ['cargo', 'fmt', '--all', '--', '--check']),
    ]
    if platform.system() == 'Darwin':
        native_commands.extend([
            ('macos_tauri_format', ['cargo', 'fmt', '--manifest-path', 'apps/desktop/src-tauri/Cargo.toml', '--', '--check']),
            ('macos_tauri_check', ['cargo', 'check', '--manifest-path', 'apps/desktop/src-tauri/Cargo.toml']),
            ('macos_tauri_tests', ['cargo', 'test', '--manifest-path', 'apps/desktop/src-tauri/Cargo.toml']),
        ])
    for label, argv in native_commands:
        stage = command_status(label, argv, log_dir=ROOT / 'target/native-logs')
        result['stages'].append(stage)
        if stage['status'] != 'passed':
            result['native_status'] = 'failed'
            return result, 1
    result['rust_compilation_verified'] = True
    result['desktop_compilation_verified'] = platform.system() == 'Darwin'
    result['native_status'] = 'passed'

    if smoke:
        for label, script in [
            ('real_two_peer_queue_delivery', 'examples/mvp-2.9-delivery-trace-smoke.sh'),
            ('real_prekey_first_contact', 'examples/mvp-1.9-auto-prekey-demo.sh'),
            ('real_direct_transport_failover', 'examples/transport-failover-demo.sh'),
        ]:
            stage = command_status(label, ['bash', script], timeout_seconds=900,
                                   log_dir=ROOT / 'target/native-logs')
            result['stages'].append(stage)
            if stage['status'] != 'passed':
                result['native_status'] = 'failed_e2e'
                return result, 1
        result['real_p2p_delivery_verified'] = True
    else:
        result['native_status'] = 'passed_without_e2e'

    # Source reproducibility requires that both precise lockfile byte sequences
    # be committed in HEAD, not merely generated in a temporary build.
    result['lockfiles'] = inspect_lockfiles(ROOT)
    result['reproducible_lockfile_present'] = result['lockfiles']['both_committed_unchanged']
    result['release_ready'] = (result['rust_compilation_verified'] and
                               result['desktop_compilation_verified'] and
                               result['real_p2p_delivery_verified'] and
                               result['reproducible_lockfile_present'])
    if not result['release_ready']:
        result['release_blockers'] = [
            reason for flag, reason in (
                (result['real_p2p_delivery_verified'], 'real_e2e_smoke_not_executed'),
                (result['desktop_compilation_verified'], 'macos_desktop_not_compiled_and_tested'),
                (result['reproducible_lockfile_present'], 'workspace_and_desktop_lockfiles_not_committed_in_HEAD'),
            ) if not flag
        ]
        print(f"NOT RELEASE READY: {', '.join(result['release_blockers'])}", file=sys.stderr)
        # CI may validate compilation without falsely announcing a release.
        # Only the explicit --validation-only switch relaxes the exit code.
        return result, 0 if validation_only else 2
    return result, 0


def main() -> int:
    parser = argparse.ArgumentParser(description='Fail-closed Aether MVP 3.2 validation gate')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--source-only', action='store_true', help='never assert native success')
    modes.add_argument('--native', action='store_true', help='require Rust build/tests')
    parser.add_argument('--smoke', action='store_true', help='require actual direct two-peer scenarios')
    parser.add_argument('--validation-only', action='store_true',
                        help='exit successfully when native tests pass even if lockfiles remain uncommitted; release_ready stays false')
    parser.add_argument('--json', type=Path, help='write a structured local verification report')
    args = parser.parse_args()
    if args.validation_only and not args.native:
        parser.error('--validation-only requires --native')
    if args.smoke and not args.native:
        parser.error('--smoke requires --native')
    result, code = gate(native=args.native, smoke=args.smoke,
                        validation_only=args.validation_only)
    if args.json:
        output = args.json if args.json.is_absolute() else ROOT / args.json
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        print(f'Report saved locally: {output}')
    print(f"Result: {'READY' if result['release_ready'] else 'NOT RELEASE READY'}; exit={code}")
    return code


if __name__ == '__main__':
    sys.exit(main())
