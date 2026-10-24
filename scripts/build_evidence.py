"""Evidence of reproducibility for a release. Never equate generated and committed lockfiles.

A build in a temporary CI checkout can create Cargo.lock files, but that does
not make the source snapshot reproducible for a second developer. Check whether
both exact lockfile byte sequences exist in the repository HEAD commit.
"""
from __future__ import annotations
from pathlib import Path
import subprocess

LOCK_PATHS = ('Cargo.lock', 'apps/desktop/src-tauri/Cargo.lock')


def inspect_lockfiles(root: Path) -> dict:
    present = {name: (root / name).is_file() for name in LOCK_PATHS}
    result = {'files': present, 'both_present': all(present.values()),
              'both_committed_unchanged': False, 'reason': None}
    if not result['both_present']:
        result['reason'] = 'lockfiles_missing'
        return result
    try:
        proc = subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=root,
                              capture_output=True, text=True, timeout=5)
        if proc.returncode != 0 or Path(proc.stdout.strip()).resolve() != root.resolve():
            result['reason'] = 'not_repository_root'
            return result
        for path in LOCK_PATHS:
            content = subprocess.run(['git', 'show', 'HEAD:' + path], cwd=root,
                                     capture_output=True, timeout=5)
            if content.returncode != 0:
                result['reason'] = 'lockfile_not_committed:' + path
                return result
            if content.stdout != (root / path).read_bytes():
                result['reason'] = 'lockfile_differs_from_head:' + path
                return result
    except (OSError, subprocess.TimeoutExpired):
        result['reason'] = 'git_unavailable_or_timed_out'
        return result
    result['both_committed_unchanged'] = True
    return result
