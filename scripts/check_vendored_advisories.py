#!/usr/bin/env python3
"""cargo audit ignores path dependencies, so it cannot see vendor/vodozemac.

Fail when the RustSec database lists a vodozemac advisory that has not been
reviewed against the vendored fork (upstream 0.11.2 + Aether PQXDH patch).
After reviewing a new advisory (and patching the fork if needed), add its ID.
"""
import pathlib
import sys

REVIEWED = {  # all patched in upstream 0.11.2, the fork's base
    'RUSTSEC-2024-0342', 'RUSTSEC-2024-0354', 'RUSTSEC-2026-0445',
    'RUSTSEC-2026-0451', 'RUSTSEC-2026-0510',
}
db = pathlib.Path.home() / '.cargo/advisory-db/crates/vodozemac'
if not db.is_dir():
    sys.exit(f'FAIL: advisory database not found at {db}; run cargo audit first')
new = sorted({p.stem for p in db.glob('*.md')} - REVIEWED)
if new:
    sys.exit('FAIL: unreviewed vodozemac advisories for the vendored fork: ' + ', '.join(new))
print('vendored vodozemac: no unreviewed advisories')
