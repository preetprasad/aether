#!/usr/bin/env python3
"""Summarize *local* Aether 2.9 delivery trace JSON files. No network use.

Usage: python3 scripts/summarize_delivery_traces.py report1.json report2.json ...
Only successful, recipient-signed deliveries contribute to latency percentiles.
Failures and skipped/no-pending outcomes are reported separately.
"""
from __future__ import annotations
import json
from pathlib import Path
import sys

SCHEMA = 'aether.bench.delivery.v1'
MAX_FILES = 1000

def nearest_rank(values: list[int], pct: int) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[(pct * len(ordered) + 99) // 100 - 1]

def summarize(reports: list[dict]) -> dict:
    outcomes = {name: 0 for name in ('delivered','failed','no_route','no_pending','busy')}
    components = ('total_active_us','tcp_connect_us','noise_handshake_us',
                  'send_and_receipt_wait_us','receipt_verification_us',
                  'local_receipt_commit_us')
    collected = {field: [] for field in components}
    if len(reports) > MAX_FILES:
        raise ValueError('maximum 1000 traces')
    for report in reports:
        if report.get('schema') != SCHEMA or report.get('outcome') not in outcomes:
            raise ValueError('unrecognized delivery trace schema or outcome')
        outcome = report['outcome']
        outcomes[outcome] += 1
        if outcome != 'delivered':
            continue
        for field in components:
            value = report.get(field)
            if type(value) is not int or value < 0:
                raise ValueError(f'delivered trace has missing/invalid {field}')
            collected[field].append(value)
    return {
        'schema': 'aether.bench.delivery-summary.v1',
        'sample_count': len(reports),
        'outcomes': outcomes,
        'successful_only_us': {
            field: {'min': min(values) if values else None,
                    'p50': nearest_rank(values, 50),
                    'p95': nearest_rank(values, 95),
                    'p99': nearest_rank(values, 99),
                    'max': max(values) if values else None}
            for field,values in collected.items()
        },
        'notes': ['Only signed-receipt successes enter percentiles',
                  'Queue waiting time and network unavailability are excluded',
                  'Sender-observed, non-overlapping phases; not a receiver-side latency trace'],
    }

def main(args: list[str]) -> int:
    if not args or len(args)>MAX_FILES:
        print('Usage: summarize_delivery_traces.py REPORT.json [REPORT.json ...] (max 1000)', file=sys.stderr)
        return 2
    try:
        reports=[json.loads(Path(file).read_text(encoding='utf-8')) for file in args]
        print(json.dumps(summarize(reports), indent=2))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f'Local trace validation failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':
    raise SystemExit(main(sys.argv[1:]))
