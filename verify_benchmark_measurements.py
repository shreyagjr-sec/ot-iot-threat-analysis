"""Audit preserved benchmark samples without rerunning either ingestion path."""
import argparse
import json
import math
from pathlib import Path
import sqlite3


def quantile(values, fraction):
    values = sorted(values)
    return values[math.ceil(len(values)*fraction)-1]


def verify(folder):
    report = json.loads((folder / 'results.json').read_text())
    assert report['passed']
    assert len(report['runs']) == 30
    assert all(len([r for r in report['runs'] if r['rate'] == rate and r['transport'] == transport]) == 5
               for rate in (10, 50, 200) for transport in ('http', 'kafka'))
    checked = []
    for summary in report['runs']:
        trial = folder / summary['name']
        events = list(map(json.loads, (trial / 'events.jsonl').read_text().splitlines()))
        telemetry = list(map(json.loads, (trial / 'telemetry.jsonl').read_text().splitlines()))
        samples = list(map(json.loads, (trial / 'resources.jsonl').read_text().splitlines()))
        assert len(events) == 100 and len({e['event_id'] for e in events}) == 100
        assert all(e['saved_ns'] is not None and e['saved_ns'] >= e['submitted_ns'] for e in events)
        assert all(e['send_error'] is None for e in events)
        latency = [(e['saved_ns']-e['submitted_ns'])/1e6 for e in events]
        assert quantile(latency, .5) == summary['latency_median_ms']
        assert quantile(latency, .95) == summary['latency_p95_ms']
        assert all(e['latency_ms'] == l for e, l in zip(events, latency))
        stages = [r for r in telemetry if r['stage'] == 'database_settings']
        assert len(stages) == 1 and stages[0]['pid'] == summary['process_ids']['backend']
        assert stages[0]['journal_mode'] == 'delete' and stages[0]['synchronous'] == 2
        assert stages[0]['busy_timeout_ms'] == 10000
        assert any(sample['processes']['backend']['working_set_bytes'] for sample in samples)
        stream = sorted([(e['submitted_ns'], 1) for e in events] + [(e['saved_ns'], -1) for e in events])
        current = maximum = 0
        for _, delta in stream:
            current += delta
            maximum = max(maximum, current)
        assert current == 0 and maximum == summary['max_durable_backlog']
        with sqlite3.connect((trial / 'findings.sqlite3').as_uri() + '?mode=ro', uri=True) as db:
            assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
            total, unique = db.execute('SELECT COUNT(*), COUNT(DISTINCT event_id) FROM findings').fetchone()
            assert total == unique == 101  # 100 measured plus the explicitly excluded warm-up.
        if summary['transport'] == 'kafka':
            results = list(map(json.loads, (trial / 'kafka-results.jsonl').read_text().splitlines()))
            assert len(results) == 101
            assert len({(r['value']['event_id'], r['value']['policy_sha256']) for r in results}) == 101
        checked.append(dict(name=summary['name'], measured_events=100, sqlite_integrity='ok'))
    assert all(p['identical_database_results'] for p in report['paired_database_equivalence'])
    assert len(report['paired_database_equivalence']) == 15
    for i, pair in enumerate(report['paired_database_equivalence']):
        assert pair['order'] == (['http', 'kafka'] if i % 2 == 0 else ['kafka', 'http'])
    fault = report['fault']
    assert fault['passed'] and fault['input_committed_before'] is None and fault['input_committed_after'] == 1
    assert fault['result_records_after_recovery'] == 2 and fault['unique_result_keys'] == 1
    assert fault['unique_database_findings'] == 1 and fault['recovery_duplicate_ingestions'] == 1
    fault_folder = folder / 'fault-after-result-ack'
    stages = list(map(json.loads, (fault_folder / 'telemetry.jsonl').read_text().splitlines()))
    saved = next(r for r in stages if r['stage'] == 'saved')
    ack = next(r for r in stages if r['stage'] == 'result_acknowledged')
    failure = next(r for r in stages if r['stage'] == 'injected_failure')
    assert saved['saved_ns'] < ack['ns'] <= failure['ns'] and ack['offset'] == 0
    assert not any(r['stage'] == 'input_committed' for r in stages)
    results = list(map(json.loads, (fault_folder / 'kafka-results.jsonl').read_text().splitlines()))
    assert [r['offset'] for r in results] == [0, 1]
    assert results[0]['value'] == results[1]['value']
    recovery = list(map(json.loads, (fault_folder / 'recovery/telemetry.jsonl').read_text().splitlines()))
    assert len([r for r in recovery if r['stage'] == 'saved' and r['created'] is False]) == 1
    # Normal workers log completion rather than each offset; consume counts a
    # message processed only after commit. The driver separately queried offset 1.
    finished = next(r['report'] for r in recovery if r['stage'] == 'finished')
    assert finished == dict(processed=1, created=0, duplicates=1, rejected=0)
    with sqlite3.connect((fault_folder / 'findings.sqlite3').as_uri() + '?mode=ro', uri=True) as db:
        assert db.execute('SELECT COUNT(*), COUNT(DISTINCT event_id) FROM findings').fetchone() == (1, 1)
    result = dict(runs_checked=len(checked), measured_events_checked=3000,
                  paired_equivalent_databases=15, fault_verified=True, checks=checked)
    (folder / 'independent-audit.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'checks'}, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    args = parser.parse_args()
    verify(args.folder.resolve())
