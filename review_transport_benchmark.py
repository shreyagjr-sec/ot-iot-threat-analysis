"""Read-only post-hoc analysis of the original frozen replay benchmark."""
import bisect
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics

ROOT = Path(__file__).resolve().parent
RUN = ROOT / 'runtime/transport-benchmark-d128f26323'
ORIGINAL = ROOT / 'docs/evidence/transport-benchmark'
OUTPUT = ROOT / 'docs/evidence/transport-benchmark-review-20261107'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows(path):
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line]


def q(values, fraction):
    values = sorted(values)
    return values[max(0, math.ceil(len(values)*fraction)-1)] if values else None


def correlation(a, b):
    if len(a) < 2 or not statistics.pstdev(a) or not statistics.pstdev(b):
        return None
    return statistics.correlation(a, b)


def review():
    protected = [ROOT / 'docs/TRANSPORT-BENCHMARK.md']
    protected += [p for p in ORIGINAL.rglob('*') if p.is_file()]
    protected += [p for p in RUN.rglob('*') if p.is_file() and 'data' not in p.relative_to(RUN).parts]
    frozen = json.loads((ORIGINAL / 'freeze.json').read_text())
    protected += [ROOT / name for name in frozen['files']]
    before = {str(path.relative_to(ROOT)): sha(path) for path in set(protected)}
    assert all(sha(ROOT / name) == expected for name, expected in frozen['files'].items())
    original = json.loads((RUN / 'results.json').read_text())
    measurements, events_by_run = [], {}
    for summary in original['runs']:
        folder = RUN / summary['name']
        events = rows(folder / 'events.jsonl')
        samples = rows(folder / 'resources.jsonl')
        starts = [e['submitted_ns'] for e in events]
        saves = [e['saved_ns'] for e in events]
        assert len(events) == 100 and starts == sorted(starts)
        assert all(end >= start for start, end in zip(starts, saves))
        pending = maximum = 0
        for _, change in sorted([(t, 1) for t in starts] + [(t, -1) for t in saves]):
            pending += change
            maximum = max(maximum, pending)
        assert pending == 0 and maximum == summary['max_durable_backlog']
        latencies = [(end-start)/1e6 for start, end in zip(starts, saves)]
        lag = [(e['submitted_ns']-e['target_ns'])/1e6 for e in events]
        intervals = [(b-a)/1e6 for a, b in zip(starts, starts[1:])]
        ordered_saves = sorted(saves)
        save_gaps = [(b-a)/1e6 for a, b in zip(ordered_saves, ordered_saves[1:])]
        previous_unsaved = [sum(saves[j] > start for j in range(i)) for i, start in enumerate(starts)]
        sample_times = [sample['ns'] for sample in samples]
        phases = []
        for start in starts:
            right = bisect.bisect_right(sample_times, start)
            if 0 < right < len(sample_times):
                phases.append((start-sample_times[right-1])/(sample_times[right]-sample_times[right-1]))
            else:
                phases.append(None)
        assert q(latencies, .5) == summary['latency_median_ms']
        assert q(latencies, .95) == summary['latency_p95_ms']
        assert (len(events)-1)/((starts[-1]-starts[0])/1e9) == summary['achieved_submission_rate_per_s']
        record = dict(name=summary['name'], transport=summary['transport'], rate=summary['rate'],
            repeat=int(summary['pair'].split('repeat')[1]),
            achieved_rate=(len(events)-1)/((starts[-1]-starts[0])/1e9),
            median_ms=q(latencies, .5), p95_ms=q(latencies, .95),
            scheduler_lag_median_ms=q(lag, .5), scheduler_lag_p95_ms=q(lag, .95), scheduler_lag_max_ms=max(lag),
            target_to_save_median_ms=q([(e['saved_ns']-e['target_ns'])/1e6 for e in events], .5),
            interval_median_ms=q(intervals, .5), interval_p95_ms=q(intervals, .95),
            interval_min_ms=min(intervals), interval_max_ms=max(intervals),
            catchup_intervals_below_half_period=sum(i < 500/summary['rate'] for i in intervals),
            max_backlog=summary['max_durable_backlog'], backlog_at_last_submission=sum(t > starts[-1] for t in saves),
            drain_ms=(max(saves)-starts[-1])/1e6,
            transport_ack_drain_ms=(max(e['transport_ack_ns'] for e in events)-starts[-1])/1e6,
            predecessor_overlap_count=sum(value > 0 for value in previous_unsaved),
            save_order_adjacent_inversions=sum(b < a for a, b in zip(saves, saves[1:])),
            save_gap_median_ms=q(save_gaps, .5), save_gap_p95_ms=q(save_gaps, .95),
            save_gaps_below_1ms=sum(gap < 1 for gap in save_gaps),
            save_gaps_below_5ms=sum(gap < 5 for gap in save_gaps),
            latency_below_20ms=sum(value < 20 for value in latencies), latency_above_50ms=sum(value > 50 for value in latencies),
            first_10_median_ms=q(latencies[:10], .5), last_10_median_ms=q(latencies[-10:], .5),
            after_first_10_median_ms=q(latencies[10:], .5),
            ack_minus_save_median_ms=q([(e['transport_ack_ns']-e['saved_ns'])/1e6 for e in events], .5),
            sampler_interval_median_ms=q([(b-a)/1e6 for a, b in zip(sample_times, sample_times[1:])], .5),
            scheduler_lag_latency_pearson=correlation(lag, latencies))
        measurements.append(record)
        events_by_run[summary['name']] = [dict(event_id=e['event_id'], latency_ms=latency,
            scheduler_lag_ms=l, prior_unsaved=prior, sampler_phase=phase,
            ack_minus_save_ms=(e['transport_ack_ns']-e['saved_ns'])/1e6,
            target_to_save_ms=(e['saved_ns']-e['target_ns'])/1e6,
            submission_relative_ms=(e['submitted_ns']-starts[0])/1e6)
            for e, latency, l, prior, phase in zip(events, latencies, lag, previous_unsaved, phases)]
    cells = []
    for rate in (10, 50, 200):
        for transport in ('http', 'kafka'):
            selected = [r for r in measurements if r['rate'] == rate and r['transport'] == transport]
            events = [e for r in selected for e in events_by_run[r['name']]]
            cells.append(dict(rate=rate, transport=transport, runs=5,
                pooled_median_ms=q([e['latency_ms'] for e in events], .5),
                pooled_p95_ms=q([e['latency_ms'] for e in events], .95),
                achieved_rate_min=min(r['achieved_rate'] for r in selected), achieved_rate_max=max(r['achieved_rate'] for r in selected),
                scheduler_lag_p95_ms=q([e['scheduler_lag_ms'] for e in events], .95),
                scheduler_lag_max_ms=max(e['scheduler_lag_ms'] for e in events),
                target_to_save_median_ms=q([e['target_to_save_ms'] for e in events], .5),
                ack_minus_save_median_ms=q([e['ack_minus_save_ms'] for e in events], .5),
                drain_min_ms=min(r['drain_ms'] for r in selected), drain_max_ms=max(r['drain_ms'] for r in selected),
                max_backlog=max(r['max_backlog'] for r in selected),
                overlap_events=sum(r['predecessor_overlap_count'] for r in selected),
                save_order_inversions=sum(r['save_order_adjacent_inversions'] for r in selected),
                latency_below_20ms=sum(r['latency_below_20ms'] for r in selected),
                latency_above_50ms=sum(r['latency_above_50ms'] for r in selected),
                catchup_intervals=sum(r['catchup_intervals_below_half_period'] for r in selected),
                save_gaps_below_1ms=sum(r['save_gaps_below_1ms'] for r in selected),
                save_gaps_below_5ms=sum(r['save_gaps_below_5ms'] for r in selected),
                sampler_interval_median_min_ms=min(r['sampler_interval_median_ms'] for r in selected),
                sampler_interval_median_max_ms=max(r['sampler_interval_median_ms'] for r in selected),
                sampler_phase_bins=[dict(bin=b, n=len(group), median_ms=q([e['latency_ms'] for e in group], .5))
                    for b in range(4) for group in [[e for e in events if e['sampler_phase'] is not None and min(3, int(e['sampler_phase']*4)) == b]]]))
    assert before == {name: sha(ROOT / name) for name in before}
    OUTPUT.mkdir(parents=True, exist_ok=True)
    result = dict(description='Read-only post-hoc analysis; no transport run, parameter changes, or original-result edits',
                  review_date='2026-11-07', analysis_script_sha256=sha(Path(__file__)),
                  quantile='nearest rank', drain_definition='last first-durable-save minus last actual scheduler submission; warm-up excluded',
                  protected_file_count=len(before), original_hashes_unchanged=True, cells=cells, runs=measurements)
    (OUTPUT / 'analysis.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    (OUTPUT / 'event-diagnostics.json').write_text(json.dumps(events_by_run, indent=2)+'\n', encoding='utf-8')
    (OUTPUT / 'preservation.json').write_text(json.dumps(before, indent=2)+'\n', encoding='utf-8')
    with (OUTPUT / 'per-run.csv').open('w', newline='', encoding='utf-8') as file:
        writer = csv.DictWriter(file, fieldnames=list(measurements[0]))
        writer.writeheader()
        writer.writerows(measurements)
    for cell in cells:
        print(json.dumps(cell))
    print('Original files preserved:', len(before))
    return result


if __name__ == '__main__':
    review()
