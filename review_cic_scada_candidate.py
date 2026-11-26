"""Summarize a neutral SCADA candidate inspection; never execute either detector.

Requires the original files and neutral-inspection.json under the E: candidate folder.
Keeps calibration rules unchanged and reports log limitations instead of guessing labels.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path

from assess_cic_subset import on_e, sha, write
from otlab.cic_matching import alignment_candidates, read_logs


def review(folder, inspection='neutral-inspection.json'):
    folder = on_e(folder)
    root = Path(__file__).resolve().parent
    protocol_path = root / 'docs/evidence/cic-modbus-assessment/protocol.json'
    protocol = json.loads(protocol_path.read_text())
    inspection_path = (folder / inspection).resolve()
    if not inspection_path.is_relative_to(folder.resolve()):
        raise ValueError('Inspection must stay inside the candidate folder')
    capture = json.loads(inspection_path.read_text())
    capture_path = next(folder.rglob('*.pcap'))
    if sha(capture_path) != capture['sha256']:
        raise ValueError('Capture hash differs from neutral inspection')
    observations = capture['observations']
    requests = [r for r in observations if not r['stream_ambiguous']]
    timestamps = [r['timestamp_ns'] for r in observations if r.get('timestamp_ns') is not None]
    start, end = min(timestamps), max(timestamps)
    logs = []
    for path in sorted(folder.rglob('*.csv')):
        parsed = read_logs(path)
        logs.append(dict(path=str(path.relative_to(folder)), sha256=sha(path), **parsed))
    rows = sorted([r for log in logs for r in log['rows']],
                  key=lambda r: (r['timestamp_ns'], r['log_id']))
    candidates = [r for r in rows if any(
        start + offset * 10**9 - 500_000_000 <= r['timestamp_ns'] <= end + offset * 10**9 + 500_000_000
        for offset in protocol['alignment']['offset_candidates_seconds'])]
    calibration = candidates[:protocol['alignment']['maximum_calibration_rows']]
    alignment = alignment_candidates(calibration, requests, protocol)
    write(folder / 'parsed-log-review.json', logs)
    result = dict(created_utc=datetime.now(timezone.utc).isoformat(),
        scenario='compromised-scada exploratory candidate, following unsuitable external candidate',
        protocol_sha256=sha(protocol_path), capture_sha256=capture['sha256'],
        inspection_file=inspection, inspection_sha256=sha(inspection_path),
        total_capture_packets=capture['total_capture_packets'], streams=len(capture['streams']),
        neutral_observations=len(observations),
        observation_statuses=dict(Counter(r['status'] for r in observations)),
        function_codes=dict(Counter(str(r.get('function')) for r in observations)),
        earliest_request_utc=datetime.fromtimestamp(start / 1e9, timezone.utc).isoformat(),
        latest_request_utc=datetime.fromtimestamp(end / 1e9, timezone.utc).isoformat(),
        ambiguous_stream_observations=sum(r['stream_ambiguous'] for r in observations),
        missing_syn_observations=sum(r['capture_start_unknown'] for r in observations),
        common_function_complete_envelopes=sum(r['status'] == 'complete' and r.get('function') in (3, 6, 16) for r in requests),
        log_summaries=[dict(path=log['path'], valid_rows=len(log['rows']),
            parse_errors=len(log['errors']), error_examples=log['errors'][:3],
            exact_duplicate_rows=log['exact_duplicate_rows'],
            completion_rows=sum('complete' in r['attack'].lower() for r in log['rows'])) for log in logs],
        calibration_log_ids=[r['log_id'] for r in calibration], alignment=alignment,
        source_authorization_labels=None, register_limit_labels=None,
        detector_execution=False, actual_subset_frozen=False,
        limitations=['Envelope counts do not establish semantic validity or frozen eligibility.',
                    'Completion and action log records are retained; their semantics are not silently rewritten.',
                    'Attack association does not supply engineering-safe values or authenticated source authorization.',
                    'Calibration identities are not final evaluation labels.'])
    write(folder / ('candidate-review-syn-corrected.json' if inspection != 'neutral-inspection.json' else 'candidate-review.json'), result)
    print(json.dumps(result, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path,
                        default=Path(__file__).resolve().parent / 'runtime/cic-modbus-assessment/scada-candidate')
    parser.add_argument('--inspection', default='neutral-inspection.json')
    args = parser.parse_args()
    review(args.folder, args.inspection)
