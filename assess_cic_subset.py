"""Bounded source inventory and neutral preflight; never executes either detector."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import heapq
import json
from pathlib import Path
import subprocess

from otlab.cic_matching import alignment_candidates, epoch_ns, neutral_frames, read_logs

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'runtime/cic-modbus-assessment'
REVIEW = ROOT / 'docs/evidence/cic-modbus-assessment'
TShark = Path(r'E:\Wireshark\tshark.exe')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2)+'\n', encoding='utf-8')


def on_e(path):
    path = Path(path).resolve()
    if path.drive.upper() != 'E:':
        raise ValueError('Dataset assessment inputs/outputs must stay on E:')
    return path


def command(*args):
    result = subprocess.run([str(TShark), *map(str, args)], capture_output=True,
                            text=True, timeout=180,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout


def inventory(folder):
    folder = on_e(folder)
    files = [p for p in folder.rglob('*') if p.is_file()]
    pcaps = [p for p in files if p.suffix.lower() in ('.pcap', '.pcapng')]
    logs = [p for p in files if p.suffix.lower() == '.csv']
    total = sum(p.stat().st_size for p in files)
    within_budget = total <= 250_000_000 and len(pcaps) <= 2 and len(logs) <= 4
    result = dict(folder=str(folder), bytes=total, pcap_files=len(pcaps), csv_files=len(logs),
        within_budget=within_budget, files=[dict(path=str(p.relative_to(folder)), bytes=p.stat().st_size,
          sha256=sha(p) if within_budget else None) for p in files],
        status='files_available_for_preflight' if pcaps and logs and within_budget else 'sample_pending_or_not_suitable',
        detector_execution=False)
    write(BASE / 'inventory.json', result)
    print(json.dumps(result, indent=2))
    return result


def assemble(segments, limit=1_048_576):
    """Ordered visible TCP bytes; stop at a gap/conflict instead of fabricating data."""
    if not segments:
        return b'', None, []
    segments = sorted(segments, key=lambda s: (s['seq'], s['ns']))
    base = segments[0]['seq']
    data, issues = bytearray(), []
    for segment in segments:
        offset = segment['seq']-base
        payload = segment['payload']
        if offset > len(data):
            issues.append(dict(kind='tcp_gap', missing_bytes=offset-len(data)))
            break
        overlap = min(len(payload), len(data)-offset)
        if bytes(data[offset:offset+overlap]) != payload[:overlap]:
            issues.append(dict(kind='conflicting_overlap', packet=segment['packet']))
            break
        if overlap == len(payload):
            issues.append(dict(kind='duplicate_tcp_byte_coverage', packet=segment['packet'], bytes=overlap))
        elif overlap:
            issues.append(dict(kind='partial_tcp_byte_overlap', packet=segment['packet'], bytes=overlap))
        new = payload[overlap:]
        if len(data)+len(new) > limit:
            issues.append(dict(kind='scope_limit', maximum_direction_bytes=limit))
            break
        data.extend(new)
    return bytes(data), base, issues


def inspect_pcap(path):
    path = on_e(path)
    fields = ('frame.number', 'frame.time_epoch', 'ip.src', 'tcp.srcport', 'ip.dst',
              'tcp.dstport', 'tcp.stream', 'tcp.seq', 'tcp.payload', 'tcp.analysis.retransmission', 'tcp.flags.syn')
    output = command('-r', path, '-Y', 'tcp.port == 502', '-T', 'fields',
                     '-E', 'occurrence=a', *[arg for name in fields for arg in ('-e', name)])
    streams, packet_issues = defaultdict(lambda: defaultdict(list)), []
    filtered_packets = 0
    retransmission_packets = 0
    for line in output.splitlines():
        filtered_packets += 1
        values = line.split('\t')
        if len(values) != len(fields):
            packet_issues.append(dict(kind='unrecognized_fields', row=filtered_packets))
            continue
        number, timestamp, source, sport, target, dport, stream, seq, payload, retransmission, syn = values
        if any(',' in value for value in values) or not source or not target:
            packet_issues.append(dict(kind='unsupported_multiple_headers_or_non_ipv4', packet=number))
            continue
        sport, dport = int(sport), int(dport)
        if (sport == 502) == (dport == 502):
            packet_issues.append(dict(kind='ambiguous_server_direction', packet=number))
            continue
        direction = 'request' if dport == 502 else 'response'
        client, server = ((source, sport), (target, dport)) if direction == 'request' else ((target, dport), (source, sport))
        if direction == 'request' and syn.strip().lower() in ('1', 'true'):
            streams[(int(stream), client, server)]['client_syn'] = True
        if retransmission:
            retransmission_packets += 1
        if not payload:
            continue
        streams[(int(stream), client, server)][direction].append(dict(seq=int(seq), ns=epoch_ns(timestamp),
            payload=bytes.fromhex(payload.replace(':', '')), packet=int(number)))
    observations, stream_report = [], []
    digest = sha(path)
    for (stream, client, server), directions in sorted(streams.items()):
        request, base, issues = assemble(directions['request'])
        response, _, response_issues = assemble(directions['response'])
        # These are envelope observations, not a request decoder or policy evaluator.
        ordered_segments = sorted(directions['request'], key=lambda s: s['seq'])
        active, cursor = [], 0
        for observation in neutral_frames(request):
            position = base + observation['offset']
            while cursor < len(ordered_segments) and ordered_segments[cursor]['seq'] <= position:
                segment = ordered_segments[cursor]
                heapq.heappush(active, (segment['ns'], segment['seq']+len(segment['payload'])))
                cursor += 1
            while active and active[0][1] <= position:
                heapq.heappop(active)
            observations.append(dict(observation, observation_id=f'{digest}:{stream}:request:{observation["offset"]}',
                capture=str(path), stream=stream, source=client[0], source_port=client[1], target=server[0],
                timestamp_ns=active[0][0] if active else None,
                capture_start_unknown=not directions.get('client_syn', False),
                stream_ambiguous=any(i['kind'] in ('tcp_gap', 'conflicting_overlap') for i in issues),
                policy_label=None))
        stream_report.append(dict(stream=stream, source=list(client), target=list(server), request_bytes=len(request),
                                  response_bytes=len(response), request_issues=issues, response_issues=response_issues,
                                  client_syn_observed=bool(directions.get('client_syn', False))))
    packet_numbers = command('-r', path, '-T', 'fields', '-e', 'frame.number')
    return dict(path=str(path), sha256=digest, filtered_tcp_packets=filtered_packets,
                total_capture_packets=len(packet_numbers.splitlines()), tcp_retransmission_packets=retransmission_packets,
                observations=observations, streams=stream_report, packet_issues=packet_issues)


def preflight(folder):
    checked = inventory(folder)
    if checked['status'] != 'files_available_for_preflight':
        raise RuntimeError('A bounded PCAP + CSV sample is required; no detectors were run')
    folder = on_e(folder)
    captures = [inspect_pcap(p) for p in sorted(folder.rglob('*')) if p.suffix.lower() in ('.pcap', '.pcapng')]
    logs = [dict(path=str(p), sha256=sha(p), **read_logs(p)) for p in sorted(folder.rglob('*')) if p.suffix.lower() == '.csv']
    requests = [row for capture in captures for row in capture['observations'] if not row['stream_ambiguous']]
    log_rows = sorted([row for log in logs for row in log['rows']], key=lambda r: (r['timestamp_ns'], r['log_id']))
    protocol = json.loads((REVIEW / 'protocol.json').read_text())
    # Choose calibration rows by capture-time overlap under the predeclared offsets,
    # never by an engine result. Record the exact rows used; exclude from final metrics.
    windows = [(min(stamps), max(stamps)) for capture in captures
               for stamps in [[r['timestamp_ns'] for r in capture['observations'] if r['timestamp_ns'] is not None]] if stamps]
    overlap = [r for r in log_rows if any(start+offset*10**9-500_000_000 <= r['timestamp_ns'] <= end+offset*10**9+500_000_000
                  for start, end in windows for offset in protocol['alignment']['offset_candidates_seconds'])]
    calibration = overlap[:protocol['alignment']['maximum_calibration_rows']]
    alignment = alignment_candidates(calibration, requests, protocol)
    result = dict(created_utc=datetime.now(timezone.utc).isoformat(), captures=captures, logs=logs,
                  calibration_log_ids=[r['log_id'] for r in calibration], alignment=alignment,
                  neutral_observations=sum(len(c['observations']) for c in captures),
                  source_authorization_labels=None, register_limit_labels=None,
                  status='inspection_only_requires_review_and_actual_subset_freeze', detector_execution=False)
    write(BASE / 'preflight.json', result)
    print(json.dumps({key: value for key, value in result.items() if key not in ('captures', 'logs')}, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['inventory', 'preflight'])
    parser.add_argument('--inputs', type=Path, default=BASE / 'inputs')
    args = parser.parse_args()
    inventory(args.inputs) if args.action == 'inventory' else preflight(args.inputs)
