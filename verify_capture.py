"""Validate the bounded demo PCAP using tshark TCP stream reconstruction.

Supports multiple transactions per connection in bounded lab captures. Not a general
PCAP ingestion worker. No administrator access needed to read an existing PCAP.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from otlab.policy import evaluate, validate
from otlab.protocol import Stream, decode, response_status
from otlab.tools import TSHARK


def command(tool, *args):
    result = subprocess.run([str(tool), *args], capture_output=True, text=True,
                            timeout=30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


def split_frames(data):
    """Preserve complete frames and explicitly report malformed/truncated tails."""
    stream, frames, errors = Stream(), [], []
    try:
        # Feed one byte at a time so an invalid tail cannot discard earlier frames.
        for byte in data:
            frames.extend(stream.feed(bytes([byte])))
        stream.finish()
    except ValueError as exc:
        errors.append(str(exc))
    return frames, errors


def correlate(requests, responses):
    """Conservative correlation: repeated keys are ambiguous, never guessed."""
    def key(raw):
        return (int.from_bytes(raw[:2], 'big'), raw[6])
    transactions, used = [], set()
    for raw in requests:
        matches = [(i, response) for i, response in enumerate(responses) if key(response) == key(raw)]
        repeated = sum(key(other) == key(raw) for other in requests) > 1
        response = None
        if repeated or len(matches) > 1:
            status = 'ambiguous_response'
        elif not matches:
            status = 'missing_response'
        else:
            response = matches[0][1]
            try:
                status = response_status(decode(raw), response)
            except ValueError:
                status = 'unassessed_response'
        used.update(i for i, _ in matches)
        transactions.append(dict(request=raw, response=response, status=status,
                                 candidates=[r.hex() for _, r in matches]))
    return {'transactions': transactions, 'orphans': [r for i, r in enumerate(responses) if i not in used]}


def observe_stream(request_data, response_data, source, policy):
    """One observation per complete ADU or terminal partial message, without deduplication."""
    requests, request_errors = split_frames(request_data)
    responses, response_errors = split_frames(response_data)
    result = correlate(requests, responses)
    observations = []
    for index, item in enumerate(result['transactions']):
        try:
            request = decode(item['request'])
            finding = evaluate(request, source, policy)
            kind, error = 'decoded', None
        except ValueError as exc:
            finding = {'verdict': 'unassessed', 'reasons': ['unsupported_or_invalid_message'], 'violations': []}
            kind, error = 'unsupported_or_invalid', str(exc)
        status = item['status']
        observations.append(dict(item, observation_index=index, kind=kind, error=error,
                                 finding=finding,
                                 response_outcome=status if status in ('acknowledged', 'server_exception', 'read_response') else 'unknown'))
    if request_errors:
        tail = bytes(request_data[sum(map(len, requests)):])
        observations.append(dict(observation_index=len(observations), request=tail, response=None,
                                 status='unknown', candidates=[], kind='incomplete' if 'Truncated' in request_errors[0] else 'invalid_framing',
                                 error=request_errors[0], response_outcome='unknown',
                                 finding={'verdict': 'unassessed', 'reasons': ['incomplete_or_malformed_message'], 'violations': []}))
    return dict(observations=observations, orphans=result['orphans'],
                request_errors=request_errors, response_errors=response_errors)


def reconstruct_capture(capture, tshark, port):
    streams = command(tshark, '-r', str(capture), '-Y', f'tcp.port == {port}',
                      '-T', 'fields', '-e', 'tcp.stream')
    ids = sorted({int(line.strip()) for line in streams.splitlines() if line.strip()})
    for stream_id in ids:
        output = command(tshark, '-r', str(capture), '-q', '-z', f'follow,tcp,raw,{stream_id}')
        nodes, data = {}, [bytearray(), bytearray()]
        for line in output.splitlines():
            match = re.fullmatch(r'Node ([01]): ([0-9.]+):(\d+)', line)
            if match:
                nodes[int(match[1])] = (match[2], int(match[3]))
            elif re.fullmatch(r'\t?[0-9a-fA-F]+', line):
                node = 1 if line.startswith('\t') else 0
                data[node].extend(bytes.fromhex(line.strip()))
        if len(nodes) != 2:
            raise AssertionError('Could not parse tshark stream endpoints')
        servers = [node for node, endpoint in nodes.items() if endpoint == ('127.0.0.1', port)]
        if len(servers) != 1:
            raise AssertionError('Unexpected server endpoint')
        server = servers[0]
        source = nodes[1 - server][0]
        yield stream_id, source, nodes[1-server], data[1-server], data[server]


def verify(folder, tshark):
    capture = folder / 'traffic.pcapng'
    summary = json.loads((folder / 'summary.json').read_text())
    expected = [json.loads(line) for line in (folder / 'events.jsonl').read_text().splitlines()]
    policy = validate(json.loads((Path(__file__).parent / 'config/conveyor-policy.json').read_text()))
    port = summary['capture_port']
    reconstructed = list(reconstruct_capture(capture, tshark, port))
    remaining = list(expected)
    labels_path = folder / 'expected-labels.json'
    labels = json.loads(labels_path.read_text()) if labels_path.exists() else None
    checks = []
    captured_events = []
    stream_issues, orphan_responses = [], []
    capture_hash = hashlib.sha256(capture.read_bytes()).hexdigest()
    for stream_id, source, client_endpoint, request_data, response_data in reconstructed:
        observed = observe_stream(request_data, response_data, source, policy)
        request_errors, response_errors = observed['request_errors'], observed['response_errors']
        stream_issues.extend({'tcp_stream': stream_id, 'direction': direction, 'error': error}
                             for direction, errors in (('request', request_errors), ('response', response_errors))
                             for error in errors)
        orphan_responses.extend({'tcp_stream': stream_id, 'response_hex': raw.hex()} for raw in observed['orphans'])
        for index, item in enumerate(observed['observations']):
            request_raw = item['request']
            candidates = [e for e in remaining if e['request_hex'] == request_raw.hex()
                          and (e['source'][0] if isinstance(e['source'], list) else e['source']) == source
                          and (not isinstance(e['source'], list) or e['source'] == list(client_endpoint))]
            # Consume occurrence-by-occurrence; identical bytes are not an identity.
            event = candidates[0] if candidates else None
            if event is not None:
                remaining.remove(event)
            try:
                request = decode(request_raw)
            except ValueError:
                request = None
            finding = item['finding']
            response_raw = item['response']
            status = item['status']
            label_matches = ([label for label in labels if request and label['transaction'] == request.transaction]
                             if labels is not None else [])
            expected_violation = (label_matches[0]['expected_violation'] if len(label_matches) == 1 else
                                  event.get('expected_violation') if event and labels is None else None)
            actual = finding['verdict'] == 'policy_violation'
            checks.append({'case': event.get('case', str(index)) if event else None,
                           'tcp_stream': stream_id, 'observation_index': index,
                           'kind': item['kind'], 'error': item['error'],
                           'transaction': request.transaction if request else None,
                           'speed': request.values[0] if request and request.function == 6 and request.address == 1 else None,
                           'source': source, 'request_bytes_match': event is not None,
                           'response_bytes_match': bool(event and response_raw is not None and response_raw.hex() == event['response_hex']),
                           'finding': finding, 'response_status': status,
                           'response_outcome': item['response_outcome'],
                           'response_candidates': item['candidates'],
                           'expected_violation': expected_violation,
                           'label_match': (actual == expected_violation and
                                           (labels is None or bool(request and request.values and label_matches[0]['speed'] == request.values[0])))
                                          if expected_violation is not None else None,
                           'application_classification_match': bool(event and finding == event.get('finding') and status == event.get('response_status'))})
            if response_raw is not None:
                captured_events.append({'event_id': f'pcap:{capture_hash}:{stream_id}:{index}',
                                        'source': source, 'request_hex': request_raw.hex(),
                                        'response_hex': response_raw.hex(), 'evidence_kind': 'packet_capture'})
    packet_rows = command(tshark, '-r', str(capture), '-T', 'fields', '-e', 'frame.number')
    report = {'capture_sha256': capture_hash,
              'packets': len([line for line in packet_rows.splitlines() if line.strip()]),
              'connections_checked': len(reconstructed), 'transactions_checked': len(checks),
              'all_expected_bytes_match': bool(checks) and not remaining and all(c['request_bytes_match'] and c['response_bytes_match'] for c in checks),
              'policy_results_match': bool(checks) and all(c['application_classification_match'] for c in checks),
              'labels_match': bool(checks) and all(c['label_match'] is True for c in checks
                                                 if labels is not None or c['expected_violation'] is not None),
              'label_source': 'expected-labels.json' if labels is not None else 'authored expected_violation fields; null cases excluded',
              'missing_expected_requests': [e['request_hex'] for e in remaining],
              'stream_issues': stream_issues, 'orphan_responses': orphan_responses,
              'reassembly': 'Wireshark tshark follow,tcp,raw; ordered directional stream bytes',
              'tshark_version': command(tshark, '--version').splitlines()[0],
              'limitations': ['Bounded demo verifier, not general PCAP ingestion',
                              'Repeated transaction/unit keys are conservatively ambiguous; no timing-based disambiguation',
                              'Policy classification uses the same detector; ground truth remains authored lab cases',
                              'Not a public-dataset or production performance evaluation'],
              'checks': checks}
    report['coverage'] = {
        'expected': len(expected), 'reconstructed': len(checks),
        'missed': len(remaining),
        'duplicate': len(checks) - len({(c['tcp_stream'], c['observation_index']) for c in checks}),
        'unexpected': sum(not c['request_bytes_match'] for c in checks),
        'unassessed': sum(c['finding']['verdict'] == 'unassessed' for c in checks),
        'incorrectly_classified': sum(c['label_match'] is False for c in checks),
    }
    report['passed'] = (report['all_expected_bytes_match'] and report['policy_results_match']
                        and report['labels_match'] and not stream_issues and not orphan_responses
                        and all(c['response_status'] not in ('missing_response', 'ambiguous_response', 'invalid_response') for c in checks))
    (folder / 'capture-verification.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    (folder / 'captured-events.jsonl').write_text(
        ''.join(json.dumps(event) + '\n' for event in captured_events), encoding='utf-8')
    print(json.dumps({key: value for key, value in report.items() if key != 'checks'}, indent=2))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--folder', type=Path, default=Path('runtime/capture-validation'))
    parser.add_argument('--tshark', type=Path, default=TSHARK)
    args = parser.parse_args()
    report = verify(args.folder, args.tshark)
    raise SystemExit(0 if report['passed'] else 1)
