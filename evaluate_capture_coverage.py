"""Deterministic synthetic PCAP evaluation through real tshark reconstruction."""
import hashlib
import json
from pathlib import Path
import socket
import struct

from otlab.policy import validate
from verify_capture import command, observe_stream, reconstruct_capture

ROOT = Path(__file__).resolve().parent
EXPECTED = ROOT / 'docs/evidence/coverage-expected.json'
FROZEN_SHA256 = 'dd3f9201f38a58cf4f1aadcb6a8130d2b941163fe34dd630f42ec28e83e2d6b6'


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def make_capture(spec, path):
    """Raw IPv4 PCAP, explicit TCP handshakes/sequence numbers and checksums."""
    packets = []
    def packet(source, dest, sport, dport, seq, ack, flags, payload=b''):
        src, dst = socket.inet_aton(source), socket.inet_aton(dest)
        tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 80, flags, 65535, 0, 0) + payload
        pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 20 + len(tcp), len(packets), 0, 64, 6, 0, src, dst)
        ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
        packets.append(ip + tcp)
    for index, stream in enumerate(spec['streams']):
        source, dest, port = '127.0.0.2', '127.0.0.1', 41000 + index
        cseq, sseq = 1001, 5001
        packet(source, dest, port, 15020, cseq-1, 0, 2)
        packet(dest, source, 15020, port, sseq-1, cseq, 18)
        packet(source, dest, port, 15020, cseq, sseq, 16)
        # Split every message across packets; identical writes have new TCP sequence bytes.
        for raw in stream['requests']:
            raw = bytes.fromhex(raw)
            for part in (raw[:4], raw[4:]):
                packet(source, dest, port, 15020, cseq, sseq, 24, part)
                cseq += len(part)
        for raw in stream['responses']:
            raw = bytes.fromhex(raw)
            packet(dest, source, 15020, port, sseq, cseq, 24, raw)
            sseq += len(raw)
        packet(source, dest, port, 15020, cseq, sseq, 17)
        packet(dest, source, 15020, port, sseq, cseq+1, 17)
    with path.open('wb') as file:
        file.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, packet_bytes in enumerate(packets):
            file.write(struct.pack('<IIII', 1800000000, i * 1000, len(packet_bytes), len(packet_bytes)))
            file.write(packet_bytes)
    return len(packets)


def run():
    frozen = EXPECTED.read_bytes()
    if hashlib.sha256(frozen).hexdigest() != FROZEN_SHA256:
        raise AssertionError('Frozen expected outcomes changed')
    spec = json.loads(frozen)
    output = ROOT / 'runtime/coverage-evaluation'
    output.mkdir(parents=True, exist_ok=True)
    capture = output / 'traffic.pcap'
    packet_count = make_capture(spec, capture)
    tshark = Path(r'E:\Wireshark\tshark.exe')
    policy = validate(json.loads((ROOT / 'config/conveyor-policy.json').read_text()))
    rows, orphan_count = [], 0
    streams = list(reconstruct_capture(capture, tshark, 15020))
    expected_count = sum(len(s['expected']) for s in spec['streams'])
    observed_keys = []
    for stream_id, source, endpoint, requests, responses in streams:
        stream_index = endpoint[1] - 41000
        authored = spec['streams'][stream_index]
        result = observe_stream(requests, responses, source, policy)
        orphan_count += len(result['orphans'])
        for item in result['observations']:
            index = item['observation_index']
            observed_keys.append((stream_index, index))
            expected = authored['expected'][index] if index < len(authored['expected']) else None
            actual = dict(kind=item['kind'], verdict=item['finding']['verdict'],
                          response_status=item['status'], response_outcome=item['response_outcome'])
            rows.append(dict(case=authored['name'], tcp_stream=stream_id, observation_index=index,
                             request_hex=item['request'].hex(), response_hex=item['response'].hex() if item['response'] else None,
                             expected=expected, actual=actual, matches=actual == expected,
                             error=item['error'], response_candidates=item['candidates'], finding=item['finding']))
    expected_keys = {(i, j) for i, s in enumerate(spec['streams']) for j in range(len(s['expected']))}
    reconstructed = set(observed_keys)
    counts = dict(expected=expected_count, reconstructed=len(rows), missed=len(expected_keys-reconstructed),
                  duplicate=len(observed_keys)-len(reconstructed), unexpected=len(reconstructed-expected_keys),
                  unassessed=sum(r['actual']['verdict'] == 'unassessed' for r in rows),
                  incorrectly_classified=sum(r['expected'] is not None and r['actual']['verdict'] != r['expected']['verdict'] for r in rows),
                  outcome_mismatches=sum(not r['matches'] for r in rows), orphan_responses=orphan_count)
    report = dict(expected_sha256=FROZEN_SHA256, capture_sha256=hashlib.sha256(capture.read_bytes()).hexdigest(),
                  policy_sha256=hashlib.sha256((ROOT / 'config/conveyor-policy.json').read_bytes()).hexdigest(),
                  tshark_version=command(tshark, '--version').splitlines()[0], packets=packet_count,
                  counts=counts, observations=rows,
                  limitations=['Synthetic raw IPv4 PCAP, not a live capture or independent dataset',
                               'One terminal incomplete message counts as one observation; no recovery after malformed framing',
                               'Repeated transaction/unit keys preserve occurrences but reply association remains ambiguous',
                               'Unassessed messages count in coverage, not as correctly classified benign writes'])
    report['passed'] = (len(streams) == 4 and counts == dict(expected=6, reconstructed=6, missed=0, duplicate=0,
        unexpected=0, unassessed=2, incorrectly_classified=0, outcome_mismatches=0, orphan_responses=1))
    (output / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'observations'}, indent=2))
    return report


if __name__ == '__main__':
    raise SystemExit(0 if run()['passed'] else 1)
