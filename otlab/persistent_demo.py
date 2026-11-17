"""Verify speed 50 -> 101 -> 60 over one real loopback TCP connection."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import struct
import threading
import subprocess
import time

from .policy import evaluate, validate
from .protocol import Stream, decode, frame, response_status
from .simulator import Server


def run(pipelined=False, capture_tool=None, output=None):
    policy_bytes = (Path(__file__).resolve().parents[1] / 'config/conveyor-policy.json').read_bytes()
    policy = validate(json.loads(policy_bytes))
    speeds = (50, 101, 60)
    requests = [frame(i, 1, struct.pack('!BHH', 6, 1, speed))
                for i, speed in enumerate(speeds, 1)]
    server = Server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    events = []
    capture = None
    capture_log = None
    try:
        if capture_tool:
            output = Path(output)
            output.mkdir(parents=True, exist_ok=True)
            capture_log = (output / 'capture.log').open('w', encoding='utf-8')
            capture = subprocess.Popen([str(capture_tool), '-i', r'\Device\NPF_Loopback',
                '-f', f'tcp port {server.server_address[1]}', '-a', 'duration:5',
                '-w', str(output / 'traffic.pcapng')], stdout=capture_log, stderr=capture_log,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            time.sleep(1)
            if capture.poll() is not None:
                raise RuntimeError('Capture failed to start; inspect capture.log')
        # This is the only socket/connect for the entire sequence.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.bind(('127.0.0.2', 0))
            client.connect(server.server_address)
            source = client.getsockname()
            destination = client.getpeername()
            stream = Stream()
            replies = []
            if pipelined:
                client.sendall(b''.join(requests))
            for index, raw in enumerate(requests):
                if not pipelined:
                    # Force an application-send split; TCP can still coalesce it.
                    client.sendall(raw[:4])
                    client.sendall(raw[4:])
                while not replies:
                    data = client.recv(4096)
                    if not data:
                        raise RuntimeError('Server closed before all responses arrived')
                    replies.extend(stream.feed(data))
                response = replies.pop(0)
                request = decode(raw)
                outcome = response_status(request, response)
                if outcome != 'acknowledged':
                    raise AssertionError(f'Transaction {request.transaction}: {outcome}')
                finding = evaluate(request, source[0], policy)
                events.append(dict(transaction=request.transaction, speed=speeds[index],
                                   source=list(source), destination=list(destination),
                                   request_hex=raw.hex(), response_hex=response.hex(),
                                   response_status=outcome, finding=finding))
            stream.finish()
            if replies:
                raise AssertionError('Unexpected extra responses')
            alerts = [e['speed'] for e in events if e['finding']['verdict'] == 'policy_violation']
            if alerts != [101] or server.conveyor.registers[1] != 60:
                raise AssertionError('Unexpected alerts or final speed')
        result = dict(created_utc=datetime.now(timezone.utc).isoformat(),
                    mode='pipelined' if pipelined else 'sequential',
                    evidence_kind='application_instrumented',
                    policy_sha256=hashlib.sha256(policy_bytes).hexdigest(),
                    connections=1, events=events, alert_speeds=alerts, final_speed=60,
                    limitations=['Loopback application evidence; no independent packet capture',
                                 'Protocol acknowledgement does not prove physical actuation'])
        if capture:
            if capture.wait(timeout=10) != 0:
                raise RuntimeError('Capture failed; inspect capture.log')
            result['limitations'][0] = 'Dumpcap capture saved separately; run verify_capture.py for independent reconstruction'
            (output / 'summary.json').write_text(json.dumps({'capture_port': server.server_address[1]}), encoding='utf-8')
            (output / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events), encoding='utf-8')
            # Authored scenario labels, never derived from detector findings.
            labels = [{'transaction': i, 'speed': speed, 'expected_violation': expected}
                      for i, speed, expected in ((1, 50, False), (2, 101, True), (3, 60, False))]
            (output / 'expected-labels.json').write_text(json.dumps(labels, indent=2) + '\n', encoding='utf-8')
        return result
    finally:
        if capture and capture.poll() is None:
            capture.terminate()
            capture.wait(timeout=5)
        if capture_log:
            capture_log.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] / 'runtime/persistent-demo')
    parser.add_argument('--capture-tool', type=Path)
    args = parser.parse_args()
    results = [run(mode, args.capture_tool, args.output / name)
               for mode, name in ((False, 'sequential'), (True, 'pipelined'))]
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'verification.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(results, indent=2))
