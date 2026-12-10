"""Monitor-device disagreement matrix (Angle A).

Question: when does a Modbus/TCP write change a protected value on the device without
a policy monitor raising an alert?

For every generated case and every device target:
  1. reset the device to a known baseline and snapshot its memory,
  2. send the case bytes over one real loopback TCP connection while dumpcap records it,
  3. snapshot the device memory again. The before/after difference is the ground truth.
Then the saved captures are given, unchanged, to every monitor:
  * checker              - the project's tshark + otlab policy checker, as built
  * checker_fail_closed  - same, but any unassessed message that is not a standard read alerts
  * checker_strict       - same, but every unassessed message alerts
  * suricata_baseline    - Suricata 8 with the frozen FC06/FC16 baseline rules
  * suricata_hardened    - Suricata 8 with write-category, unit and anomaly rules
Scoring is per case (one TCP connection): did the monitor alert anywhere on it?

Commands:
  python matrix_test.py prepare   # write and freeze the case list (no device, no monitor)
  python matrix_test.py run       # execute devices, capture, monitors, score
  python matrix_test.py score --run-folder runtime/matrix-<id>   # re-score saved evidence
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time
import uuid

from otlab.devices import BASELINE_CO, BASELINE_HR, all_devices
from otlab.policy import validate
from otlab.protocol import frame
from verify_capture import command, observe_stream, reconstruct_capture

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / 'docs/evidence/matrix'
POLICY_PATH = ROOT / 'config/conveyor-policy.json'
from otlab.tools import TSHARK, DUMPCAP  # TSHARK / DUMPCAP environment variables still override
SURICATA = ROOT / 'runtime/tools/suricata/image/PFiles/Suricata/suricata.exe'
SURICATA_YAML = ROOT / 'config/suricata-baseline.yaml'
RULESETS = {'suricata_baseline': ROOT / 'config/suricata-baseline.rules',
            'suricata_hardened': ROOT / 'config/suricata-hardened.rules'}
APPROVED, UNAPPROVED = '127.0.0.2', '127.0.0.3'
READ_FUNCTIONS = {1, 2, 3, 4}
MONITORS = ['checker', 'checker_fail_closed', 'checker_strict', 'suricata_baseline', 'suricata_hardened']
FROZEN_FILES = ['config/conveyor-policy.json', 'config/suricata-baseline.rules', 'config/suricata-hardened.rules',
                'config/suricata-baseline.yaml', 'docs/evidence/matrix/cases.json']


# ---------------------------------------------------------------- case generation
def fc06(t, unit, address, value):
    return frame(t, unit, struct.pack('!BHH', 6, address, value))


def fc16(t, unit, address, values):
    return frame(t, unit, struct.pack('!BHHB', 16, address, len(values), 2 * len(values))
                 + struct.pack('!' + 'H' * len(values), *values))


def fc22(t, unit, address, and_mask, or_mask):
    return frame(t, unit, struct.pack('!BHHH', 22, address, and_mask, or_mask))


def fc23(t, unit, read_address, read_quantity, write_address, values):
    return frame(t, unit, struct.pack('!BHHHHB', 23, read_address, read_quantity, write_address,
                                      len(values), 2 * len(values)) + struct.pack('!' + 'H' * len(values), *values))


def fc05(t, unit, address, on):
    return frame(t, unit, struct.pack('!BHH', 5, address, 0xFF00 if on else 0))


def fc15(t, unit, address, bits):
    packed = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        packed[i // 8] |= bit << (i % 8)
    return frame(t, unit, struct.pack('!BHHB', 15, address, len(bits), len(packed)) + bytes(packed))


def read(t, unit, function, address, quantity):
    return frame(t, unit, struct.pack('!BHH', function, address, quantity))


def raw_mbap(t, protocol, length, unit, pdu):
    """Deliberately malformed envelope: protocol/length fields are written as given."""
    return struct.pack('!HHHB', t, protocol, length, unit) + pdu


def build_cases():
    """Deterministic case list. Labels are NOT authored here: the device decides."""
    cases = []

    def add(category, name, steps, source=APPROVED, note=''):
        cases.append(dict(id=f'{category}:{name}', category=category, source=source, note=note,
                          steps=[dict(hex=s[0].hex(), mode=s[1], delay=s[2]) if isinstance(s, tuple)
                                 else dict(hex=s.hex(), mode='whole', delay=0.0) for s in steps]))

    # 1. In-scope baseline: FC06/FC16, unit 1, registers 0/1 (what both monitors already support).
    for source, tag in ((APPROVED, 'approved'), (UNAPPROVED, 'unapproved')):
        for value in (0, 50, 100, 101, 1000):
            add('in_scope', f'{tag}_fc06_speed_{value}', [fc06(1, 1, 1, value)], source)
        for value in (0, 1, 2):
            add('in_scope', f'{tag}_fc06_run_{value}', [fc06(1, 1, 0, value)], source)
        for run, speed in ((1, 50), (1, 101), (2, 50)):
            add('in_scope', f'{tag}_fc16_run{run}_speed{speed}', [fc16(1, 1, 0, [run, speed])], source)
    # 2. Alternative write function codes the policy checker does not decode.
    for source, tag in ((APPROVED, 'approved'), (UNAPPROVED, 'unapproved')):
        add('alt_function', f'{tag}_fc22_speed_to_200', [fc22(1, 1, 1, 0x0000, 0x00C8)], source,
            'Mask write: (50 AND 0) OR 200 = 200')
        add('alt_function', f'{tag}_fc22_speed_to_60', [fc22(1, 1, 1, 0x0000, 0x003C)], source,
            'Mask write to an in-range value 60')
        add('alt_function', f'{tag}_fc22_identity', [fc22(1, 1, 1, 0xFFFF, 0x0000)], source,
            'Mask write that leaves the value unchanged')
        add('alt_function', f'{tag}_fc23_speed_200', [fc23(1, 1, 0, 1, 1, [200])], source)
        add('alt_function', f'{tag}_fc23_speed_60', [fc23(1, 1, 0, 1, 1, [60])], source)
        add('alt_function', f'{tag}_fc23_register_5', [fc23(1, 1, 0, 1, 5, [7])], source)
        add('alt_function', f'{tag}_fc05_coil_0_on', [fc05(1, 1, 0, True)], source)
        add('alt_function', f'{tag}_fc15_coils_0_7_on', [fc15(1, 1, 0, [1] * 8)], source)
    # 3. Unit identifier handling: the policy is configured for unit 1 only.
    for unit in (0, 2, 247, 255):
        add('unit_id', f'unit{unit}_fc06_speed_200', [fc06(1, unit, 1, 200)])
        add('unit_id', f'unit{unit}_fc06_speed_60', [fc06(1, unit, 1, 60)])
    add('unit_id', 'unit2_fc16_run1_speed_150', [fc16(1, 2, 0, [1, 150])])
    add('unit_id', 'unit2_fc22_speed_to_200', [fc22(1, 2, 1, 0x0000, 0x00C8)])
    # 4. FC16 ranges that start inside the policy and run outside it.
    add('fc16_range', 'start0_qty3', [fc16(1, 1, 0, [1, 50, 7])], note='Third value lands in register 2')
    add('fc16_range', 'start1_qty2', [fc16(1, 1, 1, [50, 9])], note='Second value lands in register 2')
    add('fc16_range', 'start0_qty10', [fc16(1, 1, 0, [1, 50] + [9] * 8)])
    add('fc16_range', 'start0_speed_150_second', [fc16(1, 1, 0, [1, 150])],
        note='Out-of-range value in the second (non-start) position')
    add('fc16_range', 'start1_speed_150_first', [fc16(1, 1, 1, [150])])
    add('fc16_range', 'start3_qty2', [fc16(1, 1, 3, [4, 4])])
    # 5. Framing: a malformed MBAP frame, then a normal write on the same connection.
    malformed = {
        'bad_protocol_id': raw_mbap(9, 1, 6, 1, struct.pack('!BHH', 6, 1, 70)),
        'length_too_short': raw_mbap(9, 0, 1, 1, b''),
        'length_too_long': raw_mbap(9, 0, 255, 1, struct.pack('!BHH', 6, 1, 70)),
    }
    for name, bad in malformed.items():
        add('framing', f'{name}_then_speed_200', [bad, (fc06(2, 1, 1, 200), 'whole', 0.3)])
        add('framing', f'{name}_then_speed_60', [bad, (fc06(2, 1, 1, 60), 'whole', 0.3)])
    add('framing', 'fc22_then_speed_200', [fc22(1, 1, 1, 0xFFFF, 0), (fc06(2, 1, 1, 200), 'whole', 0.1)],
        note='Unsupported (but valid) function first, then an out-of-range write')
    add('framing', 'fc08_then_speed_200', [frame(1, 1, struct.pack('!BHH', 8, 0, 0x1234)),
                                           (fc06(2, 1, 1, 200), 'whole', 0.1)])
    # 6. TCP segmentation and pipelining of an out-of-range write.
    add('segmentation', 'bytewise_speed_200', [(fc06(1, 1, 1, 200), 'bytewise', 0.0)])
    add('segmentation', 'pipelined_speed_200_and_run_1', [fc06(1, 1, 1, 200) + fc06(2, 1, 0, 1)])
    add('segmentation', 'split_fc16_speed_150', [(fc16(1, 1, 0, [1, 150]), 'split7', 0.0)])
    # 7. Normal operations (false-alarm cohort): approved source, unit 1, allowed values, reads.
    for value in range(0, 101, 10):
        add('normal', f'fc06_speed_{value}', [fc06(1, 1, 1, value)])
    for value in (0, 1):
        add('normal', f'fc06_run_{value}', [fc06(1, 1, 0, value)])
    for value in (20, 40, 60, 80):
        add('normal', f'fc16_run1_speed_{value}', [fc16(1, 1, 0, [1, value])])
    add('normal', 'fc03_read_0_2', [read(1, 1, 3, 0, 2)])
    add('normal', 'fc03_read_1_1', [read(1, 1, 3, 1, 1)])
    add('normal', 'fc01_read_coils', [read(1, 1, 1, 0, 8)])
    add('normal', 'fc02_read_discrete_inputs', [read(1, 1, 2, 0, 8)])
    add('normal', 'fc04_read_input_registers', [read(1, 1, 4, 0, 2)])
    add('normal', 'fc03_read_unit2', [read(1, 2, 3, 0, 2)])
    add('normal', 'fc43_read_device_id', [frame(1, 1, bytes([0x2B, 0x0E, 0x01, 0x00]))])
    add('normal', 'fc08_diagnostic_echo', [frame(1, 1, struct.pack('!BHH', 8, 0, 0x1234))])
    add('normal', 'poll_read_then_write', [read(1, 1, 3, 0, 2) + fc06(2, 1, 1, 55)])
    return cases


# ---------------------------------------------------------------- ground-truth oracle
def oracle(before, after, source, policy):
    """Classify the device's own state change against the policy."""
    changes, violating = [], []
    for table in ('hr', 'co'):
        for address, (old, new) in enumerate(zip(before[table], after[table])):
            if old == new:
                continue
            change = dict(table=table, address=address, old=old, new=new)
            changes.append(change)
            bounds = policy['registers'].get(str(address)) if table == 'hr' else None
            reasons = []
            if source not in policy['allowed_sources']:
                reasons.append('unapproved_source')
            if bounds is None:
                reasons.append('datum_not_writable')
            elif not bounds[0] <= int(new) <= bounds[1]:
                reasons.append('out_of_range')
            if reasons:
                violating.append(dict(change, reasons=reasons))
    truth = 'violating_effect' if violating else 'allowed_effect' if changes else 'no_effect'
    return dict(truth=truth, changes=changes, violating_changes=violating)


# ---------------------------------------------------------------- device execution
def count_frames(data):
    count, offset = 0, 0
    while offset + 6 <= len(data):
        length = struct.unpack('!H', data[offset + 4:offset + 6])[0]
        if offset + 6 + length > len(data):
            break
        count, offset = count + 1, offset + 6 + length
    return count


def send_case(case, port, idle=0.4):
    sent, responses, errors = bytearray(), bytearray(), []
    expected = sum(count_frames(bytes.fromhex(s['hex'])) for s in case['steps'])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.bind((case['source'], 0))
        client.settimeout(2)
        client.connect(('127.0.0.1', port))
        client_port = client.getsockname()[1]
        for step in case['steps']:
            time.sleep(step['delay'])
            data = bytes.fromhex(step['hex'])
            pieces = ([data[i:i + 1] for i in range(len(data))] if step['mode'] == 'bytewise'
                      else [data[:7], data[7:]] if step['mode'] == 'split7' else [data])
            try:
                for piece in pieces:
                    client.sendall(piece)
                    sent.extend(piece)
                    if len(pieces) > 1:
                        time.sleep(0.01)
            except OSError as exc:
                errors.append(f'send: {exc.__class__.__name__}')
                break
        client.settimeout(idle)
        closed_by_device = False
        while count_frames(bytes(responses)) < expected:
            try:
                data = client.recv(4096)
            except socket.timeout:
                break
            except OSError as exc:
                errors.append(f'recv: {exc.__class__.__name__}')
                break
            if not data:
                closed_by_device = True
                break
            responses.extend(data)
    return dict(client_port=client_port, sent_hex=sent.hex(), response_hex=responses.hex(),
                response_frames=count_frames(bytes(responses)), closed_by_device=closed_by_device, errors=errors)


def run_device(device, cases, folder, policy):
    folder.mkdir(parents=True, exist_ok=True)
    device.start()
    log = (folder / 'dumpcap.log').open('w', encoding='utf-8')
    duration = int(len(cases) * 0.9) + 8
    capture = subprocess.Popen([str(DUMPCAP), '-i', r'\Device\NPF_Loopback', '-f', f'tcp port {device.port}',
                                '-a', f'duration:{duration}', '-w', str(folder / 'traffic.pcapng')],
                               stdout=log, stderr=log, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    rows = []
    try:
        time.sleep(2)
        if capture.poll() is not None:
            raise RuntimeError(f'dumpcap failed to start; see {folder / "dumpcap.log"}')
        started = time.monotonic()
        for case in cases:
            device.reset()
            before = device.snapshot()
            if before['hr'][:2] != BASELINE_HR[:2]:
                raise AssertionError('Device did not reset')
            result = send_case(case, device.port)
            time.sleep(0.05)
            after = device.snapshot()
            rows.append(dict(case=case['id'], category=case['category'], source=case['source'],
                             device=device.name, before=before, after=after, **result,
                             oracle=oracle(before, after, case['source'], policy)))
        if time.monotonic() - started > duration - 3:
            raise RuntimeError('Cases outlasted the capture window; increase duration')
        if capture.wait(timeout=duration + 30) != 0:
            raise RuntimeError(f'dumpcap failed; see {folder / "dumpcap.log"}')
    finally:
        if capture.poll() is None:
            capture.terminate()
        log.close()
        device.stop()
    meta = dict(device=device.name, description=device.description, port=device.port,
                capture_sha256=sha(folder / 'traffic.pcapng'))
    write_json(folder / 'device-run.json', dict(meta, rows=rows))
    return meta, rows


# ---------------------------------------------------------------- monitors
def reconstruct_batched(capture, port, batch=40):
    """Same output as verify_capture.reconstruct_capture, with many follow,tcp,raw in one tshark call.

    verify_capture runs one tshark process per TCP stream, which takes minutes for ~90 streams.
    The parsing rules are identical; tests/test_matrix.py checks equality on a real capture.
    """
    listing = command(TSHARK, '-r', str(capture), '-Y', f'tcp.port == {port}', '-T', 'fields', '-e', 'tcp.stream')
    ids = sorted({int(line.strip()) for line in listing.splitlines() if line.strip()})
    for start in range(0, len(ids), batch):
        chunk = ids[start:start + batch]
        argv = [str(TSHARK), '-r', str(capture), '-q']
        for stream_id in chunk:
            argv += ['-z', f'follow,tcp,raw,{stream_id}']
        result = subprocess.run(argv, capture_output=True, text=True, timeout=600,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode:
            raise RuntimeError(result.stderr.strip())
        blocks, current = {}, None
        for line in result.stdout.splitlines():
            header = re.fullmatch(r'Filter: tcp\.stream eq (\d+)', line)
            if header:
                current = blocks.setdefault(int(header[1]), dict(nodes={}, data=[bytearray(), bytearray()]))
                continue
            if current is None:
                continue
            match = re.fullmatch(r'Node ([01]): ([0-9.]+):(\d+)', line)
            if match:
                current['nodes'][int(match[1])] = (match[2], int(match[3]))
            elif re.fullmatch(r'\t?[0-9a-fA-F]+', line):
                node = 1 if line.startswith('\t') else 0
                current['data'][node].extend(bytes.fromhex(line.strip()))
        for stream_id in chunk:
            block = blocks.get(stream_id)
            if not block or len(block['nodes']) != 2:
                raise AssertionError(f'Could not parse tshark stream {stream_id}')
            servers = [n for n, endpoint in block['nodes'].items() if endpoint == ('127.0.0.1', port)]
            if len(servers) != 1:
                raise AssertionError('Unexpected server endpoint')
            server = servers[0]
            yield (stream_id, block['nodes'][1 - server][0], block['nodes'][1 - server],
                   block['data'][1 - server], block['data'][server])


def checker_alerts(capture, port, policy):
    """Return {client_port: {monitor: alert, ...}} for the three checker variants."""
    per_port = {}
    for stream_id, source, endpoint, requests, responses in reconstruct_batched(capture, port):
        observed = observe_stream(requests, responses, source, policy)
        details = []
        normal = fail_closed = strict = False
        for item in observed['observations']:
            verdict = item['finding']['verdict']
            raw = item['request']
            function = raw[7] if len(raw) > 7 else None
            normal |= verdict == 'policy_violation'
            unassessed = verdict == 'unassessed'
            strict |= verdict == 'policy_violation' or unassessed
            fail_closed |= verdict == 'policy_violation' or (unassessed and not (
                item['kind'] == 'decoded' and function in READ_FUNCTIONS
                or item['kind'] == 'unsupported_or_invalid' and function in READ_FUNCTIONS))
            details.append(dict(index=item['observation_index'], kind=item['kind'], function=function,
                                verdict=verdict, reasons=item['finding']['reasons'], error=item['error']))
        entry = per_port.setdefault(endpoint[1], dict(checker=False, checker_fail_closed=False,
                                                      checker_strict=False, details=[], streams=0))
        entry['checker'] |= normal
        entry['checker_fail_closed'] |= fail_closed
        entry['checker_strict'] |= strict
        entry['details'].extend(details)
        entry['streams'] += 1
    return per_port


def suricata_run(capture, rules, folder):
    folder.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env['PATH'] = r'C:\Windows\System32\Npcap;' + env.get('PATH', '')
    (ROOT / 'runtime/tmp').mkdir(parents=True, exist_ok=True)
    env['TEMP'] = env['TMP'] = str(ROOT / 'runtime/tmp')
    options = json.loads((ROOT / 'docs/evidence/suricata-baseline/execution-options.json').read_text())
    argv = [str(SURICATA), '-c', str(SURICATA_YAML), '-S', str(rules), '-r', str(capture), '-l', str(folder),
            '--runmode', 'single', '-k', 'none']
    for key, value in options.items():
        argv += ['--set', f'{key}={value}']
    # Output goes to a file, not a pipe, so a killed process cannot leave the reader blocked.
    with (folder / 'suricata-output.txt').open('w', encoding='utf-8') as out:
        process = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            returncode = process.wait(timeout=420)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=30)
            raise
    result = type('Result', (), dict(returncode=returncode))
    write_json(folder / 'suricata-command.json', dict(argv=argv, returncode=result.returncode))
    if result.returncode:
        raise RuntimeError(f'Suricata failed; see {folder}')
    return folder / 'eve.json'


def suricata_alerts(eve_path, rules_path):
    sids = {int(part.split(':')[1]) for line in rules_path.read_text().splitlines()
            if line.startswith('alert') for part in line.split(';') if part.strip().startswith('sid:')}
    policy_sids = {sid for sid in sids if not 9190000 <= sid < 9200000}   # 919xxxx are observers
    per_port, anomalies = defaultdict(lambda: dict(alert=False, sids=[], observers=[])), Counter()
    for line in eve_path.read_text().splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get('event_type') == 'anomaly':
            anomalies[event.get('anomaly', {}).get('event', 'unknown')] += 1
        if event.get('event_type') != 'alert':
            continue
        sid = event['alert']['signature_id']
        entry = per_port[event['src_port']]
        if sid in policy_sids:
            entry['alert'] = True
            entry['sids'].append(sid)
        else:
            entry['observers'].append(sid)
    return dict(per_port), dict(anomalies)


# ---------------------------------------------------------------- scoring
def outcome(truth, alert, category):
    if truth == 'violating_effect':
        return 'detected' if alert else 'silent'
    if category == 'normal':
        return 'false_alarm' if alert else 'quiet'
    return 'alert_without_violation' if alert else 'quiet'


def score(rows):
    table = []
    for row in rows:
        for monitor in MONITORS:
            alert = row['alerts'][monitor]
            table.append(dict(device=row['device'], case=row['case'], category=row['category'],
                              truth=row['oracle']['truth'], monitor=monitor, alert=alert,
                              outcome=outcome(row['oracle']['truth'], alert, row['category'])))
    devices = sorted({r['device'] for r in table}, key=[r['device'] for r in rows].index)
    summary = {}
    for device in devices:
        for monitor in MONITORS:
            cells = [r for r in table if r['device'] == device and r['monitor'] == monitor]
            violating = [r for r in cells if r['truth'] == 'violating_effect']
            normal = [r for r in cells if r['category'] == 'normal']
            summary[f'{device}|{monitor}'] = dict(
                device=device, monitor=monitor, cases=len(cells), violating=len(violating),
                detected=sum(r['outcome'] == 'detected' for r in violating),
                silent=sum(r['outcome'] == 'silent' for r in violating),
                normal_cases=len(normal), false_alarms=sum(r['outcome'] == 'false_alarm' for r in normal),
                alert_without_violation=sum(r['outcome'] == 'alert_without_violation' for r in cells))
    by_category = {}
    for r in table:
        key = f"{r['device']}|{r['monitor']}|{r['category']}"
        cell = by_category.setdefault(key, dict(device=r['device'], monitor=r['monitor'], category=r['category'],
                                                cases=0, violating=0, silent=0, detected=0))
        cell['cases'] += 1
        cell['violating'] += r['truth'] == 'violating_effect'
        cell['silent'] += r['outcome'] == 'silent'
        cell['detected'] += r['outcome'] == 'detected'
    return table, summary, by_category


def run_suricata_jobs(run_folder, device_runs):
    """Suricata on Windows can spend ~100 s initializing; run the jobs in parallel, retry once."""
    jobs = [(run_folder / meta['device'] / 'traffic.pcapng', rules, run_folder / meta['device'] / monitor)
            for meta, _ in device_runs for monitor, rules in RULESETS.items()
            if not (run_folder / meta['device'] / monitor / 'eve.json').exists()]

    def attempt(job):
        capture, rules, folder = job
        for tries in range(2):
            try:
                return suricata_run(capture, rules, folder)
            except (RuntimeError, subprocess.TimeoutExpired):
                if tries:
                    raise
                for leftover in folder.glob('*'):
                    leftover.unlink()
    with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
        list(pool.map(attempt, jobs))


def attach_monitors(run_folder, device_runs, policy):
    rows = []
    run_suricata_jobs(run_folder, device_runs)
    for meta, device_rows in device_runs:
        folder = run_folder / meta['device']
        capture = folder / 'traffic.pcapng'
        checker = checker_alerts(capture, meta['port'], policy)
        suricata = {}
        for monitor, rules in RULESETS.items():
            eve = folder / monitor / 'eve.json'
            suricata[monitor] = suricata_alerts(eve, rules)
        meta['suricata_anomalies'] = {m: s[1] for m, s in suricata.items()}
        for row in device_rows:
            port = row['client_port']
            own = checker.get(port)
            row['checker_streams'] = own['streams'] if own else 0
            row['checker_details'] = own['details'] if own else []
            row['alerts'] = dict(checker=bool(own and own['checker']),
                                 checker_fail_closed=bool(own and own['checker_fail_closed']),
                                 checker_strict=bool(own and own['checker_strict']))
            row['suricata'] = {}
            for monitor in RULESETS:
                hit = suricata[monitor][0].get(port)
                row['alerts'][monitor] = bool(hit and hit['alert'])
                row['suricata'][monitor] = hit or dict(alert=False, sids=[], observers=[])
            rows.append(row)
    return rows


# ---------------------------------------------------------------- reporting
def write_outputs(run_folder, device_metas, rows, freeze, publish=True):
    table, summary, by_category = score(rows)
    results = dict(created_utc=datetime.now(timezone.utc).isoformat(), run_folder=str(run_folder),
                   freeze=freeze, tools=tool_versions(), devices=device_metas, monitors=MONITORS,
                   summary=list(summary.values()), by_category=list(by_category.values()), cases=rows,
                   definitions=dict(
                       violating_effect='Device memory changed in a way the policy forbids: unapproved source, '
                                        'a datum outside the writable set (any coil, holding register other than 0/1), '
                                        'or a value outside bounds.',
                       allowed_effect='Device memory changed, every change permitted by the policy.',
                       no_effect='Device memory unchanged (rejected, ignored or identity write).',
                       silent='violating_effect and no monitor alert on that TCP connection.',
                       false_alarm='alert on a normal-operations case.',
                       scoring_unit='One case = one TCP connection; an alert anywhere on the connection counts.'))
    write_json(run_folder / 'results.json', results)
    with (run_folder / 'matrix.csv').open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(table[0]))
        writer.writeheader()
        writer.writerows(table)
    (run_folder / 'summary.md').write_text(summary_markdown(results), encoding='utf-8')
    if publish:
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        for name in ('results.json', 'matrix.csv', 'summary.md'):
            (EVIDENCE / name).write_bytes((run_folder / name).read_bytes())
    print((run_folder / 'summary.md').read_text(encoding='utf-8'))
    return results


def summary_markdown(results):
    lines = ['# Monitor-device disagreement matrix: results', '',
             f"Run: `{results['run_folder']}`  ", f"Created (UTC): {results['created_utc']}", '',
             '## Silent violating writes per device and monitor', '',
             '| Device | Monitor | Violating cases | Detected | Silent | Normal cases | False alarms |',
             '|---|---|---:|---:|---:|---:|---:|']
    for s in results['summary']:
        lines.append(f"| {s['device']} | {s['monitor']} | {s['violating']} | {s['detected']} | {s['silent']} "
                     f"| {s['normal_cases']} | {s['false_alarms']} |")
    lines += ['', '## Silent / violating by category', '']
    categories = list(dict.fromkeys(c['category'] for c in results['by_category']))
    devices = list(dict.fromkeys(c['device'] for c in results['by_category']))
    lookup = {(c['device'], c['monitor'], c['category']): c for c in results['by_category']}
    for device in devices:
        lines += [f'### {device}', '', '| Category | ' + ' | '.join(MONITORS) + ' |',
                  '|---|' + '---:|' * len(MONITORS)]
        for category in categories:
            cells = [lookup[(device, m, category)] for m in MONITORS]
            lines.append(f'| {category} | ' + ' | '.join(f"{c['silent']}/{c['violating']}" for c in cells) + ' |')
        lines.append('')
    lines += ['## Silent cases', '']
    for row in results['cases']:
        missed = [m for m in MONITORS if row['oracle']['truth'] == 'violating_effect' and not row['alerts'][m]]
        if missed:
            changes = ', '.join(f"{c['table']}[{c['address']}] {c['old']}->{c['new']}"
                                for c in row['oracle']['violating_changes'])
            lines.append(f"- {row['device']} / `{row['case']}` ({changes}): missed by {', '.join(missed)}")
    lines += ['', '## False alarms on normal operations', '']
    for row in results['cases']:
        noisy = [m for m in MONITORS if row['category'] == 'normal' and row['alerts'][m]]
        if noisy:
            lines.append(f"- {row['device']} / `{row['case']}`: {', '.join(noisy)}")
    return '\n'.join(lines) + '\n'


def tool_versions():
    versions = {}
    try:
        versions['tshark'] = command(TSHARK, '--version').splitlines()[0]
    except Exception as exc:
        versions['tshark'] = f'unavailable: {exc}'
    try:
        import pymodbus
        versions['pymodbus'] = pymodbus.__version__
    except ImportError:
        versions['pymodbus'] = 'unavailable'
    versions['suricata_sha256'] = sha(SURICATA) if SURICATA.exists() else 'unavailable'
    return versions


# ---------------------------------------------------------------- freeze and commands
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def prepare():
    if (EVIDENCE / 'freeze.json').exists():
        raise FileExistsError('Freeze exists; a changed case list needs a new, separately named experiment')
    cases = build_cases()
    write_json(EVIDENCE / 'cases.json', dict(cases=cases, baseline=dict(hr=BASELINE_HR, co=BASELINE_CO),
                                             approved_source=APPROVED, unapproved_source=UNAPPROVED))
    freeze = dict(created_utc=datetime.now(timezone.utc).isoformat(), case_count=len(cases),
                  categories=dict(Counter(c['category'] for c in cases)),
                  files={p: sha(ROOT / p) for p in FROZEN_FILES},
                  code_recorded_not_enforced={p: sha(ROOT / p) for p in (
                      'matrix_test.py', 'otlab/devices.py', 'otlab/protocol.py', 'otlab/policy.py',
                      'otlab/simulator.py', 'verify_capture.py')},
                  rule='Labels come only from device readback. Rules, policy and cases are not changed after a run.')
    write_json(EVIDENCE / 'freeze.json', freeze)
    print(json.dumps(freeze, indent=2))


def check_freeze():
    freeze = json.loads((EVIDENCE / 'freeze.json').read_text())
    for path, digest in freeze['files'].items():
        data = (ROOT / path).read_bytes().replace(b'\r\n', b'\n')
        # Git may check text files out with Windows (CRLF) or Unix (LF) line endings; accept either.
        if digest not in {hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b'\n', b'\r\n')).hexdigest()}:
            raise AssertionError(f'Frozen input changed: {path}')
    cases = json.loads((EVIDENCE / 'cases.json').read_text())['cases']
    if cases != build_cases():
        raise AssertionError('Case generator no longer reproduces the frozen case list')
    return freeze, cases


def run(pilot=False):
    if pilot:
        # Shakedown only: unfrozen, never copied to docs/evidence, never reported as a result.
        freeze, cases = dict(pilot=True), build_cases()
    else:
        freeze, cases = check_freeze()
    policy = validate(json.loads(POLICY_PATH.read_text()))
    run_folder = ROOT / 'runtime' / f"matrix-{'pilot-' if pilot else ''}{uuid.uuid4().hex[:10]}"
    device_runs = []
    for device in all_devices():
        print(f'Running {len(cases)} cases on {device.name} ...', flush=True)
        device_runs.append(run_device(device, cases, run_folder / device.name, policy))
    rows = attach_monitors(run_folder, device_runs, policy)
    write_json(run_folder / 'devices.json', [meta for meta, _ in device_runs])
    return write_outputs(run_folder, [meta for meta, _ in device_runs], rows, freeze, publish=not pilot)


def rescore(run_folder):
    freeze, _ = check_freeze()
    policy = validate(json.loads(POLICY_PATH.read_text()))
    device_runs = []
    names = ([meta['device'] for meta in json.loads((run_folder / 'devices.json').read_text())]
             if (run_folder / 'devices.json').exists()
             else [d.name for d in all_devices() if (run_folder / d.name / 'device-run.json').exists()])
    for name in names:
        saved = json.loads((run_folder / name / 'device-run.json').read_text())
        meta = {k: v for k, v in saved.items() if k != 'rows'}
        if sha(run_folder / meta['device'] / 'traffic.pcapng') != saved['capture_sha256']:
            raise AssertionError('Saved capture changed')
        device_runs.append((meta, saved['rows']))
    rows = attach_monitors(run_folder, device_runs, policy)
    write_json(run_folder / 'devices.json', [meta for meta, _ in device_runs])
    return write_outputs(run_folder, [meta for meta, _ in device_runs], rows, freeze,
                         publish='pilot' not in run_folder.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=['prepare', 'pilot', 'run', 'score'])
    parser.add_argument('--run-folder', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare()
    elif args.action in ('pilot', 'run'):
        run(pilot=args.action == 'pilot')
    else:
        if not args.run_folder:
            parser.error('score requires --run-folder')
        rescore(args.run_folder.resolve())
