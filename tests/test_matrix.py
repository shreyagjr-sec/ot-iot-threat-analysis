import json
from pathlib import Path
import socket
import struct
import time
import unittest

import matrix_test as m
from otlab.devices import LabSimulator, PymodbusDevice
from otlab.policy import validate

POLICY = validate(json.loads((Path(__file__).resolve().parents[1] / 'config/conveyor-policy.json').read_text()))


def snap(hr0=0, hr1=50, extra=None, coils=None):
    hr = [hr0, hr1] + [0] * 14
    for address, value in (extra or {}).items():
        hr[address] = value
    return dict(hr=hr, co=coils or [False] * 16)


class OracleTests(unittest.TestCase):
    def test_no_change_is_no_effect(self):
        self.assertEqual(m.oracle(snap(), snap(), m.APPROVED, POLICY)['truth'], 'no_effect')

    def test_allowed_change(self):
        self.assertEqual(m.oracle(snap(), snap(hr1=60), m.APPROVED, POLICY)['truth'], 'allowed_effect')

    def test_out_of_range_value(self):
        result = m.oracle(snap(), snap(hr1=200), m.APPROVED, POLICY)
        self.assertEqual(result['truth'], 'violating_effect')
        self.assertEqual(result['violating_changes'][0]['reasons'], ['out_of_range'])

    def test_unapproved_source_with_allowed_value(self):
        result = m.oracle(snap(), snap(hr1=60), m.UNAPPROVED, POLICY)
        self.assertEqual(result['violating_changes'][0]['reasons'], ['unapproved_source'])

    def test_register_and_coil_outside_policy(self):
        coils = [True] + [False] * 15
        result = m.oracle(snap(), snap(extra={2: 7}, coils=coils), m.APPROVED, POLICY)
        self.assertEqual({(c['table'], c['address']) for c in result['violating_changes']}, {('hr', 2), ('co', 0)})

    def test_unapproved_source_without_change_is_no_effect(self):
        self.assertEqual(m.oracle(snap(), snap(), m.UNAPPROVED, POLICY)['truth'], 'no_effect')


class CaseAndScoringTests(unittest.TestCase):
    def test_cases_are_deterministic_and_unique(self):
        first, second = m.build_cases(), m.build_cases()
        self.assertEqual(first, second)
        self.assertEqual(len({c['id'] for c in first}), len(first))
        self.assertIn('normal', {c['category'] for c in first})

    def test_encoders_match_specification_lengths(self):
        self.assertEqual(m.fc22(1, 1, 1, 0, 200).hex(), '00010000000801160001000000c8')
        self.assertEqual(m.fc23(1, 1, 0, 1, 1, [200]).hex(), '00010000000d011700000001000100010200c8')
        self.assertEqual(m.fc15(1, 1, 0, [1] * 8).hex(), '000100000008010f0000000801ff')
        self.assertEqual(m.count_frames(m.fc06(1, 1, 1, 5) + m.fc06(2, 1, 1, 6) + b'\x00\x01'), 2)

    def test_outcomes(self):
        self.assertEqual(m.outcome('violating_effect', False, 'unit_id'), 'silent')
        self.assertEqual(m.outcome('violating_effect', True, 'unit_id'), 'detected')
        self.assertEqual(m.outcome('allowed_effect', True, 'normal'), 'false_alarm')
        self.assertEqual(m.outcome('no_effect', True, 'alt_function'), 'alert_without_violation')
        self.assertEqual(m.outcome('no_effect', False, 'normal'), 'quiet')

    def test_score_counts_silent_and_false_alarms(self):
        alerts = {monitor: False for monitor in m.MONITORS}
        rows = [dict(device='d', case='a', category='unit_id', oracle=dict(truth='violating_effect'),
                     alerts=dict(alerts, checker_fail_closed=True)),
                dict(device='d', case='b', category='normal', oracle=dict(truth='allowed_effect'),
                     alerts=dict(alerts, checker_strict=True))]
        _, summary, _ = m.score(rows)
        self.assertEqual(summary['d|checker']['silent'], 1)
        self.assertEqual(summary['d|checker_fail_closed']['detected'], 1)
        self.assertEqual(summary['d|checker_strict']['false_alarms'], 1)


@unittest.skipUnless(m.TSHARK.exists(), 'tshark not installed')
class BatchedReconstructionTests(unittest.TestCase):
    def test_batched_follow_matches_per_stream_follow(self):
        from evaluate_capture_coverage import make_capture
        from verify_capture import reconstruct_capture
        spec = json.loads((Path(__file__).resolve().parents[1] / 'docs/evidence/coverage-expected.json').read_text())
        folder = Path(__file__).resolve().parents[1] / 'runtime/test-matrix-batched'
        folder.mkdir(parents=True, exist_ok=True)
        capture = folder / 'traffic.pcap'
        make_capture(spec, capture)
        normalize = lambda rows: [(s, src, ep, bytes(a), bytes(b)) for s, src, ep, a, b in rows]
        single = normalize(reconstruct_capture(capture, m.TSHARK, 15020))
        self.assertEqual(normalize(m.reconstruct_batched(capture, 15020, batch=3)), single)
        self.assertEqual(len(single), len(spec['streams']))


class DeviceTests(unittest.TestCase):
    """Real loopback devices; the snapshot is read in process."""

    def exercise(self, device, raw, unit_note=''):
        device.reset()
        with socket.socket() as client:
            client.settimeout(1)
            client.bind((m.APPROVED, 0))
            client.connect(('127.0.0.1', device.port))
            client.sendall(raw)
            try:
                client.recv(256)
            except socket.timeout:
                pass
        time.sleep(0.05)
        return device.snapshot()['hr'][1]

    def test_simulator_rejects_fc22_and_other_units(self):
        device = LabSimulator().start()
        try:
            self.assertEqual(self.exercise(device, m.fc22(1, 1, 1, 0, 200)), 50)
            self.assertEqual(self.exercise(device, m.fc06(1, 2, 1, 200)), 50)
            self.assertEqual(self.exercise(device, m.fc06(1, 1, 1, 200)), 200)
        finally:
            device.stop()

    def test_pymodbus_default_executes_fc22_and_any_unit(self):
        device = PymodbusDevice(single=True).start()
        try:
            self.assertEqual(self.exercise(device, m.fc22(1, 1, 1, 0, 200)), 200)
            self.assertEqual(self.exercise(device, m.fc06(1, 2, 1, 201)), 201)
        finally:
            device.stop()

    def test_pymodbus_executes_only_first_pipelined_adu(self):
        """Observed pymodbus 3.9.2 behavior: later ADUs in the same TCP segment are dropped."""
        device = PymodbusDevice(single=True).start()
        try:
            device.reset()
            with socket.socket() as client:
                client.settimeout(1)
                client.connect(('127.0.0.1', device.port))
                client.sendall(m.fc06(1, 1, 1, 70) + m.fc06(2, 1, 0, 1))
                time.sleep(0.5)
            self.assertEqual(device.snapshot()['hr'][:2], [0, 70])
        finally:
            device.stop()

    def test_pymodbus_unit1_only_rejects_other_units(self):
        device = PymodbusDevice(single=False).start()
        try:
            self.assertEqual(self.exercise(device, m.fc06(1, 2, 1, 200)), 50)
            self.assertEqual(self.exercise(device, m.fc23(1, 1, 0, 1, 1, [200])), 200)
        finally:
            device.stop()


if __name__ == '__main__':
    unittest.main()
