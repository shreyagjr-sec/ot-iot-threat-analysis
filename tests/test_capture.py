import unittest
import json
from pathlib import Path
import tempfile
from unittest.mock import patch
from otlab.persistent_demo import run
from verify_capture import verify
from verify_capture import correlate, split_frames


class CaptureTests(unittest.TestCase):
    REQUESTS = [bytes.fromhex(raw) for raw in (
        '000100000006010600010032', '000200000006010600010065',
        '00030000000601060001003c')]

    def test_multiple_frames_and_out_of_order_responses(self):
        frames, errors = split_frames(b''.join(self.REQUESTS))
        self.assertEqual(frames, self.REQUESTS)
        self.assertEqual(errors, [])
        result = correlate(frames, frames[::-1])
        self.assertEqual([t['status'] for t in result['transactions']], ['acknowledged'] * 3)
        self.assertEqual(result['orphans'], [])

    def test_missing_response_does_not_shift_pairing(self):
        result = correlate(self.REQUESTS, [self.REQUESTS[0], self.REQUESTS[2]])
        self.assertEqual([t['status'] for t in result['transactions']],
                         ['acknowledged', 'missing_response', 'acknowledged'])

    def test_duplicate_and_reused_keys_are_ambiguous(self):
        for requests, responses in ((self.REQUESTS[:1], self.REQUESTS[:1] * 2),
                                    (self.REQUESTS[:1] * 2, self.REQUESTS[:1])):
            result = correlate(requests, responses)
            self.assertTrue(all(t['status'] == 'ambiguous_response' and t['response'] is None
                                for t in result['transactions']))

    def test_exception_invalid_and_orphan_responses(self):
        exception = bytes.fromhex('000100000003018602')
        invalid = bytes.fromhex('000200000006010600010064')
        orphan = bytes.fromhex('000400000006010600010032')
        result = correlate(self.REQUESTS, [exception, invalid, orphan])
        self.assertEqual([t['status'] for t in result['transactions']],
                         ['server_exception', 'invalid_response', 'missing_response'])
        self.assertEqual(result['orphans'], [orphan])

    def test_partial_and_malformed_tail_preserve_prior_frames(self):
        for tail in (self.REQUESTS[1][:-1], bytes.fromhex('000200010006')):
            frames, errors = split_frames(self.REQUESTS[0] + tail)
            self.assertEqual(frames, self.REQUESTS[:1])
            self.assertEqual(len(errors), 1)

    def test_report_retains_missing_response_and_independent_label_failure(self):
        root = Path(__file__).resolve().parents[1] / 'runtime/test-temp'
        root.mkdir(parents=True, exist_ok=True)
        result = run()
        with tempfile.TemporaryDirectory(dir=root) as directory:
            folder = Path(directory)
            (folder / 'traffic.pcapng').write_bytes(b'mocked capture')
            (folder / 'summary.json').write_text(json.dumps({'capture_port': 502}))
            (folder / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in result['events']))
            # Deliberately wrong authored label must fail even though app findings agree.
            (folder / 'expected-labels.json').write_text(json.dumps([
                {'transaction': i, 'speed': speed, 'expected_violation': False}
                for i, speed in enumerate((50, 101, 60), 1)]))
            source_port = result['events'][0]['source'][1]
            follow = f'Node 0: 127.0.0.2:{source_port}\nNode 1: 127.0.0.1:502\n'
            follow += b''.join(self.REQUESTS).hex() + '\n\t' + self.REQUESTS[0].hex() + '\n\t' + self.REQUESTS[2].hex()
            with patch('verify_capture.command', side_effect=['0\n', follow, '1\n2\n', 'mock tshark']), patch('builtins.print'):
                report = verify(folder, Path('tshark'))
            self.assertFalse(report['passed'])
            self.assertFalse(report['labels_match'])
            self.assertEqual(report['checks'][1]['response_status'], 'missing_response')
            self.assertEqual(report['checks'][1]['finding']['reasons'], ['out_of_range'])
            self.assertEqual(len(report['checks']), 3)
            self.assertTrue((folder / 'capture-verification.json').exists())


if __name__ == '__main__':
    unittest.main()
