import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from assess_cic_subset import assemble, inspect_pcap
from otlab.cic_matching import alignment_candidates, csv_timestamp_ns, match_logs, neutral_frames, read_logs


class CICMatchingTests(unittest.TestCase):
    def test_tshark_boolean_and_numeric_syn_formats_preserve_handshake_context(self):
        root = Path(__file__).resolve().parents[1] / 'runtime/test-temp'
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as folder:
            path = Path(folder) / 'fixture.pcap'
            path.write_bytes(b'fixture: tshark output is mocked')
            for true, false in [('True', 'False'), ('1', '0')]:
                with self.subTest(format=true):
                    rows = '\n'.join(['\t'.join(row) for row in [
                        ['1', '1.0', '127.0.0.2', '40000', '127.0.0.1', '502', '0', '0', '', '', true],
                        ['2', '1.1', '127.0.0.2', '40000', '127.0.0.1', '502', '0', '1', '000100000006010600010032', '', false]]])
                    with patch('assess_cic_subset.command', side_effect=[rows, '1\n2\n']):
                        result = inspect_pcap(path)
                    self.assertEqual(len(result['observations']), 1)
                    self.assertFalse(result['observations'][0]['capture_start_unknown'])
                    self.assertTrue(result['streams'][0]['client_syn_observed'])

    def request(self, name, ns=0, tid=7, source='185.175.0.7'):
        return dict(observation_id=name, timestamp_ns=ns, transaction=tid,
                    target='185.175.0.4', source=source, unit=1, function=6, status='complete')

    def log(self, name='log', ns=0, tid=7):
        return dict(log_id=name, timestamp_ns=ns, transaction=tid, target='185.175.0.4', attack='write')

    def test_utc_epoch_does_not_get_blind_three_hour_shift(self):
        utc, assumed = csv_timestamp_ns('2023-03-20T17:00:00.123Z')
        local, _ = csv_timestamp_ns('2023-03-20T14:00:00.123-03:00')
        self.assertEqual(utc, local)
        self.assertFalse(assumed)
        self.assertEqual(match_logs([self.log(ns=utc)], [self.request('r', ns=utc)])[0]['status'], 'matched')
        self.assertEqual(match_logs([self.log(ns=utc)], [self.request('r', ns=utc)], 10800)[0]['status'], 'unmatched')
        with self.assertRaises(ValueError):
            csv_timestamp_ns('55:14.072')

    def test_same_transaction_id_never_forces_ambiguous_match(self):
        requests = [self.request('a'), self.request('b', ns=100_000_000)]
        check = match_logs([self.log()], requests)[0]
        self.assertEqual(check['status'], 'ambiguous')
        self.assertEqual(check['candidates'], ['a', 'b'])
        self.assertEqual(match_logs([self.log(ns=2_000_000_000)], requests)[0]['status'], 'unmatched')

    def test_two_logs_for_one_request_are_ambiguous_not_duplicate_findings(self):
        result = match_logs([self.log('a'), self.log('b')], [self.request('request')])
        self.assertEqual([r['status'] for r in result], ['ambiguous', 'ambiguous'])

    def test_source_unit_function_constraints_are_used_only_if_supplied(self):
        log = dict(self.log(), source='185.175.0.5')
        self.assertEqual(match_logs([log], [self.request('r')])[0]['status'], 'unmatched')
        self.assertEqual(match_logs([self.log()], [self.request('r')])[0]['status'], 'matched')

    def test_identical_writes_are_distinct_and_partial_tail_is_explicit(self):
        raw = bytes.fromhex('000700000006010600010032')
        observations = neutral_frames(raw + raw + raw[:-2])
        self.assertEqual([r['offset'] for r in observations], [0, 12, 24])
        self.assertEqual([r['status'] for r in observations], ['complete', 'complete', 'incomplete'])
        self.assertEqual(observations[0]['raw_hex'], observations[1]['raw_hex'])

    def test_retransmitted_bytes_do_not_create_another_observation(self):
        raw = bytes.fromhex('000700000006010600010032')
        segments = [dict(seq=1, ns=10, payload=raw[:4], packet=1),
                    dict(seq=5, ns=20, payload=raw[4:], packet=2),
                    dict(seq=1, ns=30, payload=raw, packet=3)]
        data, base, issues = assemble(segments)
        self.assertEqual(data, raw)
        self.assertEqual(base, 1)
        self.assertEqual(len(neutral_frames(data)), 1)
        self.assertTrue(any(r['kind'] == 'duplicate_tcp_byte_coverage' for r in issues))

    def test_gap_or_conflicting_tcp_overlap_is_not_silently_concatenated(self):
        for segment in (dict(seq=8, ns=20, payload=b'b', packet=2),
                        dict(seq=1, ns=20, payload=b'b', packet=2)):
            data, _, issues = assemble([dict(seq=1, ns=10, payload=b'a', packet=1), segment])
            self.assertEqual(data, b'a')
            self.assertTrue(issues)

    def test_alignment_requires_several_anchors_and_one_supported_offset(self):
        protocol = json.loads((Path(__file__).resolve().parents[1] / 'docs/evidence/cic-modbus-assessment/protocol.json').read_text())
        logs = [self.log(str(i), ns=i*10**9, tid=i) for i in range(5)]
        requests = [self.request(str(i), ns=i*10**9, tid=i) for i in range(5)]
        self.assertEqual(alignment_candidates(logs, requests, protocol)['selected_offset_seconds'], 0)
        self.assertIsNone(alignment_candidates(logs[:1], requests, protocol)['selected_offset_seconds'])
        requests += [dict(r, observation_id='shift'+r['observation_id'], timestamp_ns=r['timestamp_ns']-10800*10**9) for r in requests]
        self.assertIsNone(alignment_candidates(logs, requests, protocol)['selected_offset_seconds'])

    def test_log_precision_duplicates_and_incomplete_timestamp_are_reported(self):
        root = Path(__file__).resolve().parents[1] / 'runtime/test-temp'
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as directory:
            path = Path(directory) / 'log.csv'
            line = '2023-03-20T17:00:00.123Z,185.175.0.4,write,7\n'
            path.write_text('Timestamp,TargetIP,Attack,TransactionID\n' + line*2 + '55:14.072,185.175.0.4,write,7\n')
            result = read_logs(path)
            self.assertEqual(len(result['rows']), 2)
            self.assertEqual(result['exact_duplicate_rows'], 1)
            self.assertEqual(len(result['errors']), 1)
            self.assertEqual(result['rows'][0]['timestamp_ns'] % 10**9, 123000000)


if __name__ == '__main__':
    unittest.main()
