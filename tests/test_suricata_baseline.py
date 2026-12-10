import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from suricata_baseline import compare


class SuricataComparisonTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[1]
        temp = self.root / 'runtime/test-temp'
        temp.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=temp)
        self.addCleanup(self.temp.cleanup)
        self.capture = Path(self.temp.name) / 'input.pcap'
        self.capture.write_bytes(b'comparison adapter fixture; reconstruction mocked')
        self.policy = json.loads((self.root / 'config/conveyor-policy.json').read_text())

    def event(self, tx, wire_id, sid):
        return dict(event_type='alert', flow_id=10, tx_id=tx,
                    src_ip='127.0.0.2', src_port=41000,
                    alert={'signature_id': sid},
                    modbus={'request': {'transaction_id': wire_id, 'function_raw': 6, 'unit_id': 1}})

    def evaluate(self, raws, events, reasons):
        dataset = dict(name='fixture', capture='fixture', port=15020,
                       expected=[dict(stream=0, index=i, request_hex=raw.hex(),
                                      source='127.0.0.2', source_port=41000, case=str(i),
                                      expected_reasons=expected, comparable=True)
                                 for i, (raw, expected) in enumerate(zip(raws, reasons))])
        reconstructed = [(0, '127.0.0.2', ('127.0.0.2', 41000), b''.join(raws), b'')]
        with patch('suricata_baseline.reconstruct_capture', return_value=reconstructed):
            return compare(dataset, self.capture, events, self.policy)

    def test_repeated_wire_ids_keep_distinct_engine_transactions(self):
        raw = bytes.fromhex('000100000006010600010032')
        result = self.evaluate([raw, raw], [self.event(0, 1, 9190006), self.event(1, 1, 9190006)], [[], []])
        self.assertEqual(result['counts']['suricata_reconstructed'], 2)
        self.assertEqual(result['counts']['suricata_tn'], 2)
        self.assertEqual([r['suricata']['internal_tx_id'] for r in result['transactions']], [0, 1])

    def test_missing_engine_observation_is_not_a_true_negative(self):
        raw = bytes.fromhex('000200000006010600010065')
        result = self.evaluate([raw], [], [['out_of_range']])
        self.assertEqual(result['counts']['suricata_missed'], 1)
        self.assertEqual(result['counts']['suricata_scored'], 0)
        self.assertEqual(result['counts']['suricata_tn'], 0)
        self.assertEqual(result['counts']['custom_tp'], 1)
        self.assertEqual(result['transactions'][0]['custom']['response_outcome'], 'unknown')
        self.assertIsNone(result['transactions'][0]['binary_agreement'])

    def test_multiple_alert_records_count_as_one_flagged_transaction(self):
        raw = bytes.fromhex('000200000006010600010065')
        events = [self.event(0, 2, sid) for sid in (9190006, 9100004, 9100004)]
        result = self.evaluate([raw], events, [['out_of_range']])
        counts = result['counts']
        self.assertEqual(counts['suricata_policy_alert_records'], 2)
        self.assertEqual(counts['suricata_alerted_transactions'], 1)
        self.assertEqual(counts['suricata_duplicate_sid_records'], 1)

    def test_response_only_alert_is_not_attached_to_request(self):
        raw = bytes.fromhex('00030000000601060001003c')
        event = self.event(1, 99, 9190006)
        event['modbus']['response'] = event['modbus'].pop('request')
        result = self.evaluate([raw], [event], [[]])
        self.assertEqual(result['counts']['suricata_response_only_alert_records'], 1)
        self.assertEqual(result['counts']['suricata_reconstructed'], 0)
        self.assertEqual(result['counts']['suricata_missed'], 1)
        self.assertEqual(result['counts']['suricata_scored'], 0)


if __name__ == '__main__':
    unittest.main()
