import unittest
from pathlib import Path
from unittest.mock import patch

from evaluate_capture_coverage import run
from verify_capture import observe_stream
from otlab.policy import validate
from otlab.tools import TSHARK
import json


class CoverageEvaluationTests(unittest.TestCase):
    @unittest.skipUnless(TSHARK.exists(), 'Requires real tshark (Wireshark)')
    def test_frozen_cases_through_real_pcap_reconstruction(self):
        with patch('builtins.print'):
            report = run()
        self.assertTrue(report['passed'])
        self.assertEqual(report['counts']['expected'], 6)
        self.assertEqual(report['counts']['unassessed'], 2)
        observations = report['observations']
        self.assertEqual(observations[0]['request_hex'], observations[1]['request_hex'])
        self.assertNotEqual(observations[0]['observation_index'], observations[1]['observation_index'])
        self.assertEqual(observations[2]['actual']['verdict'], 'policy_violation')
        self.assertIsNone(observations[2]['response_hex'])
        self.assertEqual(observations[2]['actual']['response_outcome'], 'unknown')
        self.assertIsNone(observations[3]['response_hex'])
        self.assertEqual(observations[3]['response_candidates'], [])

    def test_unsupported_with_response_stays_unassessed(self):
        policy = validate(json.loads((Path(__file__).resolve().parents[1] / 'config/conveyor-policy.json').read_text()))
        raw = bytes.fromhex('000400000006011600010032')
        result = observe_stream(raw, raw, '127.0.0.2', policy)
        self.assertEqual(result['observations'][0]['finding']['verdict'], 'unassessed')
        self.assertEqual(result['observations'][0]['response_outcome'], 'unknown')


if __name__ == '__main__':
    unittest.main()
