import copy
import unittest
from otlab.presentation import explain


class PresentationTests(unittest.TestCase):
    def test_acknowledgement_does_not_reverse_source_or_value_violation(self):
        row = dict(source='127.0.0.3', function=6, unit=1, response_status='acknowledged',
                   finding=dict(verdict='policy_violation', reasons=['unapproved_source', 'out_of_range'],
                                violations=[dict(address=1, value=101, allowed=[0, 100], reason='out_of_range')]))
        before = copy.deepcopy(row)
        text = explain(row)
        self.assertIn('outside the approved source list', text)
        self.assertIn('requested 101; allowed range 0 to 100', text)
        self.assertIn('does not prove physical actuation', text)
        self.assertEqual(row, before)

    def test_missing_response_stays_unobserved(self):
        row = dict(source='127.0.0.2', function=6, unit=1, response_status='not_observed',
                   finding=dict(verdict='allowed_write', reasons=[], violations=[]))
        self.assertIn('Observed response: not_observed', explain(row))
        self.assertNotIn('safe', explain(row))
