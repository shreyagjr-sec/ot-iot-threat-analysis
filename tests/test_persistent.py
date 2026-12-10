import unittest

from otlab.persistent_demo import run


class PersistentConnectionTests(unittest.TestCase):
    def test_speed_sequence_on_one_connection(self):
        for pipelined in (False, True):
            with self.subTest(pipelined=pipelined):
                result = run(pipelined)
                self.assertEqual(result['connections'], 1)
                self.assertEqual(result['alert_speeds'], [101])
                self.assertEqual(result['final_speed'], 60)
                events = result['events']
                self.assertEqual([e['transaction'] for e in events], [1, 2, 3])
                self.assertEqual([e['speed'] for e in events], [50, 101, 60])
                self.assertEqual([e['finding']['verdict'] for e in events],
                                 ['allowed_write', 'policy_violation', 'allowed_write'])
                self.assertEqual([e['finding']['reasons'] for e in events],
                                 [[], ['out_of_range'], []])
                self.assertEqual(len({tuple(e['source']) for e in events}), 1)
                self.assertEqual(len({tuple(e['destination']) for e in events}), 1)
                self.assertTrue(all(e['request_hex'] == e['response_hex'] for e in events))


if __name__ == '__main__':
    unittest.main()
