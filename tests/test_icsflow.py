import json
from pathlib import Path
import struct
import tempfile
import unittest

from otlab import icsflow, protocol
from otlab.pcapio import DirectionalReassembler, iter_packets, parse_tcp

POLICY = Path(__file__).resolve().parents[1] / 'config' / 'icsflow-policy.json'
HMI2, HMI1, ATTACKER = '192.168.0.22', '192.168.0.21', '192.168.0.41'
PLC1, PLC2 = '192.168.0.11', '192.168.0.12'


def req(address, value, function=16, unit=1):
    if function == 6:
        return protocol.decode(icsflow.fc06(1, address, value, unit))
    return protocol.decode(icsflow.fc16(1, address, icsflow.tag_words(value), unit))


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = icsflow.load_policy(POLICY)

    def check(self, request, source=HMI2, target=PLC1):
        return icsflow.evaluate(request, source, target, self.policy)

    def test_allowed_setpoints_and_modes(self):
        self.assertEqual(self.check(req(8, 7))['verdict'], 'allowed_write')
        self.assertEqual(self.check(req(8, 10))['verdict'], 'allowed_write')  # boundary, two words
        self.assertEqual(self.check(req(2, 3))['verdict'], 'allowed_write')
        self.assertEqual(self.check(req(22, 1.8), target=PLC2)['verdict'], 'allowed_write')

    def test_source_register_and_value_reasons(self):
        self.assertEqual(self.check(req(8, 7), source=ATTACKER)['reasons'], ['unapproved_source'])
        self.assertEqual(self.check(req(8, 7), source=HMI1)['reasons'], ['unapproved_source'])
        self.assertEqual(self.check(req(2, 4))['reasons'], ['out_of_range'])
        self.assertEqual(self.check(req(18, 1.5), target=PLC2)['reasons'], ['out_of_range'])
        self.assertEqual(self.check(req(8, 10.0001))['reasons'], ['out_of_range'])
        self.assertEqual(self.check(req(0, 1))['reasons'], ['register_not_allowed'])
        self.assertEqual(self.check(req(9, 7, function=6))['reasons'], ['register_not_allowed'])
        both = self.check(req(2, 9), source=ATTACKER)['reasons']
        self.assertEqual(both, ['unapproved_source', 'out_of_range'])

    def test_multi_tag_and_misaligned_writes(self):
        two = protocol.decode(icsflow.fc16(1, 6, icsflow.tag_words(3) + icsflow.tag_words(7)))
        self.assertEqual(self.check(two)['verdict'], 'allowed_write')
        misaligned = protocol.decode(icsflow.fc16(1, 7, icsflow.tag_words(3)))
        self.assertEqual(self.check(misaligned)['reasons'], ['register_not_allowed'])

    def test_unconfigured_target_and_unit_are_unassessed(self):
        self.assertEqual(self.check(req(8, 7), target='192.168.0.99')['verdict'], 'unassessed')
        self.assertEqual(self.check(req(8, 7, unit=2))['verdict'], 'unassessed')

    def test_reads_are_not_writes(self):
        read = protocol.decode(protocol.frame(1, 1, struct.pack('!BHH', 3, 0, 2)))
        self.assertEqual(self.check(read)['verdict'], 'not_a_write')


class ReassemblyTests(unittest.TestCase):
    def test_in_order_duplicate_overlap_and_out_of_order(self):
        r = DirectionalReassembler()
        self.assertEqual(r.push(99, b'', syn=True), [])
        self.assertEqual(r.push(100, b'abc'), [(b'abc', False)])
        self.assertEqual(r.push(100, b'abc'), [])
        self.assertEqual(r.duplicates, 1)
        self.assertEqual(r.push(106, b'ghi'), [])
        self.assertEqual(r.push(102, b'cdef'), [(b'def', False), (b'ghi', False)])
        self.assertEqual(r.overlaps, 1)

    def test_unfilled_gap_resyncs(self):
        r = DirectionalReassembler()
        r.MAX_PENDING = 2
        r.push(0, b'aa')
        r.push(10, b'x')
        r.push(11, b'y')
        chunks = r.push(12, b'z')
        self.assertEqual(chunks[0], (b'', True))
        self.assertEqual(b''.join(c for c, _ in chunks), b'xyz')
        self.assertEqual(r.gaps, 1)

    def test_sequence_wraparound(self):
        r = DirectionalReassembler()
        r.push(0xFFFFFFFE, b'ab')
        self.assertEqual(r.push(0, b'cd'), [(b'cd', False)])


class ExtractionAndLabelTests(unittest.TestCase):
    def setUp(self):
        self.policy = icsflow.load_policy(POLICY)
        self.folder = tempfile.TemporaryDirectory()
        self.pcap = Path(self.folder.name) / 'cases.pcap'

    def tearDown(self):
        self.folder.cleanup()

    def test_extract_calibration_capture(self):
        sessions = icsflow.calibration_sessions()
        icsflow.build_pcap(self.pcap, sessions)
        writes, stats = icsflow.extract([self.pcap])
        self.assertEqual(len(writes), len(sessions))
        self.assertTrue(all(w['status'] == 'complete' for w in writes))
        self.assertEqual(stats['counts']['tcp_gaps'] if 'tcp_gaps' in stats['counts'] else 0, 0)
        first = next(iter_packets(self.pcap))
        self.assertEqual(parse_tcp(first[1], first[2])['src'], sessions[0]['src'])

    def test_relay_legs_are_separate_and_labeled(self):
        attacker_mac = icsflow.docker_mac(ATTACKER)
        original = icsflow.fc16(7, 8, icsflow.tag_words(7))
        tampered = icsflow.fc16(7, 8, icsflow.tag_words(7.7))
        legit = icsflow.fc16(8, 6, icsflow.tag_words(3))
        sessions = [
            dict(src=HMI2, dst=PLC1, sport=41000, adus=[original], dmac=attacker_mac),
            dict(src=HMI2, dst=PLC1, sport=41000, adus=[tampered], smac=attacker_mac),
            dict(src=HMI2, dst=PLC1, sport=41001, adus=[legit], dmac=attacker_mac),
            dict(src=HMI2, dst=PLC1, sport=41001, adus=[legit], smac=attacker_mac),
            dict(src=ATTACKER, dst=PLC1, sport=41002, adus=[icsflow.fc16(1, 0, [0, 1])]),
            dict(src=HMI2, dst=PLC1, sport=41003, adus=[icsflow.fc16(2, 2, icsflow.tag_words(2))]),
            dict(src=HMI1, dst=PLC1, sport=41004, adus=[icsflow.fc16(3, 2, icsflow.tag_words(2))],
                 smac=attacker_mac),
        ]
        icsflow.build_pcap(self.pcap, sessions)
        writes, _ = icsflow.extract([self.pcap])
        self.assertEqual(len(writes), 7)
        icsflow.label(writes, self.policy)
        truth = [w['truth'] for w in writes]
        self.assertEqual(truth, ['legitimate_path', 'tampered_in_transit', 'legitimate_path',
                                 'relayed_unaltered', 'foreign_source', 'legitimate_path', 'relayed_unmatched'])
        self.assertTrue(writes[0]['intercepted'])
        self.assertFalse(writes[5]['intercepted'])
        self.assertTrue(writes[1]['relay_mac_is_known_attacker'])
        summary = icsflow.score(writes, self.policy)
        self.assertEqual(summary['checker']['tp'], 1)   # foreign source flagged
        self.assertEqual(summary['checker']['fn'], 1)   # 7.7 is still inside 0..10
        self.assertEqual(summary['checker']['tn'], 3)

    def test_connection_moving_between_legs_is_not_a_gap(self):
        # One HMI connection: direct, then relayed by the attacker, then direct again.
        attacker_mac = icsflow.docker_mac(ATTACKER)
        adus = [icsflow.fc16(n, 8, icsflow.tag_words(5 + n / 10)) for n in range(6)]
        legs = [dict(), dict(dmac=attacker_mac), dict(), dict(dmac=attacker_mac), dict()]
        frames, seq = [], 1000
        out = bytearray(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        clock = 0
        for n, adu in enumerate(adus[:5]):
            hops = [dict(smac=icsflow.docker_mac(HMI2), dmac=legs[n].get('dmac', icsflow.docker_mac(PLC1)))]
            if legs[n]:
                hops.append(dict(smac=attacker_mac, dmac=icsflow.docker_mac(PLC1)))
            for hop in hops:
                tcp = struct.pack('!HHIIBBHHH', 45000, 502, seq, 1, 0x50, 0x18, 65535, 0, 0) + adu
                ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0,
                                 bytes(map(int, HMI2.split('.'))), bytes(map(int, PLC1.split('.'))))
                eth = bytes.fromhex(hop['dmac'].replace(':', '') + hop['smac'].replace(':', '')) + b'\x08\x00'
                data = eth + ip + tcp
                clock += 1
                out.extend(struct.pack('<IIII', 1700000000, clock, len(data), len(data)) + data)
            seq += len(adu)
        self.pcap.write_bytes(bytes(out))
        writes, stats = icsflow.extract([self.pcap])
        self.assertEqual(len(writes), 7)   # 5 originals + 2 relayed copies
        self.assertEqual(stats['counts'].get('tcp_gaps', 0), 0)
        self.assertEqual(stats['counts'].get('unfilled_segments_at_end', 0), 0)
        self.assertGreaterEqual(stats['counts']['leg_switches'], 3)

    def test_paused_and_pickled_extraction_matches_one_pass(self):
        import pickle
        sessions = [dict(src=HMI2, dst=PLC1, sport=43000 + i, adus=[icsflow.fc16(i, 8, icsflow.tag_words(7))] * 3)
                    for i in range(40)]
        icsflow.build_pcap(self.pcap, sessions)
        reference = icsflow.extract([self.pcap])
        extractor = icsflow.Extractor()
        extractor.CHECKPOINT_EVERY = 7
        rounds = 0
        while not extractor.run([self.pcap], budget_s=1e-9):
            extractor = pickle.loads(pickle.dumps(extractor))
            rounds += 1
        self.assertGreater(rounds, 10)
        self.assertEqual(extractor.report(), reference)

    def test_unsupported_write_function_is_kept(self):
        fc05 = protocol.frame(1, 1, struct.pack('!BHH', 5, 0, 0xFF00))
        icsflow.build_pcap(self.pcap, [dict(src=ATTACKER, dst=PLC1, sport=42000, adus=[fc05])])
        writes, _ = icsflow.extract([self.pcap])
        self.assertEqual([(w['function'], w['status']) for w in writes], [(5, 'unsupported')])


class SuricataMappingTests(unittest.TestCase):
    def test_generated_rules_cover_gaps_between_writable_tags(self):
        text, notes = icsflow.suricata_rules(icsflow.load_policy(POLICY))
        for expected in ('address <3', 'address 4<>7', 'address 10<>13', 'address >14',
                         'address <19', 'address 20<>23', 'address >24',
                         'address 3, value 1;', 'address 3, value >1;', 'address 4, value 10000<>20000',
                         'address 9, value 1; modbus: unit 1, access write holding, address 10, value >34464',
                         'address 24, value >20000', 'address 23, value 1;'):
            self.assertIn(expected, text)
        self.assertIn('![192.168.0.22,192.168.0.23]', text)
        self.assertNotIn('value >0;', text)
        self.assertNotIn('value 0<>', text)
        self.assertEqual(len(notes), 2)  # two tank setpoints need two-word rules

    def test_alert_matching_uses_mac_to_pick_leg(self):
        writes = [dict(id='a', src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5, ts_ns=10, smac='m1'),
                  dict(id='b', src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5, ts_ns=11, smac='m2')]
        alerts = [dict(sid=9290016, ts_ns=10, src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5,
                       smac='m2', flow=1, tx=0),
                  dict(sid=9200020, ts_ns=10, src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5,
                       smac='m2', flow=1, tx=0)]
        outcome = icsflow.match_alerts(writes, alerts)
        self.assertEqual(outcome['matched'], 1)
        self.assertFalse(writes[0]['suricata_observed'])
        self.assertTrue(writes[1]['suricata_flagged'])

    def test_matching_ignores_eve_clock_offset_and_uses_packet_numbers(self):
        hour = 3600 * 10**9
        writes = [dict(id='a', src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5, ts_ns=10, smac='m', packet=100),
                  dict(id='b', src=HMI2, sport=1, dst=PLC1, dport=502, transaction=5, ts_ns=90, smac='m', packet=900),
                  dict(id='c', src=HMI2, sport=1, dst=PLC1, dport=502, transaction=6, ts_ns=20, smac='m', packet=200)]
        alert = dict(src=HMI2, sport=1, dst=PLC1, dport=502, smac='m')
        alerts = [dict(alert, sid=9200001, ts_ns=90 + hour, transaction=5, flow=1, tx=7, pcap_cnt=902),
                  dict(alert, sid=9290016, ts_ns=20 + hour, transaction=6, flow=1, tx=1, pcap_cnt=201)]
        outcome = icsflow.match_alerts(writes, alerts)
        self.assertEqual(outcome['matched'], 2)
        self.assertEqual(outcome['median_eve_clock_offset_seconds'], 3600.0)
        self.assertEqual([w['suricata_flagged'] for w in writes], [False, True, False])
        self.assertTrue(writes[2]['suricata_observed'])

    def test_eve_reader_ignores_unrelated_and_response_only(self):
        lines = [dict(event_type='flow'),
                 dict(event_type='alert', alert=dict(signature_id=1), modbus=dict(request={})),
                 dict(event_type='alert', alert=dict(signature_id=9290016), modbus=dict(response={})),
                 dict(event_type='alert', alert=dict(signature_id=9200001), timestamp='2023-01-01T00:00:00.5+0000',
                      src_ip=ATTACKER, src_port=5, dest_ip=PLC1, dest_port=502, flow_id=3, tx_id=0,
                      ether=dict(src_mac='02:42:C0:A8:00:29'), modbus=dict(request=dict(transaction_id=9)))]
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as file:
            file.write('\n'.join(json.dumps(x) for x in lines))
        alerts = icsflow.read_eve(file.name)
        Path(file.name).unlink()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['smac'], '02:42:c0:a8:00:29')
        self.assertEqual(alerts[0]['ts_ns'], 1672531200_500000000)


class AttackLogTests(unittest.TestCase):
    def test_unix_and_offset_iso_times_and_naive_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'attack_log.csv'
            path.write_text('Attack,Start Time,End Time,Attacker IP,Attacker MAC\n'
                            'mitm,1680000000.5,1680000060,192.168.0.41,02:42:C0:A8:00:29\n'
                            'replay,2023-03-28T10:00:00+00:00,2023-03-28T10:01:00+00:00,,\n'
                            'ddos,2023-03-28 10:00:00,2023-03-28 10:01:00,,\n', encoding='utf-8')
            parsed = icsflow.read_attack_log(path)
        self.assertEqual(len(parsed['windows']), 2)
        self.assertEqual(parsed['windows'][0]['start_ns'], 1680000000_500000000)
        self.assertEqual(parsed['windows'][0]['mac'], '02:42:c0:a8:00:29')
        self.assertEqual(len(parsed['errors']), 1)


if __name__ == '__main__':
    unittest.main()
