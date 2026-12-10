"""ICS-Flow evaluation: tag policy, write extraction, provenance labels and scoring.

The policy comes from ICSSIM source code (config/icsflow-policy.json), not from
observed traffic. Ground-truth labels come from L2/L3 provenance (who actually put
the frame on the wire) and the published attack log, never from the policy itself.
"""
from collections import Counter, defaultdict, deque
import csv
from datetime import datetime, timezone
import ipaddress
import json
import re
import struct

from otlab import protocol
from otlab.pcapio import DirectionalReassembler, iter_packets, iter_pcap_from, parse_tcp

WRITE_FUNCTIONS = {5, 6, 15, 16, 22, 23}
POSITIVE = ('foreign_source', 'tampered_in_transit')
NEGATIVE = ('legitimate_path',)


# ---------------------------------------------------------------- policy

def load_policy(path):
    with open(path, encoding='utf-8') as file:
        policy = json.load(file)
    for source in policy['allowed_sources']:
        ipaddress.ip_address(source)
    if policy['words_per_tag'] != 2 or policy['scale'] <= 0:
        raise ValueError('Only two-word ICSSIM tags are supported')
    for target, spec in policy['targets'].items():
        ipaddress.ip_address(target)
        for tag_id, tag in spec['tags'].items():
            int(tag_id)
            if 'allowed_values' not in tag and not tag.get('min', 0) <= tag.get('max', -1):
                raise ValueError(f'Tag {tag_id} needs allowed_values or min <= max')
    return policy


def raw_value(words):
    return words[0] * 65536 + words[1]


def evaluate(request, source, target, policy):
    """Policy decision for one decoded request. Same verdict vocabulary as otlab.policy."""
    spec = policy['targets'].get(target)
    if spec is None:
        return dict(verdict='unassessed', reasons=['target_not_configured'], violations=[])
    if request.unit != policy['unit']:
        return dict(verdict='unassessed', reasons=['unit_not_configured'], violations=[])
    if request.function == 3:
        return dict(verdict='not_a_write', reasons=[], violations=[])
    reasons, violations = [], []
    if source not in policy['allowed_sources']:
        reasons.append('unapproved_source')
    words, scale = policy['words_per_tag'], policy['scale']
    if request.address % words or request.quantity % words:
        violations.append(dict(address=request.address, quantity=request.quantity,
                               reason='register_not_allowed', detail='partial_tag_write'))
    else:
        for index in range(0, request.quantity, words):
            tag_id = (request.address + index) // words
            pair = request.values[index:index + words]
            tag = spec['tags'].get(str(tag_id))
            if tag is None:
                violations.append(dict(address=request.address + index, tag_id=tag_id,
                                       reason='register_not_allowed', detail='tag_not_writable'))
                continue
            raw = raw_value(pair)
            if 'allowed_values' in tag:
                ok = raw in {round(v * scale) for v in tag['allowed_values']}
            else:
                ok = round(tag['min'] * scale) <= raw <= round(tag['max'] * scale)
            if not ok:
                violations.append(dict(address=request.address + index, tag=tag['name'],
                                       value=raw / scale, reason='out_of_range'))
    reasons.extend(sorted({v['reason'] for v in violations}))
    return dict(verdict='policy_violation' if reasons else 'allowed_write',
                reasons=reasons, violations=violations)


# ---------------------------------------------------------------- extraction

class Extractor:
    """Resumable write extraction. Reads are only counted; every write-function frame is kept.

    run() can stop after a time budget and be pickled; a later run() continues from
    the saved PCAP offset with the same reassembly state.
    """
    CHECKPOINT_EVERY = 50_000

    def __init__(self, port=502):
        self.port = port
        self.writes, self.legs = [], {}
        self.stats, self.reads, self.functions = Counter(), Counter(), Counter()
        self.position = {}   # capture index -> (byte offset, packets read) for classic PCAP
        self.finished = set()
        self.boundaries = {}  # TCP 4-tuple -> recent segment-end sequence numbers, on any leg

    def run(self, pcap_paths, budget_s=None, progress=None):
        import time
        started = time.monotonic()
        for capture, path in enumerate(pcap_paths):
            if capture in self.finished:
                continue
            offset, number = self.position.get(capture, (None, 0))
            try:
                packets = ((ts, lt, data, nxt) for ts, lt, data, nxt in iter_pcap_from(path, offset))
                resumable = True
                first = next(packets, None)
            except ValueError:
                if offset:
                    raise
                packets = ((ts, lt, data, None) for ts, lt, data in iter_packets(path))
                resumable, first = False, None
            if first is not None:
                import itertools
                packets = itertools.chain([first], packets)
            for ts, linktype, data, nxt in packets:
                number += 1
                self._packet(capture, number, ts, linktype, data)
                if resumable and number % self.CHECKPOINT_EVERY == 0:
                    self.position[capture] = (nxt, number)
                    if progress and number % 1_000_000 < self.CHECKPOINT_EVERY:
                        progress(number)
                    if budget_s and time.monotonic() - started > budget_s:
                        return False
            self.finished.add(capture)
            self.position[capture] = (None, number)
        return True

    def _packet(self, capture, number, ts, linktype, data):
        stats = self.stats
        stats['packets'] += 1
        packet = parse_tcp(linktype, data)
        if packet is None:
            stats['non_ipv4_tcp_or_fragment'] += 1
            return
        if packet['dport'] != self.port:
            return
        stats['to_server_packets'] += 1
        key = (packet['smac'], packet['dmac'], packet['src'], packet['sport'], packet['dst'], packet['dport'])
        leg = self.legs.get(key)
        if leg is None:
            leg = self.legs[key] = dict(id=len(self.legs), reasm=DirectionalReassembler(),
                                        framer=protocol.Stream(), frames=0, resynced=False, capture=capture)
        flow = key[2:]
        seen = self.boundaries.setdefault(flow, deque(maxlen=256))
        reasm, seq = leg['reasm'], packet['seq']
        if (packet['payload'] and reasm.next is not None and seq != reasm.next
                and (seq - reasm.next) & 0xFFFFFFFF < 0x80000000 and seq in seen):
            # The bytes in between travelled on another L2 leg of the same connection
            # (e.g. an ARP-spoofing relay starting or stopping). Not a capture gap.
            stats['leg_switches'] += 1
            reasm.next = seq
            if leg['framer'].buffer:
                stats['partial_frames_dropped_on_leg_switch'] += 1
                leg['framer'] = protocol.Stream()
        if packet['payload']:
            seen.append((seq + len(packet['payload'])) & 0xFFFFFFFF)
        elif packet['syn']:
            seen.append((seq + 1) & 0xFFFFFFFF)
        for chunk, resync in reasm.push(seq, packet['payload'], packet['syn']):
            if resync:
                leg['framer'], leg['resynced'] = protocol.Stream(), True
                stats['leg_resyncs'] += 1
            try:
                frames = leg['framer'].feed(chunk)
            except protocol.ProtocolError:
                stats['invalid_mbap_framing'] += 1
                leg['resynced'] = True
                continue
            for raw in frames:
                leg['frames'] += 1
                function = raw[7]
                self.functions[function] += 1
                if function == 3:
                    self.reads[(packet['src'], packet['dst'])] += 1
                    continue
                if function not in WRITE_FUNCTIONS:
                    continue
                record = dict(id=f"{capture}:{leg['id']}:{leg['frames']}", ts_ns=ts, packet=number,
                              smac=packet['smac'], dmac=packet['dmac'], src=packet['src'],
                              sport=packet['sport'], dst=packet['dst'], dport=packet['dport'],
                              function=function, transaction=struct.unpack('!H', raw[:2])[0], unit=raw[6],
                              after_resync=leg['resynced'], raw_hex=raw.hex())
                try:
                    request = protocol.decode(raw)
                    record.update(status='complete', address=request.address,
                                  quantity=request.quantity, values=list(request.values))
                except protocol.ProtocolError as error:
                    record.update(status='unsupported' if function not in (6, 16) else 'malformed',
                                  error=str(error))
                self.writes.append(record)

    def report(self):
        stats = Counter(self.stats)
        for leg in self.legs.values():
            stats['tcp_duplicate_segments'] += leg['reasm'].duplicates
            stats['tcp_overlaps'] += leg['reasm'].overlaps
            stats['tcp_gaps'] += leg['reasm'].gaps
            stats['unfilled_segments_at_end'] += leg['reasm'].unfilled()
            if leg['framer'].buffer:
                stats['truncated_frame_at_end'] += 1
        stats['legs'] = len(self.legs)
        return self.writes, dict(
            counts=dict(stats), function_counts={str(k): v for k, v in sorted(self.functions.items())},
            reads_by_pair={f'{a}->{b}': n for (a, b), n in sorted(self.reads.items())})


def extract(pcap_paths, port=502, progress=None):
    """Return (writes, stats) in one pass."""
    extractor = Extractor(port)
    extractor.run(pcap_paths, progress=progress)
    return extractor.report()


def to_request(record):
    return protocol.Request(record['transaction'], record['unit'], record['function'],
                            record['address'], record['quantity'], tuple(record['values']))


# ---------------------------------------------------------------- ground truth

def docker_mac(ip):
    return '02:42:' + ':'.join(f'{int(part):02x}' for part in ip.split('.'))


def read_attack_log(path):
    """Tolerant reader: needs start/end time columns; name/IP/MAC columns are optional."""
    with open(path, newline='', encoding='utf-8-sig') as file:
        sample = file.read(4096)
        file.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=',;\t') if sample else csv.excel
        reader = csv.DictReader(file, dialect=dialect)
        columns = {re.sub('[^a-z]', '', (name or '').lower()): name for name in reader.fieldnames or []}

        def find(*words):
            for norm, name in columns.items():
                if any(word in norm for word in words):
                    return name
            return None
        start, end = find('start', 'begin'), find('end', 'stop', 'finish')
        if not start or not end:
            raise ValueError(f'Attack log needs start and end columns; saw {reader.fieldnames}')
        name_col = find('attack', 'name', 'type', 'description')
        ip_col, mac_col = find('ip'), find('mac')
        windows, errors = [], []
        for line, row in enumerate(reader, 2):
            try:
                windows.append(dict(line=line, start_ns=_time_ns(row[start]), end_ns=_time_ns(row[end]),
                                    name=(row.get(name_col) or '').strip() if name_col else '',
                                    ip=(row.get(ip_col) or '').strip() if ip_col else '',
                                    mac=(row.get(mac_col) or '').strip().lower() if mac_col else ''))
            except (ValueError, TypeError) as error:
                errors.append(dict(line=line, error=str(error), row=row))
    return dict(columns=reader.fieldnames, windows=windows, errors=errors)


def _time_ns(text):
    text = (text or '').strip()
    try:
        return int(float(text) * 1_000_000_000)
    except ValueError:
        text = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', text.replace('Z', '+00:00'))
        text = re.sub(r'\.(\d+)', lambda m: '.' + (m[1] + '000000')[:6], text)  # Python 3.10 needs 6 digits
        stamp = datetime.fromisoformat(text)
        if stamp.tzinfo is None:
            raise ValueError('Naive ISO time in attack log; timezone must be reviewed, not guessed')
        return int(stamp.astimezone(timezone.utc).timestamp() * 1_000_000_000)


def label(writes, policy, windows=(), tolerance_ns=1_000_000_000):
    """Attach a provenance label to every write. Independent of policy decisions."""
    topology = policy['topology']
    hmis, plcs = set(topology['hmis']), set(topology['plcs'])
    attacker_macs = {w['mac'] for w in windows if w.get('mac')}
    attacker_macs |= {docker_mac(ip) for ip in topology['attackers']}
    originals = defaultdict(list)
    for w in writes:
        if w['smac'] and w['smac'] == docker_mac(w['src']):
            originals[_leg_key(w)].append(w)
    for w in writes:
        w['attack_window'] = next((x['name'] or f"line {x['line']}" for x in windows
                                   if x['start_ns'] <= w['ts_ns'] <= x['end_ns']), None)
        if w['src'] not in hmis and w['src'] not in plcs:
            truth = 'foreign_source'
        elif w['smac'] is None:
            truth = 'no_l2_evidence'
        elif w['smac'] != docker_mac(w['src']):
            matches = [o for o in originals[_leg_key(w)] if abs(o['ts_ns'] - w['ts_ns']) <= tolerance_ns]
            if len(matches) != 1:
                truth = 'relayed_unmatched' if not matches else 'relayed_ambiguous'
            elif matches[0].get('raw_hex') != w.get('raw_hex'):
                truth = 'tampered_in_transit'
                w['original_id'] = matches[0]['id']
            else:
                truth = 'relayed_unaltered'
                w['original_id'] = matches[0]['id']
            w['relay_mac_is_known_attacker'] = w['smac'] in attacker_macs
        elif w['src'] in plcs:
            truth = 'unexpected_plc_source'
        else:
            truth = 'legitimate_path'
            w['intercepted'] = bool(w['dmac']) and w['dmac'] != docker_mac(w['dst'])
        w['truth'] = truth
    return writes


def _leg_key(w):
    return (w['src'], w['sport'], w['dst'], w['dport'], w['transaction'], w['function'])


# ---------------------------------------------------------------- Suricata

def suricata_rules(policy):
    """Rules equivalent to the tag policy where Suricata's keyword can express it.

    Rule addresses are one-based (Suricata 8 modbus keyword); wire address + 1.
    """
    rules, notes = [], []
    targets = sorted(policy['targets'], key=lambda ip: tuple(map(int, ip.split('.'))))
    dst = '[' + ','.join(targets) + ']'
    allowed = '[' + ','.join(policy['allowed_sources']) + ']'
    unit, scale = policy['unit'], policy['scale']
    sid = iter(range(9200001, 9200999))

    def add(msg, src, dest, fn, extra, note=None):
        number = next(sid)
        clause = f'modbus: unit {unit}, access write holding' + (f', {extra}' if extra else '')
        rules.append(f'alert modbus {src} any -> {dest} any (msg:"ICSFLOW {msg}"; flow:to_server; '
                     f'modbus: function {fn}; {clause}; sid:{number}; rev:1;)')
        if note:
            notes.append(dict(sid=number, note=note))

    def add_nonzero(msg, target, address):
        # Suricata's check_match treats any range starting at 0 as "< end", so `value >0`
        # also matches 0 (calibration-confirmed). Non-zero is therefore `1` or `>1`.
        add(msg, 'any', target, 16, f'address {address}, value 1')
        add(msg + ' above 1', 'any', target, 16, f'address {address}, value >1')

    for fn in (16, 6):
        add(f'unapproved source FC{fn:02d}', '!' + allowed, dst, fn, '')
    for target in targets:
        add(f'FC06 partial tag write {target}', 'any', target, 6, '')
        # Suricata matches `address` if ANY register written falls on it, so forbid
        # every one-based register outside the writable tags' word pairs.
        allowed = sorted(int(t) * 2 + 1 + k for t in policy['targets'][target]['tags'] for k in range(2))
        previous = None
        for register in allowed:
            if previous is None and register > 0:
                add(f'register not allowed {target} below {register}', 'any', target, 16, f'address <{register}')
            elif previous is not None and register - previous > 1:
                add(f'register not allowed {target} {previous}<>{register}', 'any', target, 16,
                    f'address {previous}<>{register}')
            previous = register
        add(f'register not allowed {target} above {previous}', 'any', target, 16, f'address >{previous}')
        for tag_id, tag in sorted(policy['targets'][target]['tags'].items(), key=lambda kv: int(kv[0])):
            hi, lo = int(tag_id) * 2 + 1, int(tag_id) * 2 + 2
            name = tag['name']
            if 'allowed_values' in tag:
                raws = sorted(round(v * scale) for v in tag['allowed_values'])
                if raws[-1] >= 65536:
                    raise NotImplementedError('Discrete values above one word are not mapped')
                add_nonzero(f'{name} high word', target, hi)
                add(f'{name} low word below set', 'any', target, 16, f'address {lo}, value <{raws[0]}')
                for a, b in zip(raws, raws[1:]):
                    if b - a > 1:
                        add(f'{name} low word {a}<>{b}', 'any', target, 16, f'address {lo}, value {a}<>{b}')
                add(f'{name} low word above set', 'any', target, 16, f'address {lo}, value >{raws[-1]}')
            else:
                if tag['min'] != 0:
                    raise NotImplementedError('Non-zero lower bounds are not mapped')
                top = round(tag['max'] * scale)
                hi_max, lo_max = divmod(top, 65536)
                if hi_max == 0:
                    add_nonzero(f'{name} high word', target, hi)
                else:
                    add(f'{name} high word', 'any', target, 16, f'address {hi}, value >{hi_max}')
                if hi_max == 0:
                    add(f'{name} low word', 'any', target, 16, f'address {lo}, value >{lo_max}')
                else:
                    number = next(sid)
                    rules.append(
                        f'alert modbus any any -> {target} any (msg:"ICSFLOW {name} two-word upper bound"; '
                        f'flow:to_server; modbus: function 16; modbus: unit {unit}, access write holding, '
                        f'address {hi}, value {hi_max}; modbus: unit {unit}, access write holding, '
                        f'address {lo}, value >{lo_max}; sid:{number}; rev:1;)')
                    notes.append(dict(sid=number, note='two modbus keywords in one rule; '
                                      'relies on AND semantics, checked by calibration'))
    for fn in sorted(WRITE_FUNCTIONS):
        rules.append(f'alert modbus any any -> {dst} any (msg:"ICSFLOW observation FC{fn:02d}"; '
                     f'flow:to_server; modbus: function {fn}; sid:{9290000 + fn}; rev:1;)')
    return '\n'.join(['# Generated by evaluate_icsflow.py from config/icsflow-policy.json. Do not edit.',
                      '# 9200xxx = policy SIDs, 9290xxx = observation-only SIDs (not alerts).'] + rules) + '\n', notes


def read_eve(path):
    alerts = []
    with open(path, encoding='utf-8') as file:
        for line in file:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get('event_type') != 'alert':
                continue
            sid = event['alert']['signature_id']
            if not (9200000 <= sid < 9300000):
                continue
            request = (event.get('modbus') or {}).get('request')
            if not request:
                continue
            ether = event.get('ether') or {}
            alerts.append(dict(sid=sid, ts_ns=_time_ns(event['timestamp']), src=event.get('src_ip'),
                               sport=event.get('src_port'), dst=event.get('dest_ip'),
                               dport=event.get('dest_port'), transaction=request.get('transaction_id'),
                               smac=(ether.get('src_mac') or '').lower() or None,
                               flow=event.get('flow_id'), tx=event.get('tx_id'),
                               pcap_cnt=event.get('pcap_cnt')))
    return alerts


def match_alerts(writes, alerts, tolerance_ns=2_000_000_000):
    """Group alerts into Suricata transactions, then match each to exactly one write.

    Identity is the 5-tuple plus Modbus transaction ID (and source MAC when EVE logs
    it), never wall-clock time: Windows Suricata 8.0.8 printed local time with the wrong
    UTC offset, shifting every alert by an hour. When an identity repeats, the PCAP
    packet number (pcap_cnt) picks the latest write at or before the alert's packet;
    only if pcap_cnt is missing does a timestamp fallback with a measured offset apply.
    """
    index = defaultdict(list)
    for w in writes:
        index[(w['src'], w['sport'], w['dst'], w['dport'], w['transaction'])].append(w)
    transactions = defaultdict(list)
    for a in alerts:
        transactions[(a['flow'], a['tx'], a['smac'])].append(a)
    outcome = Counter()
    offsets = []
    pending = []
    for group in transactions.values():
        first = group[0]
        candidates = index[(first['src'], first['sport'], first['dst'], first['dport'], first['transaction'])]
        if first['smac']:
            candidates = [w for w in candidates if w['smac'] == first['smac']]
        counts = [a.get('pcap_cnt') for a in group if a.get('pcap_cnt') is not None]
        if len(candidates) > 1 and counts and all(w.get('packet') for w in candidates):
            before = [w for w in candidates if w['packet'] <= min(counts)]
            candidates = [max(before, key=lambda w: w['packet'])] if before else []
        if len(candidates) == 1:
            _attach(candidates[0], group)
            offsets.append(first['ts_ns'] - candidates[0]['ts_ns'])
            outcome['matched'] += 1
        elif not candidates:
            outcome['unmatched'] += 1
        else:
            pending.append((group, candidates))
    offset = sorted(offsets)[len(offsets) // 2] if offsets else 0
    for group, candidates in pending:
        near = [w for w in candidates if abs(w['ts_ns'] + offset - group[0]['ts_ns']) <= tolerance_ns]
        if len(near) == 1:
            _attach(near[0], group)
            outcome['matched_by_time'] += 1
        else:
            outcome['ambiguous'] += 1
    for w in writes:
        sids = w.get('suricata_sids', set())
        w['suricata_observed'] = any(s >= 9290000 for s in sids)
        w['suricata_flagged'] = any(s < 9290000 for s in sids)
        w['suricata_sids'] = sorted(sids)
    result = dict(outcome)
    result['median_eve_clock_offset_seconds'] = round(offset / 1e9, 3)
    return result


def _attach(write, group):
    write.setdefault('suricata_sids', set()).update(a['sid'] for a in group)


# ---------------------------------------------------------------- scoring

def score(writes, policy, with_suricata=False):
    for w in writes:
        if w['status'] != 'complete':
            w['checker'] = dict(verdict='unassessed', reasons=[w['status']], violations=[])
        else:
            w['checker'] = evaluate(to_request(w), w['src'], w['dst'], policy)
    table = defaultdict(Counter)
    reasons = defaultdict(Counter)
    for w in writes:
        verdict = w['checker']['verdict']
        table[w['truth']][verdict] += 1
        for reason in w['checker']['reasons']:
            reasons[w['truth']][reason] += 1
        if with_suricata:
            table[w['truth']]['suricata_flagged' if w['suricata_flagged'] else 'suricata_not_flagged'] += 1
            if not w['suricata_observed'] and not w['suricata_flagged']:
                table[w['truth']]['suricata_no_record'] += 1

    def binary(flag):
        scored = [w for w in writes if w['truth'] in POSITIVE + NEGATIVE and w['status'] == 'complete'
                  and w['checker']['verdict'] != 'unassessed']
        result = Counter()
        for w in scored:
            positive = w['truth'] in POSITIVE
            result[('tp' if flag(w) else 'fn') if positive else ('fp' if flag(w) else 'tn')] += 1
        for name in POSITIVE:
            hits = [w for w in scored if w['truth'] == name]
            result[f'recall_{name}'] = f"{sum(map(flag, hits))}/{len(hits)}"
        return dict(result)

    summary = dict(classes={k: dict(v) for k, v in sorted(table.items())},
                   reasons={k: dict(v) for k, v in sorted(reasons.items())},
                   checker=binary(lambda w: w['checker']['verdict'] == 'policy_violation'))
    if with_suricata:
        summary['suricata'] = binary(lambda w: w['suricata_flagged'])
        both = [w for w in writes if w['status'] == 'complete' and w['checker']['verdict'] != 'unassessed'
                and w['suricata_observed']]
        summary['agreement_on_observed_writes'] = dict(
            observed=len(both),
            disagree=sum((w['checker']['verdict'] == 'policy_violation') != w['suricata_flagged'] for w in both))
    return summary


# ---------------------------------------------------------------- synthetic captures

def build_pcap(path, sessions, start_ns=1_700_000_000_000_000_000):
    """Write a classic Ethernet PCAP. Each session: dict(src, dst, sport, adus, smac?, dmac?).

    Each session gets a handshake, one segment per ADU and a minimal reply, so both
    our extractor and Suricata's app-layer see complete connections.
    """
    out = bytearray(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    clock = [start_ns]

    def frame(smac, dmac, src, dst, sport, dport, seq, ack, flags, payload=b''):
        tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0,
                         bytes(map(int, src.split('.'))), bytes(map(int, dst.split('.'))))
        checksum = _checksum(ip)
        ip = ip[:10] + struct.pack('!H', checksum) + ip[12:]
        data = bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + ip + tcp
        clock[0] += 1_000_000
        seconds, nanos = divmod(clock[0], 1_000_000_000)
        out.extend(struct.pack('<IIII', seconds, nanos // 1000, len(data), len(data)) + data)

    for s in sessions:
        smac = s.get('smac', docker_mac(s['src']))
        dmac = s.get('dmac', docker_mac(s['dst']))
        cs, ss = 1000, 5000
        frame(smac, dmac, s['src'], s['dst'], s['sport'], 502, cs, 0, 0x02)
        frame(dmac, smac, s['dst'], s['src'], 502, s['sport'], ss, cs + 1, 0x12)
        cs += 1
        ss += 1
        frame(smac, dmac, s['src'], s['dst'], s['sport'], 502, cs, ss, 0x10)
        for adu in s['adus']:
            frame(smac, dmac, s['src'], s['dst'], s['sport'], 502, cs, ss, 0x18, adu)
            cs += len(adu)
            reply = adu[:4] + struct.pack('!H', 6) + adu[6:12] if adu[7] == 16 else adu
            frame(dmac, smac, s['dst'], s['src'], 502, s['sport'], ss, cs, 0x18, reply)
            ss += len(reply)
        frame(smac, dmac, s['src'], s['dst'], s['sport'], 502, cs, ss, 0x11)
        frame(dmac, smac, s['dst'], s['src'], 502, s['sport'], ss, cs + 1, 0x11)
        frame(smac, dmac, s['src'], s['dst'], s['sport'], 502, cs + 1, ss + 1, 0x10)
    with open(path, 'wb') as file:
        file.write(out)


def _checksum(data):
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def fc16(transaction, address, words, unit=1):
    pdu = struct.pack('!BHHB', 16, address, len(words), 2 * len(words)) + struct.pack('!' + 'H' * len(words), *words)
    return protocol.frame(transaction, unit, pdu)


def fc06(transaction, address, value, unit=1):
    return protocol.frame(transaction, unit, struct.pack('!BHH', 6, address, value))


def tag_words(value, scale=10000):
    return list(divmod(round(value * scale), 65536))


CALIBRATION = [
    # (name, src, dst, adu builder args)
    ('allowed tank max 7', '192.168.0.22', '192.168.0.11', ('fc16', 8, 7)),
    ('attacker source', '192.168.0.41', '192.168.0.11', ('fc16', 8, 7)),
    ('HMI1 source', '192.168.0.21', '192.168.0.11', ('fc16', 8, 7)),
    ('mode 4', '192.168.0.22', '192.168.0.11', ('fc16', 2, 4)),
    ('mode 2 allowed', '192.168.0.23', '192.168.0.11', ('fc16', 12, 2)),
    ('mode 7 high word 1', '192.168.0.22', '192.168.0.11', ('fc16', 2, 7)),
    ('mode 1.5', '192.168.0.22', '192.168.0.12', ('fc16', 18, 1.5)),
    ('tank max 10 boundary', '192.168.0.22', '192.168.0.11', ('fc16', 8, 10)),
    ('tank max 12 two-word', '192.168.0.22', '192.168.0.11', ('fc16', 8, 12)),
    ('tank max 25 high word', '192.168.0.22', '192.168.0.11', ('fc16', 8, 25)),
    ('bottle max 2.5', '192.168.0.23', '192.168.0.12', ('fc16', 22, 2.5)),
    ('bottle max 1.8 allowed', '192.168.0.23', '192.168.0.12', ('fc16', 22, 1.8)),
    ('status tag 0 not writable', '192.168.0.22', '192.168.0.11', ('fc16', 0, 1)),
    ('input tag 2 not writable', '192.168.0.22', '192.168.0.11', ('fc16', 4, 5)),
    ('FC06 partial write', '192.168.0.22', '192.168.0.11', ('fc06', 9, 7)),
]


def calibration_sessions():
    sessions = []
    for number, (name, src, dst, (kind, address, value)) in enumerate(CALIBRATION, 1):
        adu = fc16(number, address, tag_words(value)) if kind == 'fc16' else fc06(number, address, value)
        sessions.append(dict(name=name, src=src, dst=dst, sport=40000 + number, adus=[adu]))
    return sessions
