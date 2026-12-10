"""Dependency-free PCAP/PCAPNG reading, IPv4/TCP parsing and directional reassembly.

Used for large public captures where per-packet tshark calls are too slow. The
reassembler keys each direction by MAC pair as well as the TCP 4-tuple, so an
ARP-spoofing relay (same 4-tuple and sequence numbers, different L2 path) stays a
separate leg instead of being treated as a retransmission of the original.
"""
import struct

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_LINUX_SLL2 = 276


def iter_packets(path):
    """Yield (timestamp_ns, linktype, frame_bytes) from classic PCAP or PCAPNG."""
    with open(path, 'rb') as file:
        magic = file.read(4)
        if magic == b'\x0a\x0d\x0d\x0a':
            yield from _iter_pcapng(file, magic)
            return
        table = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
                 b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}
        if magic not in table:
            raise ValueError('Not a PCAP or PCAPNG file')
        endian, multiplier = table[magic]
        header = file.read(20)
        linktype = struct.unpack(endian + 'HHiIII', header)[5] & 0x0FFFFFFF
        record = struct.Struct(endian + 'IIII')
        while True:
            raw = file.read(16)
            if len(raw) < 16:
                return
            seconds, fraction, captured, _ = record.unpack(raw)
            data = file.read(captured)
            if len(data) < captured:
                return
            yield seconds * 1_000_000_000 + fraction * multiplier, linktype, data


def iter_pcap_from(path, offset=None):
    """Classic PCAP only: yield (timestamp_ns, linktype, frame, next_offset) from a byte offset.

    Lets a long extraction stop and resume (the offset is a record boundary).
    """
    with open(path, 'rb') as file:
        magic = file.read(4)
        table = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
                 b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}
        if magic not in table:
            raise ValueError('Resumable reading supports classic PCAP only')
        endian, multiplier = table[magic]
        linktype = struct.unpack(endian + 'HHiIII', file.read(20))[5] & 0x0FFFFFFF
        position = offset or 24
        file.seek(position)
        record = struct.Struct(endian + 'IIII')
        while True:
            raw = file.read(16)
            if len(raw) < 16:
                return
            seconds, fraction, captured, _ = record.unpack(raw)
            data = file.read(captured)
            if len(data) < captured:
                return
            position += 16 + captured
            yield seconds * 1_000_000_000 + fraction * multiplier, linktype, data, position


def _iter_pcapng(file, magic):
    interfaces = []
    endian = '<'
    block = magic
    while block:
        if len(block) < 4:
            return
        if block == b'\x0a\x0d\x0d\x0a':
            raw = file.read(8)
            if len(raw) < 8:
                return
            endian = '<' if raw[4:8] == b'\x4d\x3c\x2b\x1a' else '>'
            length = struct.unpack(endian + 'I', raw[:4])[0]
            file.read(length - 12)
            interfaces = []
        else:
            kind = struct.unpack(endian + 'I', block)[0]
            raw = file.read(4)
            if len(raw) < 4:
                return
            length = struct.unpack(endian + 'I', raw)[0]
            body = file.read(length - 8)
            if len(body) < length - 8:
                return
            body = body[:-4]
            if kind == 1:
                linktype = struct.unpack(endian + 'H', body[:2])[0]
                interfaces.append([linktype, 1000])
                offset = 8
                while offset + 4 <= len(body):
                    code, size = struct.unpack(endian + 'HH', body[offset:offset + 4])
                    if code == 0:
                        break
                    if code == 9 and size >= 1:
                        resolution = body[offset + 4]
                        if resolution & 0x80:
                            raise ValueError('Binary pcapng timestamp resolution is not supported')
                        interfaces[-1][1] = 10 ** (9 - resolution) if resolution <= 9 else None
                    offset += 4 + size + (-size % 4)
            elif kind == 6:
                interface, high, low, captured = struct.unpack(endian + 'IIII', body[:16])
                linktype, multiplier = interfaces[interface]
                if multiplier is None:
                    raise ValueError('pcapng timestamp resolution finer than nanoseconds')
                yield ((high << 32) | low) * multiplier, linktype, body[20:20 + captured]
            elif kind == 3:
                captured = struct.unpack(endian + 'I', body[:4])[0]
                yield None, interfaces[0][0], body[4:4 + captured]
        block = file.read(4)


def mac(raw):
    return ':'.join(f'{b:02x}' for b in raw)


def parse_tcp(linktype, data):
    """Return a dict for an IPv4/TCP frame, or None for anything else."""
    smac = dmac = None
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        dmac, smac = mac(data[0:6]), mac(data[6:12])
        ethertype, offset = struct.unpack('!H', data[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:
            ethertype, offset = struct.unpack('!H', data[offset + 2:offset + 4])[0], offset + 4
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        if struct.unpack('!H', data[2:4])[0] == 1 and struct.unpack('!H', data[4:6])[0] == 6:
            smac = mac(data[6:12])
        ethertype, offset = struct.unpack('!H', data[14:16])[0], 16
    elif linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None
        ethertype = struct.unpack('!H', data[0:2])[0]
        if struct.unpack('!H', data[8:10])[0] == 1 and data[11] == 6:
            smac = mac(data[12:18])
        offset = 20
    elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
        ethertype, offset = 0x0800, 0
    else:
        return None
    if ethertype != 0x0800 or len(data) < offset + 20:
        return None
    ip = data[offset:]
    if ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    header = (ip[0] & 0x0F) * 4
    total = struct.unpack('!H', ip[2:4])[0]
    if struct.unpack('!H', ip[6:8])[0] & 0x3FFF:
        return None  # IP fragments are not reassembled; counted by the caller as skipped
    ip = ip[:total] if total >= header else ip
    tcp = ip[header:]
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack('!HHI', tcp[:8])
    flags = tcp[13]
    payload = tcp[(tcp[12] >> 4) * 4:]
    return dict(smac=smac, dmac=dmac, src='.'.join(map(str, ip[12:16])),
                dst='.'.join(map(str, ip[16:20])), sport=sport, dport=dport,
                seq=seq, syn=bool(flags & 0x02), payload=bytes(payload))


class DirectionalReassembler:
    """Ordered bytes for one TCP direction and L2 leg.

    Duplicates are dropped, overlaps keep the first bytes seen, out-of-order data
    waits for the gap to fill. If a gap never fills, the leg resynchronises at the
    next segment and the caller is told so it can reset any framing state.
    """
    MAX_PENDING = 64

    def __init__(self):
        self.next = None
        self.pending = {}
        self.duplicates = 0
        self.overlaps = 0
        self.gaps = 0

    def push(self, seq, payload, syn=False):
        """Return a list of (bytes, resync_before) chunks now in order."""
        if syn:
            self.next = (seq + 1) & 0xFFFFFFFF
            return []
        if not payload:
            return []
        if self.next is None:
            self.next = seq
        out = []
        ahead = (seq - self.next) & 0xFFFFFFFF
        if ahead >= 0x80000000:
            behind = 0x100000000 - ahead
            if behind >= len(payload):
                self.duplicates += 1
                return []
            self.overlaps += 1
            payload, seq = payload[behind:], self.next
            ahead = 0
        if ahead:
            self.pending.setdefault(seq, payload)
            if len(self.pending) <= self.MAX_PENDING:
                return []
            self.gaps += 1
            first = min(self.pending, key=lambda s: (s - self.next) & 0xFFFFFFFF)
            self.next = first
            out.append((b'', True))
        else:
            out.append((payload, False))
            self.next = (seq + len(payload)) & 0xFFFFFFFF
        while True:
            if self.next in self.pending:
                data = self.pending.pop(self.next)
                out.append((data, False))
                self.next = (self.next + len(data)) & 0xFFFFFFFF
                continue
            moved = False
            for s in list(self.pending):
                distance = (s - self.next) & 0xFFFFFFFF
                if distance >= 0x80000000:
                    data = self.pending.pop(s)
                    behind = 0x100000000 - distance
                    if behind < len(data):
                        self.overlaps += 1
                        self.pending[self.next] = data[behind:]
                        moved = True
                        break
                    self.duplicates += 1
            if not moved:
                break
        return [chunk for chunk in out if chunk[0] or chunk[1]]

    def unfilled(self):
        return len(self.pending)
