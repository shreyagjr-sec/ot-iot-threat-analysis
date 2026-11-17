"""Neutral CIC log/MBAP preflight helpers. No policy evaluation or detector calls."""
from collections import Counter
import calendar
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import ipaddress
from pathlib import Path
import re
import struct


def epoch_ns(text):
    return int(Decimal(text) * 1_000_000_000)


def csv_timestamp_ns(text):
    text = text.strip()
    if not re.match(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}', text):
        raise ValueError('Full ISO date and time required; no guessed date/hour/timezone offset')
    fraction = re.search(r'\.(\d+)', text)
    if fraction and len(fraction[1]) > 6:
        raise ValueError('CSV precision above microseconds requires an explicitly reviewed parser')
    stamp = datetime.fromisoformat(text.replace('Z', '+00:00'))
    assumed_utc = stamp.tzinfo is None
    stamp = stamp.replace(tzinfo=timezone.utc) if assumed_utc else stamp.astimezone(timezone.utc)
    return calendar.timegm(stamp.utctimetuple())*1_000_000_000 + stamp.microsecond*1000, assumed_utc


def integer(text):
    text = text.strip()
    return int(text, 16) if text.lower().startswith('0x') else int(text, 10)


def read_logs(path):
    path = Path(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    parsed, errors = [], []
    with path.open(newline='', encoding='utf-8-sig') as file:
        reader = csv.DictReader(file)
        fields = {re.sub('[^a-z]', '', name.lower()): name for name in reader.fieldnames or []}
        required = ('timestamp', 'targetip', 'attack', 'transactionid')
        if any(name not in fields for name in required):
            raise ValueError(f'Unrecognized log schema: {reader.fieldnames}')
        for line, original in enumerate(reader, 2):
            try:
                def value(key):
                    return (original.get(fields.get(key, '')) or '').strip()
                stamp, assumed = csv_timestamp_ns(value('timestamp'))
                transaction = integer(value('transactionid'))
                if not 0 <= transaction <= 65535:
                    raise ValueError('Transaction ID outside unsigned 16-bit range')
                target = str(ipaddress.IPv4Address(value('targetip')))
                entry = dict(log_id=f'{digest}:{line}', line=line, timestamp_ns=stamp,
                    target=target, transaction=transaction, attack=value('attack'),
                    raw_timestamp=value('timestamp'), naive_timestamp_assumed_utc=assumed)
                for name in ('unit', 'function'):
                    if value(name):
                        entry[name] = integer(value(name))
                if value('sourceip'):
                    entry['source'] = str(ipaddress.IPv4Address(value('sourceip')))
                parsed.append(entry)
            except (ValueError, TypeError) as error:
                errors.append(dict(line=line, raw=original, error=str(error)))
    identities = Counter((r['timestamp_ns'], r['target'], r['transaction'], r['attack'],
                          r.get('source'), r.get('unit'), r.get('function')) for r in parsed)
    return dict(rows=parsed, errors=errors, exact_duplicate_rows=sum(n-1 for n in identities.values()))


def neutral_frames(data):
    """MBAP envelope inspection, preserving occurrences; does not decode requests."""
    observations, offset = [], 0
    while offset < len(data):
        tail = data[offset:]
        if len(tail) < 7:
            observations.append(dict(offset=offset, raw_hex=tail.hex(), status='incomplete', error='Partial MBAP header'))
            break
        transaction, protocol, length, unit = struct.unpack('!HHHB', tail[:7])
        header = dict(offset=offset, transaction=transaction, unit=unit)
        if protocol != 0 or not 2 <= length <= 254:
            observations.append(dict(header, raw_hex=tail.hex(), status='invalid_framing', error='Invalid MBAP protocol/length; no resynchronization guessed'))
            break
        size = length+6
        if len(tail) < size:
            observations.append(dict(header, raw_hex=tail.hex(), status='incomplete', error='Truncated ADU'))
            break
        observations.append(dict(header, raw_hex=tail[:size].hex(), function=tail[7], status='complete'))
        offset += size
    return observations


def match_logs(logs, requests, offset_seconds=0, tolerance_ms=500):
    """Strict bipartite one-to-one association; no nearest-neighbor guessing."""
    candidates = {}
    reverse = Counter()
    for log in logs:
        selected = [r['observation_id'] for r in requests if r.get('status') == 'complete'
                    and r.get('timestamp_ns') is not None
                    and r['target'] == log['target'] and r['transaction'] == log['transaction']
                    and abs(r['timestamp_ns'] + offset_seconds*1_000_000_000-log['timestamp_ns']) <= tolerance_ms*1_000_000
                    and all(log.get(key) is None or log[key] == r.get(key) for key in ('source', 'unit', 'function'))]
        candidates[log['log_id']] = selected
        reverse.update(selected)
    checks = []
    for log in logs:
        selected = candidates[log['log_id']]
        status = ('unmatched' if not selected else 'matched' if len(selected) == 1 and reverse[selected[0]] == 1 else 'ambiguous')
        checks.append(dict(log_id=log['log_id'], status=status, candidates=selected))
    return checks


def alignment_candidates(logs, requests, protocol):
    results = []
    for offset in protocol['alignment']['offset_candidates_seconds']:
        checks = match_logs(logs, requests, offset, protocol['alignment']['tolerance_ms'])
        matched = sum(check['status'] == 'matched' for check in checks)
        results.append(dict(offset_seconds=offset, anchors=len(logs), matched=matched,
            ambiguous=sum(check['status'] == 'ambiguous' for check in checks),
            eligible=(len(logs) >= protocol['alignment']['minimum_calibration_anchors']
                      and matched/len(logs) >= protocol['alignment']['required_unique_match_fraction'])))
    eligible = [row['offset_seconds'] for row in results if row['eligible']]
    return dict(candidates=results, selected_offset_seconds=eligible[0] if len(eligible) == 1 else None,
                status='validated' if len(eligible) == 1 else 'alignment_unresolved')
