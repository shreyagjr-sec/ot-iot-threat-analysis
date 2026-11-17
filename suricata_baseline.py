"""Freeze and run an offline, transaction-level Suricata comparison on saved PCAPs."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid

from evaluate_capture_coverage import make_capture
from otlab.policy import validate
from verify_capture import observe_stream, reconstruct_capture

ROOT = Path(__file__).resolve().parent
REVIEW = ROOT / 'docs/evidence/suricata-baseline'
TShark = Path(r'E:\Wireshark\tshark.exe')
EXE = ROOT / 'runtime/tools/suricata/image/PFiles/Suricata/suricata.exe'
RULES = ROOT / 'config/suricata-baseline.rules'
CONFIG = ROOT / 'config/suricata-baseline.yaml'
REASONS = {9100001: 'unapproved_source', 9100011: 'unapproved_source',
           9100002: 'register_not_allowed', 9100012: 'register_not_allowed',
           9100003: 'out_of_range', 9100013: 'out_of_range',
           9100004: 'out_of_range', 9100014: 'out_of_range'}
# Authored scenario mapping, independent of evaluate()/Suricata output.
LEGACY = {
    'normal_start': [], 'normal_speed': [], 'lower_boundary': [], 'upper_boundary': [],
    'unapproved_source': ['unapproved_source'], 'excess_speed': ['out_of_range'],
    'invalid_run_command': ['out_of_range'], 'combined_violation': ['out_of_range', 'unapproved_source'],
    'valid_multiple': [], 'invalid_multiple': ['out_of_range'],
    'read_only_register_write': ['register_not_allowed'], 'normal_read': None,
    'unconfigured_unit': None, 'normal_stop': [],
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def prepare():
    """No detector runs here. Existing authored labels and request bytes are frozen."""
    if (REVIEW / 'freeze.json').exists():
        raise FileExistsError('Freeze already exists; do not overwrite after evaluation')
    datasets = []
    for name, folder in [('legacy', 'runtime/capture-validation'),
                         ('sequential', 'runtime/persistent-capture/sequential'),
                         ('pipelined', 'runtime/persistent-capture/pipelined')]:
        folder = ROOT / folder
        port = json.loads((folder / 'summary.json').read_text())['capture_port']
        events = [json.loads(line) for line in (folder / 'events.jsonl').read_text().splitlines()]
        rows = []
        for stream, source, endpoint, request_data, _ in reconstruct_capture(folder / 'traffic.pcapng', TShark, port):
            # Only frame bytes are used to attach authored labels before execution.
            from verify_capture import split_frames
            frames, errors = split_frames(request_data)
            if errors:
                raise AssertionError('Unexpected framing in saved positive/negative capture')
            for index, raw in enumerate(frames):
                matches = [e for e in events if e['request_hex'] == raw.hex()
                           and (e['source'][0] if isinstance(e['source'], list) else e['source']) == source]
                if not matches:
                    raise AssertionError('No authored scenario for captured bytes')
                event = matches[0]
                events.remove(event)
                case = event.get('case', f"speed_{event['speed']}" if 'speed' in event else '')
                reasons = LEGACY[case] if name == 'legacy' else ['out_of_range'] if event['speed'] == 101 else []
                rows.append(dict(stream=stream, index=index, source=source, source_port=endpoint[1],
                                 request_hex=raw.hex(), case=case, expected_reasons=reasons,
                                 comparable=reasons is not None,
                                 exclusion=None if reasons is not None else 'read or unconfigured unit outside policy scoring'))
        if events:
            raise AssertionError('Unmatched authored scenarios')
        datasets.append(dict(name=name, capture=str((folder / 'traffic.pcapng').relative_to(ROOT)),
                             capture_sha256=sha(folder / 'traffic.pcapng'), port=port, expected=rows))
    coverage_spec = json.loads((ROOT / 'docs/evidence/coverage-expected.json').read_text())
    rows = []
    for stream, spec in enumerate(coverage_spec['streams']):
        for index, (raw, outcome) in enumerate(zip(spec['requests'], spec['expected'])):
            comparable = outcome['kind'] == 'decoded'
            reasons = (['out_of_range'] if outcome['verdict'] == 'policy_violation' else []) if comparable else None
            rows.append(dict(stream=stream, index=index, source='127.0.0.2', source_port=41000+stream,
                             request_hex=raw, case=f"{spec['name']}:{index}", expected_reasons=reasons,
                             comparable=comparable, exclusion=None if comparable else outcome['kind']))
    capture = ROOT / 'runtime/coverage-evaluation/traffic.pcap'
    datasets.append(dict(name='edge_cases', capture=str(capture.relative_to(ROOT)),
                         capture_sha256=sha(capture), port=15020, expected=rows))
    # Separate calibration, authored before final results and never used to tune final rules.
    calibration_spec = {'streams': [dict(requests=[raw], responses=[raw]) for raw in (
        '000100000006010600000002', '000200000006010600010065',
        '000300000006010600010064', '000400000006010600020001')]}
    calibration = ROOT / 'runtime/suricata-calibration/traffic.pcap'
    calibration.parent.mkdir(parents=True, exist_ok=True)
    make_capture(calibration_spec, calibration)
    calibration_rows = [dict(stream=i, index=0, source='127.0.0.2', source_port=41000+i,
                             request_hex=s['requests'][0], case=case, expected_reasons=reasons,
                             comparable=True, exclusion=None)
                        for i, (s, case, reasons) in enumerate(zip(calibration_spec['streams'],
                            ('wire0_run2', 'wire1_speed101', 'wire1_speed100', 'wire2_forbidden'),
                            (['out_of_range'], ['out_of_range'], [], ['register_not_allowed'])))]
    datasets.insert(0, dict(name='address_calibration', capture=str(calibration.relative_to(ROOT)),
                           capture_sha256=sha(calibration), port=15020, expected=calibration_rows))
    mapping = dict(policy='config/conveyor-policy.json', policy_sha256=sha(ROOT / 'config/conveyor-policy.json'),
        allowed_sources=['127.0.0.2'], configured_unit=1, wire_to_rule_address_offset=1,
        registers={'0': {'suricata_address': 1, 'values': [0, 1]}, '1': {'suricata_address': 2, 'values': [0, 100]}},
        rule_reasons=REASONS, coverage_sids=[9190003, 9190006, 9190016, 9190022],
        common_scope='Complete valid FC06 and FC16 requests, unit 1, IPv4 loopback destination',
        exclusions=['FC03 read, other units, unsupported FC22 and incomplete ADUs have no equivalent binary policy verdict',
                    'FC22 observer is coverage only; not a policy rule',
                    'Wire address 65535 maps to 65536 beyond Suricata u16 rule address range: not claimed equivalent',
                    'Response correlation/physical execution are not scored by request-only policy rules'],
        alert_count_semantics='Raw policy SIDs and unique policy-alerted transactions reported separately; observers excluded',
        matching='Client endpoint, MBAP transaction ID, function, unit, then occurrence ordered by Suricata internal tx_id; never deduplicate wire transaction ID',
        source='https://docs.suricata.io/en/suricata-8.0.8/rules/modbus-keyword.html')
    write(REVIEW / 'mapping.json', mapping)
    write(REVIEW / 'expected.json', dict(datasets=datasets))
    frozen_paths = [RULES, CONFIG, ROOT / 'config/conveyor-policy.json', REVIEW / 'mapping.json', REVIEW / 'expected.json']
    write(REVIEW / 'freeze.json', dict(created_utc=datetime.now(timezone.utc).isoformat(),
          files={str(p.relative_to(ROOT)): sha(p) for p in frozen_paths},
          rule_changes_after_final_execution='Forbidden; any revision requires a separate experiment'))
    print('Frozen mapping, rules, configuration, expected outcomes and PCAP hashes.')


def check_freeze():
    frozen = json.loads((REVIEW / 'freeze.json').read_text())
    for path, expected in frozen['files'].items():
        if sha(ROOT / path) != expected:
            raise AssertionError(f'Frozen input changed: {path}')
    mapping = json.loads((REVIEW / 'mapping.json').read_text())
    if {int(key): value for key, value in mapping['rule_reasons'].items()} != REASONS:
        raise AssertionError('Comparison SID mapping differs from frozen mapping')
    expected = json.loads((REVIEW / 'expected.json').read_text())
    for dataset in expected['datasets']:
        if sha(ROOT / dataset['capture']) != dataset['capture_sha256']:
            raise AssertionError('Saved capture changed')
    return expected['datasets']


def execute(exe, args, folder, name):
    env = os.environ.copy()
    env['PATH'] = r'C:\Windows\System32\Npcap;' + env.get('PATH', '')
    env['TEMP'] = env['TMP'] = str(ROOT / 'runtime/tmp')
    args = list(map(str, args))
    if '-c' in args:
        for key, value in json.loads((REVIEW / 'execution-options.json').read_text()).items():
            args.extend(['--set', f'{key}={value}'])
    cmd = [str(exe), *args]
    result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    (folder / f'{name}.txt').write_text(result.stdout + result.stderr, encoding='utf-8')
    write(folder / f'{name}-command.json', dict(argv=cmd, returncode=result.returncode))
    if result.returncode:
        raise RuntimeError(f'{name} failed ({result.returncode}); see {folder}')
    return result.stdout


def run(exe=EXE):
    datasets = check_freeze()
    output = ROOT / 'runtime' / f'suricata-comparison-{uuid.uuid4().hex[:10]}'
    output.mkdir(parents=True)
    version = execute(exe, ['-V'], output, 'version')
    execute(exe, ['--build-info'], output, 'build-info')
    execute(exe, ['-T', '-c', CONFIG, '-S', RULES, '-l', output, '--runmode', 'single'], output, 'validate')
    policy = validate(json.loads((ROOT / 'config/conveyor-policy.json').read_text()))
    def process(dataset):
        capture = ROOT / dataset['capture']
        folder = output / dataset['name']
        folder.mkdir()
        execute(exe, ['-c', CONFIG, '-S', RULES, '-r', capture, '-l', folder,
                      '--runmode', 'single', '-k', 'none'], folder, 'suricata')
        events = [json.loads(line) for line in (folder / 'eve.json').read_text().splitlines() if line.strip()]
        report = compare(dataset, capture, events, policy)
        report['eve_sha256'] = sha(folder / 'eve.json')
        report['engine_command'] = json.loads((folder / 'suricata-command.json').read_text())
        write(folder / 'comparison.json', report)
        return report
    calibration = process(datasets[0])
    expected_calibration_sids = [[9100003], [9100004], [], [9100002]]
    actual_calibration_sids = [[sid for sid in row['suricata']['sids'] if sid in REASONS]
                               for row in calibration['transactions']]
    if actual_calibration_sids != expected_calibration_sids or calibration['counts']['custom_incorrect']:
        raise AssertionError('Address calibration failed; final captures were not run')
    with ThreadPoolExecutor(max_workers=4) as pool:
        reports = [calibration, *pool.map(process, datasets[1:])]
    return save_report(exe, output, version, reports)


def save_report(exe, output, version, reports):
    check_freeze()
    calibration_sids = [[sid for sid in row['suricata']['sids'] if sid in REASONS]
                        for row in reports[0]['transactions']]
    if calibration_sids != [[9100003], [9100004], [], [9100002]]:
        raise AssertionError('Preserved calibration evidence does not verify the address mapping')
    report = dict(created_utc=datetime.now(timezone.utc).isoformat(), runtime=str(exe), version=version.strip(),
                  executable_sha256=sha(exe), frozen_manifest_sha256=sha(REVIEW / 'freeze.json'),
                  output=str(output), datasets=reports)
    report['final_counts'] = dict(Counter({k: sum(r['counts'][k] for r in reports[1:])
                                          for k in reports[1]['counts']}))
    report['calibration_passed'] = True
    write(output / 'results.json', report)
    write(REVIEW / 'results.json', report)
    print(json.dumps(dict(output=str(output), summaries=[dict(name=r['name'], counts=r['counts']) for r in reports]), indent=2))
    return report


def summarize(output, exe=EXE):
    """Re-read preserved EVE evidence without executing or changing either detector."""
    datasets = check_freeze()
    policy = validate(json.loads((ROOT / 'config/conveyor-policy.json').read_text()))
    reports = []
    for dataset in datasets:
        folder = output / dataset['name']
        events = [json.loads(line) for line in (folder / 'eve.json').read_text().splitlines() if line.strip()]
        report = compare(dataset, ROOT / dataset['capture'], events, policy)
        report['eve_sha256'] = sha(folder / 'eve.json')
        report['engine_command'] = json.loads((folder / 'suricata-command.json').read_text())
        write(folder / 'comparison.json', report)
        reports.append(report)
    return save_report(exe, output, (output / 'version.txt').read_text(), reports)


def compare(dataset, capture, events, policy):
    expected = {(e['stream'], e['index']): e for e in dataset['expected']}
    custom = {}
    duplicate_custom_ids = 0
    for stream, source, endpoint, requests, responses in reconstruct_capture(capture, TShark, dataset['port']):
        for item in observe_stream(requests, responses, source, policy)['observations']:
            duplicate_custom_ids += (stream, item['observation_index']) in custom
            custom[(stream, item['observation_index'])] = dict(item, source=source, source_port=endpoint[1])
    alerts = [e for e in events if e.get('event_type') == 'alert']
    groups = {}
    unmappable_alerts = []
    for event in alerts:
        sid = event['alert']['signature_id']
        if sid not in REASONS and sid not in (9190003, 9190006, 9190016, 9190022):
            continue
        modbus = event.get('modbus', {})
        request = modbus.get('request')
        internal_id = event.get('tx_id', modbus.get('id'))
        if not request or internal_id is None:
            unmappable_alerts.append(event)
            continue
        key = (event['flow_id'], internal_id)
        group = groups.setdefault(key, dict(source=event['src_ip'], source_port=event['src_port'],
            request=request, internal_id=internal_id, flow_id=event['flow_id'], sids=[]))
        group['sids'].append(sid)
    # Match occurrences, not merely the wire transaction ID. Internal IDs distinguish repeats.
    remaining = sorted(groups.values(), key=lambda g: (g['source_port'], g['internal_id']))
    rows = []
    for key, authored in expected.items():
        raw = bytes.fromhex(authored['request_hex'])
        candidates = [g for g in remaining if g['source'] == authored['source']
                      and g['source_port'] == authored['source_port']
                      and g['request'].get('transaction_id') == int.from_bytes(raw[:2], 'big')
                      and g['request'].get('unit_id') == raw[6]
                      and g['request'].get('function_raw') == raw[7]]
        group = candidates[0] if candidates else None
        if group:
            remaining.remove(group)
        own = custom.get(key)
        own_reasons = sorted(own['finding']['reasons']) if own else None
        suri_reasons = sorted({REASONS[sid] for sid in group['sids'] if sid in REASONS}) if group else None
        comparable = authored['comparable']
        expected_reasons = authored['expected_reasons']
        explanation = None
        if not comparable:
            explanation = f"Unsupported binary policy comparison: {authored['exclusion']}. Coverage is still counted; absence of a policy alert is not a benign verdict."
            if not group:
                explanation += ' Coverage disagreement: custom records the terminal partial ADU; Suricata emits no request-bearing transaction/observer for it.'
            elif group['request'].get('error_flags', 'NONE') != 'NONE':
                explanation += f" Suricata recognizes the function but marks request error_flags={group['request']['error_flags']}; the custom decoder does not support that function."
        elif not own or not group:
            explanation = ('Coverage disagreement: ' + ('custom observation missing. ' if not own else '') +
                           ('Suricata emitted no request-bearing observer/policy alert for this occurrence; this is unobserved, not a clean verdict. Inspect the saved EVE anomalies and flow application-protocol state.' if not group else ''))
        elif own_reasons != suri_reasons:
            explanation = f'Rule-reason disagreement: custom={own_reasons}, Suricata={suri_reasons}; frozen rules are retained unchanged.'
        rows.append(dict(case=authored['case'], stream=key[0], observation_index=key[1],
            request_hex=authored['request_hex'], comparable=comparable, expected_reasons=expected_reasons,
            custom=dict(reconstructed=own is not None, verdict=own['finding']['verdict'] if own else None,
                        reasons=own_reasons, response_status=own['status'] if own else None,
                        response_outcome=own['response_outcome'] if own else None),
            suricata=dict(reconstructed=group is not None, internal_tx_id=group['internal_id'] if group else None,
                          reasons=suri_reasons, sids=group['sids'] if group else [],
                          request_metadata=group['request'] if group else None),
            binary_agreement=(bool(own_reasons) == bool(suri_reasons)) if comparable and own and group else None,
            reason_agreement=(own_reasons == suri_reasons) if comparable and own and group else None,
            explanation=explanation))
    def incorrect_custom(row):
        return row['comparable'] and row['custom']['reconstructed'] and row['custom']['reasons'] != row['expected_reasons']
    def incorrect_suri(row):
        return row['comparable'] and row['suricata']['reconstructed'] and row['suricata']['reasons'] != row['expected_reasons']
    counts = dict(expected=len(expected), comparable=sum(r['comparable'] for r in rows),
        unsupported_comparisons=sum(not r['comparable'] for r in rows),
        custom_reconstructed=len(custom), custom_missed=sum(not r['custom']['reconstructed'] for r in rows),
        custom_duplicate_observation_ids=duplicate_custom_ids,
        custom_unassessed=sum(r['custom']['verdict'] == 'unassessed' for r in rows),
        custom_incorrect=sum(incorrect_custom(r) for r in rows),
        custom_alerted_transactions=sum(r['custom']['verdict'] == 'policy_violation' for r in rows),
        suricata_reconstructed=len(groups), suricata_missed=sum(not r['suricata']['reconstructed'] for r in rows),
        suricata_comparable_missed=sum(r['comparable'] and not r['suricata']['reconstructed'] for r in rows),
        suricata_unmatched_transactions=len(remaining), suricata_unmappable_alerts=len(unmappable_alerts),
        suricata_response_only_alert_records=sum(bool(e.get('modbus', {}).get('response')) and not e.get('modbus', {}).get('request') for e in unmappable_alerts),
        suricata_incorrect=sum(incorrect_suri(r) for r in rows),
        suricata_policy_alert_records=sum(e['alert']['signature_id'] in REASONS for e in alerts),
        suricata_observer_alert_records=sum(e['alert']['signature_id'] in (9190003, 9190006, 9190016, 9190022) for e in alerts),
        suricata_alerted_transactions=sum(bool(r['suricata']['reasons']) for r in rows),
        suricata_duplicate_sid_records=sum(len(g['sids'])-len(set(g['sids'])) for g in groups.values()),
        binary_disagreements=sum(r['binary_agreement'] is False for r in rows),
        reason_disagreements=sum(r['reason_agreement'] is False for r in rows),
        coverage_disagreements=sum(r['custom']['reconstructed'] != r['suricata']['reconstructed'] for r in rows))
    for engine in ('custom', 'suricata'):
        scored = [r for r in rows if r['comparable'] and r[engine]['reconstructed']]
        counts[engine + '_scored'] = len(scored)
        counts[engine + '_tp'] = sum(bool(r['expected_reasons']) and bool(r[engine]['reasons']) for r in scored)
        counts[engine + '_fp'] = sum(not r['expected_reasons'] and bool(r[engine]['reasons']) for r in scored)
        counts[engine + '_fn'] = sum(bool(r['expected_reasons']) and not r[engine]['reasons'] for r in scored)
        counts[engine + '_tn'] = sum(not r['expected_reasons'] and not r[engine]['reasons'] for r in scored)
    return dict(name=dataset['name'], capture=dataset['capture'], capture_sha256=sha(capture),
                counts=counts, transactions=rows, unmatched_suricata_transactions=remaining,
                unmappable_alerts=unmappable_alerts,
                response_comparison='Unsupported: rules compare attempted writes, not acknowledgement or execution. Response-only EVE alerts are never attached to requests.',
                anomalies=[e for e in events if e.get('event_type') == 'anomaly'],
                flows=[e for e in events if e.get('event_type') == 'flow'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'run', 'summarize'])
    parser.add_argument('--suricata', type=Path, default=EXE)
    parser.add_argument('--run-folder', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare()
    elif args.action == 'run':
        run(args.suricata)
    else:
        if not args.run_folder:
            parser.error('summarize requires --run-folder')
        summarize(args.run_folder.resolve(), args.suricata)
