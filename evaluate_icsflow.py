"""Evaluate the policy checker and Suricata on the public ICS-Flow dataset.

    python evaluate_icsflow.py all --inputs runtime/ics-flow/inputs

Steps (each can be run alone): rules, extract, suricata, score. Outputs go to a new
runtime/ics-flow/run-<hash> folder; raw inputs are never modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pickle
import platform
import subprocess
import sys
import time

from otlab import icsflow

ROOT = Path(__file__).resolve().parent
POLICY = ROOT / 'config' / 'icsflow-policy.json'
RULES = ROOT / 'config' / 'icsflow-suricata.rules'
YAML = ROOT / 'config' / 'icsflow-suricata.yaml'
SURICATA_IMAGE = ROOT / 'runtime' / 'tools' / 'suricata' / 'image'
CODE = [ROOT / 'otlab' / 'icsflow.py', ROOT / 'otlab' / 'pcapio.py', ROOT / 'otlab' / 'protocol.py',
        Path(__file__).resolve()]


def sha(path, chunk=1 << 20):
    digest = hashlib.sha256()
    with open(path, 'rb') as file:
        while block := file.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, default=sorted) + '\n', encoding='utf-8')


def find_inputs(folder):
    files = sorted(p for p in Path(folder).rglob('*') if p.is_file())
    pcaps = [p for p in files if p.suffix.lower() in ('.pcap', '.pcapng', '.cap')]
    attack_logs = []
    for p in files:
        if p.suffix.lower() not in ('.csv', '.txt') or p.stat().st_size > 5_000_000:
            continue
        try:
            icsflow.read_attack_log(p)
            attack_logs.append(p)
        except Exception:
            continue
    named = [p for p in attack_logs if 'attack' in p.name.lower()]
    return files, pcaps, named or attack_logs


def cmd_rules(args):
    text, notes = icsflow.suricata_rules(icsflow.load_policy(POLICY))
    RULES.write_text(text, encoding='utf-8')
    folder = ROOT / 'runtime' / 'ics-flow' / 'calibration'
    folder.mkdir(parents=True, exist_ok=True)
    sessions = icsflow.calibration_sessions()
    icsflow.build_pcap(folder / 'calibration.pcap', sessions)
    dump(folder / 'sessions.json', [dict(name=s['name'], src=s['src'], dst=s['dst'], sport=s['sport'])
                                    for s in sessions])
    print(f'Wrote {RULES.name} ({text.count("alert ")} rules) and calibration.pcap ({len(sessions)} cases)')
    for note in notes:
        print(f"  sid {note['sid']}: {note['note']}")


def run_folder(inputs):
    files, pcaps, logs = find_inputs(inputs)
    if not pcaps:
        sys.exit(f'No .pcap/.pcapng under {inputs}. Unzip the Kaggle download there first.')
    key = hashlib.sha256(''.join(f'{p.name}:{p.stat().st_size}' for p in pcaps).encode()).hexdigest()[:10]
    folder = ROOT / 'runtime' / 'ics-flow' / f'run-{key}'
    folder.mkdir(parents=True, exist_ok=True)
    return folder, files, pcaps, logs


def cmd_extract(args):
    folder, files, pcaps, logs = run_folder(args.inputs)
    print(f'Inputs: {len(files)} files, PCAPs: {[p.name for p in pcaps]}, attack logs: {[p.name for p in logs]}')
    state = folder / 'extract-state.pickle'
    saved = state.read_bytes() if state.exists() else b''
    extractor = pickle.loads(saved) if saved else icsflow.Extractor()  # empty file = no saved progress
    started = time.time()
    finished = extractor.run(pcaps, budget_s=getattr(args, 'budget', None),
                             progress=lambda n: print(f'  {n:,} packets', flush=True))
    elapsed = time.time() - started + getattr(extractor, 'elapsed', 0)
    extractor.elapsed = elapsed
    if not finished:
        state.write_bytes(pickle.dumps(extractor, protocol=pickle.HIGHEST_PROTOCOL))
        print(f"Paused after {extractor.stats['packets']:,} packets; run the same command again to continue.")
        return None
    writes, stats = extractor.report()
    state.write_bytes(b'')  # truncate rather than delete; deletion may not be permitted
    inventory = [dict(path=str(p.relative_to(args.inputs)), bytes=p.stat().st_size, sha256=sha(p)) for p in files]
    windows = []
    log_report = []
    for p in logs:
        parsed = icsflow.read_attack_log(p)
        windows.extend(parsed['windows'])
        log_report.append(dict(path=p.name, columns=parsed['columns'], windows=len(parsed['windows']),
                               errors=parsed['errors'][:20]))
    with open(folder / 'writes.jsonl', 'w', encoding='utf-8') as file:
        for w in writes:
            file.write(json.dumps(w) + '\n')
    dump(folder / 'attack-windows.json', windows)
    dump(folder / 'extract.json', dict(inventory=inventory, pcaps=[p.name for p in pcaps], attack_logs=log_report,
                                       seconds=round(elapsed, 1), writes=len(writes), **stats,
                                       python=sys.version, platform=platform.platform()))
    print(f'Extracted {len(writes):,} write-function requests in {elapsed:.0f} s -> {folder}')
    print(json.dumps(stats['counts'], indent=1))
    print('Function codes:', stats['function_counts'])
    return folder


def suricata_exe():
    if os.environ.get('SURICATA_EXE'):
        return Path(os.environ['SURICATA_EXE'])
    found = list(SURICATA_IMAGE.rglob('suricata.exe')) or list(SURICATA_IMAGE.rglob('suricata'))
    if not found:
        sys.exit(f'Suricata not found under {SURICATA_IMAGE}. Run Setup-SuricataBaseline.ps1 first.')
    return found[0]


def run_suricata(pcap, out):
    out.mkdir(parents=True, exist_ok=True)
    for stale in ('eve.json', 'stats.log', 'suricata.log', 'fast.log'):
        (out / stale).unlink(missing_ok=True)  # Suricata appends; never mix runs
    exe = suricata_exe()
    command = [str(exe), '-c', str(YAML), '-S', str(RULES), '-r', str(pcap), '-l', str(out),
               '--runmode', 'single', '-k', 'none']
    for name, key in (('classification.config', 'classification-file'), ('reference.config', 'reference-config-file')):
        match = list(exe.parent.rglob(name)) or list(SURICATA_IMAGE.rglob(name))
        if match:
            command += ['--set', f'{key}={match[0]}']
    env = dict(os.environ)
    npcap = Path(r'C:\Windows\System32\Npcap')
    if npcap.exists():
        env['PATH'] = f'{npcap};{env["PATH"]}'
    started = time.time()
    result = subprocess.run(command, capture_output=True, text=True, env=env,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    dump(out / 'command.json', dict(argv=command, returncode=result.returncode, seconds=round(time.time() - started, 1),
                                    stdout=result.stdout[-4000:], stderr=result.stderr[-4000:]))
    if result.returncode:
        sys.exit(f'Suricata failed ({result.returncode}); see {out / "command.json"}')
    return out / 'eve.json'


def cmd_calibrate(args):
    policy = icsflow.load_policy(POLICY)
    folder = ROOT / 'runtime' / 'ics-flow' / 'calibration'
    pcap = folder / 'calibration.pcap'
    if not pcap.exists() or not RULES.exists():
        cmd_rules(args)
    writes, _ = icsflow.extract([pcap])
    icsflow.label(writes, policy)
    eve = run_suricata(pcap, folder / 'suricata')
    icsflow.match_alerts(writes, icsflow.read_eve(eve))
    names = {s['sport']: s['name'] for s in icsflow.calibration_sessions()}
    rows, ok = [], True
    for w in writes:
        decision = icsflow.evaluate(icsflow.to_request(w), w['src'], w['dst'], policy)
        checker = decision['verdict'] == 'policy_violation'
        same = checker == w['suricata_flagged'] and w['suricata_observed']
        ok &= same
        rows.append(dict(case=names[w['sport']], checker=decision['reasons'], suricata_sids=w['suricata_sids'],
                         agree=same))
        print(f"{'OK ' if same else 'DIFF'} {names[w['sport']]:<28} checker={decision['reasons']} suricata={w['suricata_sids']}")
    dump(folder / 'calibration-result.json', dict(passed=ok, rules_sha256=sha(RULES), cases=rows))
    print('Calibration', 'passed' if ok else 'FAILED: rules are not equivalent on these cases; do not tune silently')
    return ok


def cmd_score(args, folder=None, use_suricata=True):
    folder = Path(folder or args.run)
    policy = icsflow.load_policy(POLICY)
    with open(folder / 'writes.jsonl', encoding='utf-8') as file:
        writes = [json.loads(line) for line in file]
    windows = json.loads((folder / 'attack-windows.json').read_text(encoding='utf-8'))
    icsflow.label(writes, policy, windows)
    eves = sorted(folder.glob('suricata-*/eve.json'))
    suricata = None
    if use_suricata and eves:
        alerts = [a for eve in eves for a in icsflow.read_eve(eve)]
        suricata = icsflow.match_alerts(writes, alerts)
    summary = icsflow.score(writes, policy, with_suricata=suricata is not None)
    outside = [w['id'] for w in writes if w['truth'] in icsflow.POSITIVE and windows and not w['attack_window']]
    result = dict(
        hashes=dict(policy=sha(POLICY), rules=sha(RULES) if RULES.exists() else None,
                    code={p.name: sha(p) for p in CODE}),
        writes=len(writes), statuses=_count(w['status'] for w in writes),
        functions=_count(w['function'] for w in writes),
        sources=_count(f"{w['src']}->{w['dst']}" for w in writes),
        truth=_count(w['truth'] for w in writes),
        truth_by_window=_count(f"{w['truth']} | {w['attack_window']}" for w in writes),
        positives_outside_attack_windows=dict(count=len(outside), first=outside[:20]),
        suricata_matching=suricata, **summary)
    dump(folder / 'results.json', result)
    with open(folder / 'scored-writes.jsonl', 'w', encoding='utf-8') as file:
        for w in writes:
            file.write(json.dumps(w, default=sorted) + '\n')
    print(json.dumps({k: result[k] for k in ('writes', 'truth', 'checker')}, indent=1))
    if 'suricata' in result:
        print(json.dumps({k: result[k] for k in ('suricata', 'agreement_on_observed_writes')}, indent=1))
    print(f'Full results: {folder / "results.json"}')


def _count(values):
    out = {}
    for v in values:
        out[str(v)] = out.get(str(v), 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def cmd_suricata(args):
    """Calibrate, then run Suricata on the same PCAPs as an existing run folder, then rescore."""
    folder = Path(args.run)
    if not (folder / 'writes.jsonl').exists():
        sys.exit(f'{folder} has no writes.jsonl; run extract first.')
    cmd_rules(args)
    calibrated = cmd_calibrate(args)
    pcaps = json.loads((folder / 'extract.json').read_text(encoding='utf-8'))['pcaps']
    for i, name in enumerate(pcaps):
        pcap = next(Path(args.inputs).rglob(name))
        print(f'Running Suricata on {pcap.name} (several minutes for a 2 GB capture)...', flush=True)
        run_suricata(pcap, folder / f'suricata-{i}')
    cmd_score(args, folder)
    if not calibrated:
        print('NOTE: Suricata calibration failed; report Suricata numbers only with that caveat.')


def cmd_all(args):
    cmd_rules(args)
    calibrated = cmd_calibrate(args) if not args.no_suricata else None
    folder = cmd_extract(args)
    if folder is None:
        sys.exit('Extraction paused; rerun to continue.')
    if not args.no_suricata:
        _, _, pcaps, _ = run_folder(args.inputs)
        for i, pcap in enumerate(pcaps):
            print(f'Running Suricata on {pcap.name} (can take several minutes)...', flush=True)
            run_suricata(pcap, folder / f'suricata-{i}')
    cmd_score(args, folder, use_suricata=not args.no_suricata)
    if calibrated is False:
        print('NOTE: Suricata calibration failed; report Suricata numbers only with that caveat.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('rules')
    sub.add_parser('calibrate')
    for name in ('extract', 'all'):
        p = sub.add_parser(name)
        p.add_argument('--inputs', type=Path, default=ROOT / 'runtime' / 'ics-flow' / 'inputs')
        if name == 'all':
            p.add_argument('--no-suricata', action='store_true')
        else:
            p.add_argument('--budget', type=float, help='stop after this many seconds and save progress')
    p = sub.add_parser('score')
    p.add_argument('--run', type=Path, required=True)
    p = sub.add_parser('suricata')
    p.add_argument('--run', type=Path, required=True)
    p.add_argument('--inputs', type=Path, default=ROOT / 'runtime' / 'ics-flow' / 'inputs')
    args = parser.parse_args()
    dict(rules=cmd_rules, calibrate=cmd_calibrate, extract=cmd_extract, score=cmd_score, suricata=cmd_suricata, all=cmd_all)[args.command](args)


if __name__ == '__main__':
    main()
