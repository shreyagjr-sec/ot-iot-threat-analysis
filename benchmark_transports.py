"""Frozen paired HTTP/Kafka replay benchmark. All project artifacts stay on E:."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import time
import urllib.request
import uuid

from kafka import KafkaConsumer, TopicPartition
from otlab.benchmark_runtime import Sampler
from otlab.broker import Broker, available_port
from otlab.storage import Store
from otlab.streaming import EVIDENCE_KEYS, ensure_topics, producer, publish

ROOT = Path(__file__).resolve().parent
REVIEW = ROOT / 'docs/evidence/transport-benchmark'
PLAN_HASH = '65731cc3448597832d5ca27d01c9c7d57446f899aab5c49635930034e2aee109'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def jsonl(path, values):
    path.write_text(''.join(json.dumps(value) + '\n' for value in values), encoding='utf-8')


def percentile(values, p):
    values = sorted(values)
    return values[max(0, math.ceil(len(values) * p) - 1)] if values else None


def telemetry(folder):
    path = folder / 'telemetry.jsonl'
    if not path.exists():
        return []
    # Ignore only a final not-yet-terminated write while observing a running process.
    text = path.read_text(encoding='utf-8')
    return [json.loads(line) for line in text.split('\n')[:-1] if line]


def prepare():
    if digest(REVIEW / 'plan.json') != PLAN_HASH:
        raise AssertionError('Pre-execution plan changed')
    if (REVIEW / 'freeze.json').exists():
        raise FileExistsError('Benchmark inputs already frozen')
    evidence = []
    for path in (ROOT / 'runtime/capture-validation/captured-events.jsonl',
                 ROOT / 'runtime/persistent-capture/sequential/captured-events.jsonl'):
        evidence.extend({key: row.get(key) for key in EVIDENCE_KEYS if key != 'event_id'}
                        for row in map(json.loads, path.read_text().splitlines()))
    edge = json.loads((ROOT / 'docs/evidence/coverage-results.json').read_text())
    for row in edge['observations']:
        if row['actual']['kind'] == 'decoded':
            evidence.append(dict(source='127.0.0.2', request_hex=row['request_hex'],
                                 response_hex=row['response_hex'], evidence_kind='packet_capture'))
    if len(evidence) != 21:
        raise AssertionError('Expected 21 replay evidence templates')
    write(REVIEW / 'replay-input.json', dict(description='Replayed evidence, not new/live observations', evidence=evidence))
    files = [REVIEW / 'plan.json', REVIEW / 'replay-input.json', ROOT / 'config/conveyor-policy.json',
             Path(__file__), *[ROOT / 'otlab' / name for name in (
                 'benchmark_runtime.py', 'api.py', 'streaming.py', 'storage.py', 'policy.py', 'protocol.py', 'broker.py')]]
    write(REVIEW / 'freeze.json', dict(created_utc=datetime.now(timezone.utc).isoformat(),
          files={str(path.relative_to(ROOT)): digest(path) for path in files},
          versions={name: importlib.metadata.version(name) for name in ('kafka-python', 'fastapi', 'uvicorn')},
          python=platform.python_version(), sqlite=sqlite3.sqlite_version))
    print('Benchmark plan, 21 replay templates, policy, and implementation frozen.', flush=True)


def frozen():
    spec = json.loads((REVIEW / 'freeze.json').read_text())
    for path, expected in spec['files'].items():
        if digest(ROOT / path) != expected:
            raise AssertionError(f'Frozen benchmark input changed: {path}')
    return json.loads((REVIEW / 'plan.json').read_text()), json.loads((REVIEW / 'replay-input.json').read_text())['evidence']


def launch(folder, mode, database, extra):
    folder.mkdir(parents=True, exist_ok=True)
    log = (folder / 'process.log').open('w', encoding='utf-8')
    cmd = [sys.executable, '-m', 'otlab.benchmark_runtime', mode, *map(str, extra)]
    env = dict(os.environ, OTLAB_DB=str(database), BENCH_TELEMETRY=str(folder / 'telemetry.jsonl'),
               TEMP=str(ROOT / 'runtime/tmp'), TMP=str(ROOT / 'runtime/tmp'))
    started = time.perf_counter_ns()
    process = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=log, stderr=log,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    write(folder / 'command.json', dict(argv=cmd, database=str(database), pid=process.pid))
    return process, log, started


def wait_for(predicate, process=None, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        if process and process.poll() is not None:
            raise RuntimeError(f'Backend exited early with {process.returncode}')
        time.sleep(.01)
    raise TimeoutError('Readiness/drain deadline expired')


def post(url, event):
    request = urllib.request.Request(url + '/events', data=json.dumps(event).encode(),
                                     headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def healthy(url):
    try:
        with urllib.request.urlopen(url + '/health', timeout=.2) as response:
            return response.status == 200
    except OSError:
        return False


def records(bootstrap, topic):
    reader = KafkaConsumer(bootstrap_servers=bootstrap, enable_auto_commit=False,
                           request_timeout_ms=10000)
    partition = TopicPartition(topic, 0)
    try:
        reader.assign([partition])
        end = reader.end_offsets([partition])[partition]
        reader.seek(partition, 0)
        result = []
        deadline = time.monotonic() + 20
        while reader.position(partition) < end and time.monotonic() < deadline:
            for messages in reader.poll(timeout_ms=200).values():
                result.extend(dict(offset=m.offset, key=m.key.decode() if m.key else None,
                                   value=json.loads(m.value)) for m in messages)
        if reader.position(partition) != end:
            raise TimeoutError('Result snapshot was not fully read')
        return result
    finally:
        reader.close()


def db_rows(database):
    with sqlite3.connect(database) as db:
        settings = dict(journal_mode=db.execute('PRAGMA journal_mode').fetchone()[0],
                        synchronous=db.execute('PRAGMA synchronous').fetchone()[0],
                        busy_timeout_ms=db.execute('PRAGMA busy_timeout').fetchone()[0])
        values = [json.loads(row[0]) for row in db.execute('SELECT result FROM findings')]
    return settings, values


def resource_summary(samples, start, end):
    before = [row for row in samples if row['ns'] <= start]
    after = [row for row in samples if row['ns'] >= end]
    first, last = (before[-1] if before else samples[0]), (after[0] if after else samples[-1])
    window = [row for row in samples if first['ns'] <= row['ns'] <= last['ns']]
    wall_s = (last['ns'] - first['ns']) / 1e9
    roles = {}
    for role in first['processes']:
        cpu = last['processes'][role]['cpu_s'] - first['processes'][role]['cpu_s']
        roles[role] = dict(cpu_s=cpu, cpu_one_core_percent=cpu / wall_s * 100 if wall_s else None,
                          peak_working_set_bytes=max((row['processes'][role]['working_set_bytes'] or 0) for row in window),
                          peak_private_bytes=max((row['processes'][role]['private_bytes'] or 0) for row in window))
    cpu = sum(role['cpu_s'] for role in roles.values())
    return dict(window_s=wall_s, padding_before_ms=(start-first['ns'])/1e6, padding_after_ms=(last['ns']-end)/1e6,
                roles=roles, full_stack_cpu_s=cpu, full_stack_cpu_one_core_percent=cpu / wall_s * 100 if wall_s else None,
                peak_sum_working_set_bytes=max(sum(p['working_set_bytes'] or 0 for p in row['processes'].values()) for row in window),
                peak_sum_private_bytes=max(sum(p['private_bytes'] or 0 for p in row['processes'].values()) for row in window))


def summarize_events(sent, saved):
    first_saved = {}
    for row in saved:
        first_saved.setdefault(row['event_id'], row)
    rows, transitions = [], []
    for row in sent:
        commit = first_saved.get(row['event_id'])
        transitions.append((row['submitted_ns'], 1))
        if commit:
            transitions.append((commit['saved_ns'], -1))
        rows.append(dict(row, saved_ns=commit['saved_ns'] if commit else None,
                         latency_ms=(commit['saved_ns']-row['submitted_ns'])/1e6 if commit else None))
    outstanding, maximum = 0, 0
    for _, delta in sorted(transitions):
        outstanding += delta
        maximum = max(maximum, outstanding)
    return rows, maximum


def trial(folder, transport, rate, pair, templates, bootstrap, broker_pid, count):
    folder.mkdir()
    database = folder / 'findings.sqlite3'
    telemetry_path = folder / 'telemetry.jsonl'
    events = [dict(templates[i % len(templates)], event_id=f'{pair}:{i}') for i in range(count)]
    warmup = dict(templates[0], event_id=f'{pair}:warmup')
    setup_start = time.perf_counter_ns()
    process = log = sender = sampler = None
    topics = None
    cold = {}
    try:
        if transport == 'http':
            port = available_port()
            url = f'http://127.0.0.1:{port}'
            process, log, began = launch(folder, 'http', database, ['--port', port])
            wait_for(lambda: healthy(url), process)
            cold['backend_to_ready_ms'] = (time.perf_counter_ns()-began)/1e6
            started = time.perf_counter_ns()
            post(url, warmup)
        else:
            prefix = 'bench.' + folder.parent.name.split('-')[-1] + '.' + folder.name
            topics = tuple(prefix + suffix for suffix in ('.input', '.results', '.rejected'))
            started = time.perf_counter_ns()
            ensure_topics(bootstrap, topics)
            cold['topic_setup_ms'] = (time.perf_counter_ns()-started)/1e6
            started = time.perf_counter_ns()
            sender = producer(bootstrap)
            sender.partitions_for(topics[0])
            cold['producer_to_metadata_ms'] = (time.perf_counter_ns()-started)/1e6
            process, log, began = launch(folder, 'worker', database,
                ['--bootstrap', bootstrap, '--database', database, '--group', prefix,
                 '--count', count+1, '--topics', ','.join(topics)])
            wait_for(lambda: any(r['stage'] == 'ready' for r in telemetry(folder)), process)
            cold['backend_to_ready_ms'] = (time.perf_counter_ns()-began)/1e6
            started = time.perf_counter_ns()
            publish(sender, warmup, topics[0])
            wait_for(lambda: any(r['stage'] == 'input_committed' and r['event_id'] == warmup['event_id']
                                for r in telemetry(folder)), process)
        warm_rows = [r for r in telemetry(folder) if r['stage'] == 'saved' and r['event_id'] == warmup['event_id']]
        cold['warmup_submit_to_saved_ms'] = (warm_rows[0]['saved_ns']-started)/1e6
        cold['full_pre_workload_setup_ms'] = (time.perf_counter_ns()-setup_start)/1e6
        settings, _ = db_rows(database)
        if settings != dict(journal_mode='delete', synchronous=2, busy_timeout_ms=5000):
            # This is the observer connection's timeout; Store uses timeout=10 seconds.
            raise AssertionError(settings)
        service_pid = next(r['pid'] for r in telemetry(folder) if r['stage'] == 'database_settings')
        processes = {'harness': os.getpid(), 'backend': service_pid}
        if service_pid != process.pid:
            processes['backend_launcher'] = process.pid
        if transport == 'kafka':
            processes['broker'] = broker_pid
        sampler = Sampler(processes)
        sampler.start()
        sent = []
        def send(row, event):
            try:
                if transport == 'http':
                    answer = post(url, event)
                    row['transport_created'] = answer['created']
                else:
                    metadata = publish(sender, event, topics[0])
                    row['input_offset'] = metadata.offset
                row['transport_ack_ns'] = time.perf_counter_ns()
                row['send_error'] = None
            except Exception as error:
                row['transport_ack_ns'] = time.perf_counter_ns()
                row['send_error'] = repr(error)
        with ThreadPoolExecutor(max_workers=32) as pool:
            futures = []
            start = time.perf_counter_ns()
            for i, event in enumerate(events):
                target = start + round(i/rate*1e9)
                remaining = (target-time.perf_counter_ns())/1e9
                if remaining > 0:
                    time.sleep(remaining)
                row = dict(event_id=event['event_id'], target_ns=target, submitted_ns=time.perf_counter_ns())
                sent.append(row)
                futures.append(pool.submit(send, row, event))
            final_submission = time.perf_counter_ns()
            for future in futures:
                future.result(timeout=25)
        jsonl(folder / 'submissions.jsonl', sent)
        ids = {event['event_id'] for event in events}
        drain_error = None
        try:
            wait_for(lambda: len({r['event_id'] for r in telemetry(folder)
                                  if r['stage'] == 'saved' and r['event_id'] in ids}) == count,
                     timeout=max(.1, 60-(time.perf_counter_ns()-final_submission)/1e9))
        except TimeoutError as error:
            drain_error = str(error)
        measured_saved = [r for r in telemetry(folder) if r['stage'] == 'saved' and r['event_id'] in ids]
        end = max((r['saved_ns'] for r in measured_saved), default=time.perf_counter_ns())
        if transport == 'kafka':
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                drain_error = (drain_error or '') + ' Worker did not finish offset/result drain.'
        sampler.stop()
        resource_rows = sampler.rows
        sampler = None
        rows, max_backlog = summarize_events(sent, measured_saved)
        latencies = [r['latency_ms'] for r in rows if r['latency_ms'] is not None]
        settings, saved_results = db_rows(database)
        measured_results = [r for r in saved_results if r['event_id'] in ids]
        # Preserve primary raw measurements before optional result-topic inspection.
        jsonl(folder / 'events.jsonl', rows)
        jsonl(folder / 'resources.jsonl', resource_rows)
        write(folder / 'database-results.json', measured_results)
        result_records = records(bootstrap, topics[1]) if topics else []
        jsonl(folder / 'kafka-results.jsonl', result_records)
        result_records = [r for r in result_records if r['value']['event_id'] in ids]
        keys = {(r['value']['event_id'], r['value']['policy_sha256']) for r in result_records}
        summary = dict(transport=transport, rate=rate, pair=pair, expected=count,
            process_ids=processes,
            committed_unique=len(measured_results), failed_deliveries=count-len(measured_results),
            send_errors=sum(r['send_error'] is not None for r in rows), drain_error=drain_error,
            duplicate_save_attempts=len(measured_saved)-len({r['event_id'] for r in measured_saved}),
            duplicate_database_findings=len(measured_results)-len({r['event_id'] for r in measured_results}),
            kafka_result_records=len(result_records), kafka_unique_result_keys=len(keys),
            kafka_repeated_results=len(result_records)-len(keys),
            latency_median_ms=percentile(latencies, .5), latency_p95_ms=percentile(latencies, .95),
            measured_window_s=(end-start)/1e9, durable_throughput_per_s=len(measured_results)/((end-start)/1e9),
            offered_window_s=(rows[-1]['submitted_ns']-rows[0]['submitted_ns'])/1e9,
            achieved_submission_rate_per_s=(count-1)/((rows[-1]['submitted_ns']-rows[0]['submitted_ns'])/1e9),
            committed_per_offered_window_s=len(measured_results)/((rows[-1]['submitted_ns']-rows[0]['submitted_ns'])/1e9),
            scheduler_lag_p95_ms=percentile([(r['submitted_ns']-r['target_ns'])/1e6 for r in rows], .95),
            max_durable_backlog=max_backlog, cold=cold,
            database=dict(journal_mode=settings['journal_mode'], synchronous=settings['synchronous'],
                          store_busy_timeout_ms=10000, observer_busy_timeout_ms=settings['busy_timeout_ms']),
            resources=resource_summary(resource_rows, start, end))
        backlog_rows = [dict(ns=r['ns'], submitted=sum(e['submitted_ns'] <= r['ns'] for e in rows),
                             saved=sum(e['saved_ns'] is not None and e['saved_ns'] <= r['ns'] for e in rows))
                        for r in resource_rows]
        for r in backlog_rows:
            r['durable_backlog'] = r['submitted']-r['saved']
        jsonl(folder / 'events.jsonl', rows)
        jsonl(folder / 'resources.jsonl', resource_rows)
        jsonl(folder / 'backlog.jsonl', backlog_rows)
        write(folder / 'summary.json', summary)
        write(folder / 'database-results.json', measured_results)
        return summary, measured_results
    finally:
        if sampler:
            sampler.stop()
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        if log:
            log.close()
        if sender:
            sender.close(timeout=10)


def committed_offset(bootstrap, group, topic):
    reader = KafkaConsumer(bootstrap_servers=bootstrap, group_id=group, enable_auto_commit=False)
    try:
        return reader.committed(TopicPartition(topic, 0))
    finally:
        reader.close()


def fault_test(output, bootstrap, template):
    folder = output / 'fault-after-result-ack'
    folder.mkdir()
    topics = tuple('fault.' + output.name.split('-')[-1] + suffix for suffix in ('.input', '.results', '.rejected'))
    group = 'fault-' + output.name
    ensure_topics(bootstrap, topics)
    database = folder / 'findings.sqlite3'
    event = dict(template, event_id='fault:publication-window')
    sender = producer(bootstrap)
    try:
        input_metadata = publish(sender, event, topics[0])
    finally:
        sender.close(timeout=10)
    common = ['--bootstrap', bootstrap, '--database', database, '--group', group, '--count', 1,
              '--topics', ','.join(topics)]
    first, log, _ = launch(folder, 'worker', database, [*common, '--fault'])
    try:
        first.wait(timeout=60)
    finally:
        if first.poll() is None:
            first.terminate()
            first.wait(timeout=10)
        log.close()
    before = committed_offset(bootstrap, group, topics[0])
    first_results = records(bootstrap, topics[1])
    _, first_db = db_rows(database)
    crash_telemetry = telemetry(folder)
    if first.returncode != 86 or len(first_results) != 1 or len(first_db) != 1 or before is not None:
        raise AssertionError('Requested publication/offset fault window was not reached')
    recovery = folder / 'recovery'
    second, log, _ = launch(recovery, 'worker', database, common)
    try:
        second.wait(timeout=60)
    finally:
        if second.poll() is None:
            second.terminate()
            second.wait(timeout=10)
        log.close()
    after = committed_offset(bootstrap, group, topics[0])
    results = records(bootstrap, topics[1])
    _, findings = db_rows(database)
    keys = {(r['value']['event_id'], r['value']['policy_sha256']) for r in results}
    recovery_rows = telemetry(recovery)
    report = dict(input_offset=input_metadata.offset, crash_exit_code=first.returncode,
        input_committed_before=before, input_committed_after=after,
        result_acknowledgements=[r for r in crash_telemetry if r['stage'] == 'result_acknowledged'],
        result_records_before_recovery=len(first_results), result_records_after_recovery=len(results),
        unique_result_keys=len(keys), repeated_kafka_result_records=len(results)-len(keys),
        unique_database_findings=len(findings),
        recovery_duplicate_ingestions=sum(r['stage'] == 'saved' and not r['created'] for r in recovery_rows),
        same_result_payloads=len(results) == 2 and results[0]['value'] == results[1]['value'],
        recovery_exit_code=second.returncode,
        fault='Controlled worker exception after result future acknowledged, before input commit; finally closes consumer without auto-commit. Not broker crash or power loss.')
    report['passed'] = (after == input_metadata.offset+1 and len(results) == 2 and len(keys) == 1
                        and len(findings) == 1 and report['recovery_duplicate_ingestions'] == 1
                        and report['same_result_payloads'] and second.returncode == 0
                        and len(report['result_acknowledgements']) == 1)
    jsonl(folder / 'kafka-results.jsonl', results)
    write(folder / 'report.json', report)
    if not report['passed']:
        raise AssertionError(report)
    return report


def run():
    plan, templates = frozen()
    output = ROOT / 'runtime' / ('transport-benchmark-' + uuid.uuid4().hex[:10])
    output.mkdir()
    write(output / 'environment.json', dict(python=sys.version, platform=platform.platform(),
          logical_cpus=os.cpu_count(), sqlite=sqlite3.sqlite_version,
          versions={name: importlib.metadata.version(name) for name in ('kafka-python', 'fastapi', 'uvicorn')},
          freeze_sha256=digest(REVIEW / 'freeze.json')))
    broker = Broker(output / 'broker', available_port(), available_port())
    bootstrap = f'127.0.0.1:{broker.port}'
    summaries, pairs = [], []
    started = time.perf_counter_ns()
    try:
        broker.start()
        ensure_topics(bootstrap)
        write(output / 'cold-broker.json', dict(first_storage_format_start_topics_ms=(time.perf_counter_ns()-started)/1e6,
              java=broker.java, args=broker.base, kafka='4.1.2', bootstrap=bootstrap))
        pair_number = 0
        for rate in plan['load_levels_events_per_second']:
            for repeat in range(plan['repetitions_per_load_and_transport']):
                pair = f'load{rate}:repeat{repeat}'
                order = ['http', 'kafka'] if pair_number % 2 == 0 else ['kafka', 'http']
                findings = {}
                for transport in order:
                    name = f'{pair_number:02d}-{rate}-{repeat}-{transport}'
                    print(f'Running {name}', flush=True)
                    summary, values = trial(output / name, transport, rate, pair, templates,
                                            bootstrap, broker.process.pid, plan['measured_events_per_run'])
                    summaries.append(dict(name=name, **summary))
                    findings[transport] = {v['event_id']: v for v in values}
                    write(output / 'partial-summaries.json', summaries)
                pairs.append(dict(pair=pair, order=order, identical_database_results=findings['http'] == findings['kafka']))
                pair_number += 1
        fault = fault_test(output, bootstrap, templates[5])
        report = aggregate(summaries, pairs, fault, output)
        report['output'] = str(output)
        write(output / 'results.json', report)
        write(REVIEW / 'results.json', report)
        frozen()
        print(json.dumps(report['cells'], indent=2), flush=True)
        print('Raw measurements:', output, flush=True)
        return report
    except Exception as error:
        write(output / 'failure.json', dict(error=repr(error), completed_runs=len(summaries)))
        raise
    finally:
        broker.stop()


def aggregate(summaries, pairs, fault, output):
    cells = []
    for rate in (10, 50, 200):
        for transport in ('http', 'kafka'):
            runs = [s for s in summaries if s['rate'] == rate and s['transport'] == transport]
            pooled = [event['latency_ms'] for run in runs
                      for event in map(json.loads, (output / run['name'] / 'events.jsonl').read_text().splitlines())
                      if event['latency_ms'] is not None]
            cells.append(dict(rate=rate, transport=transport, repetitions=len(runs),
                pooled_events=len(pooled), pooled_latency_median_ms=percentile(pooled, .5),
                pooled_latency_p95_ms=percentile(pooled, .95),
                run_median_latency_ms=percentile([r['latency_median_ms'] for r in runs if r['latency_median_ms'] is not None], .5),
                median_run_p95_latency_ms=percentile([r['latency_p95_ms'] for r in runs if r['latency_p95_ms'] is not None], .5),
                p95_run_median_latency_ms=percentile([r['latency_median_ms'] for r in runs if r['latency_median_ms'] is not None], .95),
                median_throughput_per_s=percentile([r['durable_throughput_per_s'] for r in runs], .5),
                p95_run_throughput_per_s=percentile([r['durable_throughput_per_s'] for r in runs], .95),
                median_achieved_submission_rate_per_s=percentile([r['achieved_submission_rate_per_s'] for r in runs], .5),
                maximum_backlog=max(r['max_durable_backlog'] for r in runs),
                failed_deliveries=sum(r['failed_deliveries'] for r in runs),
                send_errors=sum(r['send_errors'] for r in runs),
                duplicate_findings=sum(r['duplicate_database_findings'] for r in runs),
                median_cpu_s=percentile([r['resources']['full_stack_cpu_s'] for r in runs], .5),
                median_cpu_one_core_percent=percentile([r['resources']['full_stack_cpu_one_core_percent'] for r in runs], .5),
                median_backend_cpu_s=percentile([r['resources']['roles']['backend']['cpu_s'] for r in runs], .5),
                median_broker_cpu_s=percentile([r['resources']['roles'].get('broker', {}).get('cpu_s', 0) for r in runs], .5),
                median_cold_backend_ready_ms=percentile([r['cold']['backend_to_ready_ms'] for r in runs], .5),
                p95_cold_backend_ready_ms=percentile([r['cold']['backend_to_ready_ms'] for r in runs], .95),
                median_warmup_latency_ms=percentile([r['cold']['warmup_submit_to_saved_ms'] for r in runs], .5),
                median_full_setup_ms=percentile([r['cold']['full_pre_workload_setup_ms'] for r in runs], .5),
                median_peak_sum_working_set_mib=percentile([r['resources']['peak_sum_working_set_bytes']/2**20 for r in runs], .5)))
    return dict(created_utc=datetime.now(timezone.utc).isoformat(), cells=cells, runs=summaries,
                paired_database_equivalence=pairs, fault=fault,
                passed=all(p['identical_database_results'] for p in pairs)
                       and all(r['failed_deliveries'] == 0 and not r['drain_error'] for r in summaries)
                       and len(summaries) == 30 and fault['passed'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'run'])
    args = parser.parse_args()
    prepare() if args.action == 'prepare' else run()
