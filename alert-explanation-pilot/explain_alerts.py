"""Compare template and local LLM explanations of saved detector findings."""
import argparse
import json
from pathlib import Path
import sqlite3
import time
import urllib.request


def facts(row):
    finding = row['finding']
    result = [f"Source {row['source']} sent Modbus function {row['function']} to unit {row['unit']}."]
    if 'unapproved_source' in finding['reasons']:
        result.append('The source is outside the approved source list.')
    for violation in finding['violations']:
        register, value = violation['address'], violation['value']
        if violation['reason'] == 'out_of_range':
            lower, upper = violation['allowed']
            result.append(f'Register {register} was requested at {value}, outside the allowed range {lower} to {upper}.')
        else:
            result.append(f'Policy does not allow writing value {value} to register {register}.')
    result.append(f"Observed response classification: {row['response_status']}.")
    return result


def generate(port, evidence):
    payload = {
        'messages': [
            {'role': 'system', 'content': 'Explain a rule-based Modbus security alert in two short sentences. Use only the evidence. Keep source addresses, register numbers, values, and limits exact. Do not infer motive or physical effects.'},
            {'role': 'user', 'content': json.dumps(evidence)},
        ],
        'temperature': 0, 'max_tokens': 160, 'stream': False,
    }
    request = urllib.request.Request(
        f'http://127.0.0.1:{port}/v1/chat/completions',
        data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'},
    )
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=90) as response:
        data = json.load(response)
    choice = data['choices'][0]
    return {'text': choice['message']['content'], 'finish_reason': choice['finish_reason'],
            'model': data.get('model')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database', type=Path)
    parser.add_argument('--port', type=int, help='Local llama-server port; omit for template only')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    uri = args.database.resolve().as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        rows = [json.loads(row[0]) for row in db.execute('SELECT result FROM findings ORDER BY rowid')]
    alerts = [row for row in rows if row['evidence_kind'] == 'application_instrumented'
              and row['finding']['verdict'] == 'policy_violation']
    results = []
    for row in alerts:
        start = time.perf_counter()
        evidence = facts(row)
        baseline = ' '.join(evidence)
        result = {'event_id': row['event_id'], 'evidence': evidence, 'template': baseline,
                  'template_ms': round((time.perf_counter() - start) * 1000, 4)}
        if args.port:
            start = time.perf_counter()
            result['llm'] = generate(args.port, evidence)
            result['llm_ms'] = round((time.perf_counter() - start) * 1000, 2)
        results.append(result)
        print(result.get('llm', {}).get('text', baseline), flush=True)
    args.output.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
