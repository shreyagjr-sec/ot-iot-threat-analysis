"""Start a temporary CPU model server and compare six saved lab alerts."""
import argparse
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database', type=Path)
    parser.add_argument('--runtime', type=Path, default=root / 'runtime')
    parser.add_argument('--output', type=Path, default=root / 'comparison.json')
    args = parser.parse_args()
    server = next(args.runtime.rglob('llama-server.exe'), None)
    model = args.runtime / 'qwen2.5-0.5b-instruct-q4_k_m.gguf'
    if server is None or not model.is_file():
        parser.error('Expected llama-server.exe and the Qwen GGUF under --runtime')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    with (args.runtime / 'server.log').open('w', encoding='utf-8') as log:
        process = subprocess.Popen(
            [str(server.resolve()), '-m', str(model.resolve()), '--host', '127.0.0.1',
             '--port', str(port), '-ngl', '0', '-t', '6', '-c', '2048', '-np', '1'],
            stdout=log, stderr=log, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError('Model server exited. See runtime/server.log.')
                try:
                    with opener.open(f'http://127.0.0.1:{port}/health', timeout=1):
                        break
                except OSError:
                    time.sleep(.25)
            else:
                raise TimeoutError('Model server failed to become ready.')
            subprocess.run([sys.executable, str(root / 'explain_alerts.py'), str(args.database),
                            '--port', str(port), '--output', str(args.output)], check=True)
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    main()
