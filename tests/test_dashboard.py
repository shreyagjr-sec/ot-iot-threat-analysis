"""Exercise dashboard routes over real loopback HTTP without optional test clients."""
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import uvicorn
from otlab.api import create_app


class DashboardTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        temp_root = root / 'runtime/test-temp'
        temp_root.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=temp_root)
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.url = f'http://127.0.0.1:{self.sock.getsockname()[1]}'
        app = create_app(database=Path(self.temp.name) / 'findings.sqlite3')
        self.server = uvicorn.Server(uvicorn.Config(app, log_level='error'))
        self.thread = threading.Thread(target=self.server.run, kwargs={'sockets': [self.sock]}, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(.02)
        if not self.server.started:
            self.tearDown()
            self.fail('Local API did not start')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.sock.close()
        self.temp.cleanup()

    def request(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.url + path, data=data,
                                         headers={'Content-Type': 'application/json'})
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def test_empty_database_and_page_assets(self):
        self.assertEqual(json.loads(self.request('/summary')[2])['total'], 0)
        self.assertEqual(json.loads(self.request('/dashboard/findings')[2]), {'items': []})
        status, headers, body = self.request('/dashboard')
        self.assertEqual(status, 200)
        self.assertIn(b'Saved controller findings', body)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(headers['Cache-Control'], 'no-store')
        for path in ('/dashboard.js', '/dashboard.css'):
            self.assertEqual(self.request(path)[0], 200)

    def test_saved_violation_missing_response_and_retry(self):
        evidence = dict(event_id='<img src=x onerror=alert(1)>', source='127.0.0.3',
                        request_hex='000100000006010600010065', response_hex=None,
                        evidence_kind='application_instrumented')
        self.assertEqual(self.request('/events', evidence)[0], 200)
        retry = json.loads(self.request('/events', evidence)[2])
        self.assertFalse(retry['created'])
        summary = json.loads(self.request('/summary')[2])
        self.assertEqual(summary['total'], 1)
        self.assertEqual(summary['responses'], {'not_observed': 1})
        row = json.loads(self.request('/dashboard/findings')[2])['items'][0]
        self.assertEqual(row['event_id'], evidence['event_id'])
        self.assertEqual(row['finding']['verdict'], 'policy_violation')
        self.assertIn('requested 101; allowed range 0 to 100', row['explanation'])
        self.assertIn('outside the approved source list', row['explanation'])
        original = json.loads(self.request('/findings')[2])['items'][0]
        self.assertNotIn('explanation', original)
        self.assertEqual(self.request('/dashboard/findings?limit=0')[0], 422)
        self.assertEqual(self.request('/dashboard/findings?limit=1001')[0], 422)

    def test_client_uses_text_nodes_and_has_no_control_requests(self):
        script = self.request('/dashboard.js')[2].decode()
        self.assertIn('node.textContent = text', script)
        self.assertNotIn('innerHTML', script)
        self.assertNotIn('insertAdjacentHTML', script)
        self.assertNotIn("method: 'POST'", script)
        self.assertIn("rows = []", script)
        self.assertIn('Summary and page are separate reads', script)
