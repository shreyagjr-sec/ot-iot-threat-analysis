"""Benchmark-only observation wrappers; production ingestion and detector stay shared."""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import threading
import time

from .api import create_app
from .storage import Store
from .streaming import consume

_lock = threading.Lock()


def emit(stage, **fields):
    row = dict(stage=stage, ns=time.perf_counter_ns(), pid=os.getpid(), **fields)
    with _lock:
        with Path(os.environ['BENCH_TELEMETRY']).open('a', encoding='utf-8') as file:
            file.write(json.dumps(row) + '\n')


class MeasuredStore(Store):
    def __init__(self, path, policy):
        super().__init__(path, policy)
        with self.connect() as db:
            settings = dict(journal_mode=db.execute('PRAGMA journal_mode').fetchone()[0],
                            synchronous=db.execute('PRAGMA synchronous').fetchone()[0],
                            busy_timeout_ms=db.execute('PRAGMA busy_timeout').fetchone()[0])
        if settings != dict(journal_mode='delete', synchronous=2, busy_timeout_ms=10000):
            raise AssertionError(settings)
        emit('database_settings', **settings)

    def ingest(self, evidence):
        result, created = super().ingest(evidence)
        saved_ns = time.perf_counter_ns()  # Successful Store return follows transaction commit.
        emit('saved', saved_ns=saved_ns, event_id=result['event_id'], created=created)
        return result, created


def app_factory():
    return create_app(store_factory=MeasuredStore)


class ProcessProbe:
    """Retain a Windows process handle so CPU totals survive child exit."""
    class Memory(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD),
                    ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                    ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                    ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                    ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t),
                    ('PrivateUsage', ctypes.c_size_t)]

    def __init__(self, pid):
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.psapi = ctypes.WinDLL('psapi', use_last_error=True)
        self.kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.Memory), wintypes.DWORD]
        self.handle = self.kernel.OpenProcess(0x410, False, pid)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())

    def read(self):
        creation, end, kernel, user = [wintypes.FILETIME() for _ in range(4)]
        if not self.kernel.GetProcessTimes(self.handle, *map(ctypes.byref, (creation, end, kernel, user))):
            raise ctypes.WinError(ctypes.get_last_error())
        def seconds(value):
            return ((value.dwHighDateTime << 32) + value.dwLowDateTime) / 10_000_000
        mem = self.Memory()
        mem.cb = ctypes.sizeof(mem)
        available = self.psapi.GetProcessMemoryInfo(self.handle, ctypes.byref(mem), mem.cb)
        return dict(cpu_s=seconds(kernel) + seconds(user),
                    working_set_bytes=mem.WorkingSetSize if available else None,
                    private_bytes=mem.PrivateUsage if available else None)

    def close(self):
        self.kernel.CloseHandle(self.handle)


class Sampler:
    def __init__(self, processes):
        self.probes = {role: ProcessProbe(pid) for role, pid in processes.items()}
        self.rows = []
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def sample(self):
        self.rows.append(dict(ns=time.perf_counter_ns(),
                              processes={role: probe.read() for role, probe in self.probes.items()}))

    def loop(self):
        while not self.stop_event.wait(.05):
            self.sample()

    def start(self):
        self.sample()
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self.thread.join()
        self.sample()
        for probe in self.probes.values():
            probe.close()


def worker(args):
    def committed(message):
        event = json.loads(message.value)
        if event['event_id'].endswith(':warmup') or args.fault:
            emit('input_committed', offset=message.offset+1, event_id=event['event_id'])
    def acknowledged(result, metadata):
        if args.fault:
            emit('result_acknowledged', event_id=result['event_id'],
                 topic=metadata.topic, partition=metadata.partition, offset=metadata.offset)
    try:
        result = consume(args.bootstrap, args.database, args.group, args.count, timeout=180,
            topics=args.topics.split(','), store_factory=MeasuredStore,
            on_ready=lambda: emit('ready'), on_result_ack=acknowledged,
            on_committed=committed, crash_after_result=args.fault)
        emit('finished', report=result)
    except RuntimeError as error:
        if args.fault and str(error) == 'INJECTED_FAILURE_AFTER_RESULT_ACK':
            emit('injected_failure', error=str(error))
            raise SystemExit(86)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['http', 'worker'])
    parser.add_argument('--port', type=int)
    parser.add_argument('--bootstrap')
    parser.add_argument('--database', type=Path)
    parser.add_argument('--group')
    parser.add_argument('--count', type=int)
    parser.add_argument('--topics')
    parser.add_argument('--fault', action='store_true')
    args = parser.parse_args()
    if args.mode == 'http':
        import uvicorn
        uvicorn.run(app_factory(), host='127.0.0.1', port=args.port, access_log=False, log_level='warning')
    else:
        worker(args)
