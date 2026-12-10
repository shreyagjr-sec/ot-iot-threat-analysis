"""Modbus/TCP device targets for the monitor-device disagreement matrix.

Each target listens on IPv4 loopback only and exposes reset() and snapshot() so the
matrix runner can read device state directly (in process) before and after a case.
The snapshot is the ground-truth oracle: it records what the device actually stored,
independent of what any monitor could parse.
"""
import asyncio
import logging
import socket
import threading
import time

from .simulator import Server

BASELINE_HR = [0, 50] + [0] * 14     # wire holding registers 0..15 (run=0, speed=50)
BASELINE_CO = [False] * 16           # wire coils 0..15


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


class LabSimulator:
    """The project's own conveyor simulator (otlab.simulator), unchanged."""
    name = 'lab_simulator'
    description = ('Project simulator: decodes only FC03/FC06/FC16, answers unit 1 only, '
                   'closes the connection on malformed MBAP framing')

    def start(self):
        self.server = Server()
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def reset(self):
        with self.server.conveyor.lock:
            # Register 2 is a derived position value; run=0 keeps it constant.
            self.server.conveyor.registers[:] = [BASELINE_HR[0], BASELINE_HR[1], 0]
            self.server.conveyor.last = time.monotonic()

    def snapshot(self):
        with self.server.conveyor.lock:
            # Writes are limited to wire registers 0..1; register 2 is never writable here.
            return {'hr': list(self.server.conveyor.registers[:2]), 'co': []}

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class PymodbusDevice:
    """pymodbus reference server with 16 holding registers and 16 coils."""

    def __init__(self, single=True):
        self.single = single
        self.name = 'pymodbus_any_unit' if single else 'pymodbus_unit1_only'
        self.description = ('pymodbus {} ModbusTcpServer, '.format(_pymodbus_version()) +
                            ('single context: every unit ID addresses the same memory (library default)'
                             if single else 'one device context for unit 1 only (single=False)'))

    def start(self):
        from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
        from pymodbus.server import ModbusTcpServer
        logging.getLogger('pymodbus').setLevel(logging.CRITICAL)
        self.context = ModbusSlaveContext(
            di=ModbusSequentialDataBlock(0, [0] * 20), co=ModbusSequentialDataBlock(0, [0] * 20),
            ir=ModbusSequentialDataBlock(0, [0] * 20), hr=ModbusSequentialDataBlock(0, [0] * 20))
        server_context = (ModbusServerContext(slaves=self.context, single=True) if self.single
                          else ModbusServerContext(slaves={1: self.context}, single=False))
        self.port = free_port()
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        async def main():
            self.server = ModbusTcpServer(server_context, address=('127.0.0.1', self.port))
            task = asyncio.create_task(self.server.serve_forever())
            ready.set()
            await task

        def runner():
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(main())
            except Exception:   # shutdown cancels serve_forever
                pass

        self.thread = threading.Thread(target=runner, daemon=True)
        self.thread.start()
        if not ready.wait(10):
            raise RuntimeError('pymodbus server did not start')
        for _ in range(50):
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError('pymodbus server not accepting connections')
        return self

    def reset(self):
        self.context.setValues(3, 0, list(BASELINE_HR))
        self.context.setValues(1, 0, list(BASELINE_CO))

    def snapshot(self):
        return {'hr': [int(v) for v in self.context.getValues(3, 0, len(BASELINE_HR))],
                'co': [bool(v) for v in self.context.getValues(1, 0, len(BASELINE_CO))]}

    def stop(self):
        future = asyncio.run_coroutine_threadsafe(self.server.shutdown(), self.loop)
        try:
            future.result(timeout=5)
        except Exception:
            pass
        self.thread.join(timeout=5)
        if not self.thread.is_alive():
            self.loop.close()


def _pymodbus_version():
    try:
        import pymodbus
        return pymodbus.__version__
    except ImportError:
        return 'unavailable'


def all_devices():
    return [LabSimulator(), PymodbusDevice(single=True), PymodbusDevice(single=False)]
