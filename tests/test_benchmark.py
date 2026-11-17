import os
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from kafka import TopicPartition
from benchmark_transports import percentile, summarize_events
from otlab.benchmark_runtime import ProcessProbe
from otlab.streaming import consume


class BenchmarkTests(unittest.TestCase):
    def test_backlog_and_percentiles_use_commit_not_transport_ack(self):
        sent = [dict(event_id='a', submitted_ns=0, transport_ack_ns=1),
                dict(event_id='b', submitted_ns=5_000_000, transport_ack_ns=2)]
        saved = [dict(event_id='a', saved_ns=10_000_000), dict(event_id='b', saved_ns=20_000_000),
                 dict(event_id='a', saved_ns=21_000_000)]
        rows, maximum = summarize_events(sent, saved)
        self.assertEqual(maximum, 2)
        self.assertEqual([r['latency_ms'] for r in rows], [10, 15])
        self.assertEqual(percentile([10, 15], .5), 10)
        self.assertEqual(percentile([10, 15], .95), 15)

    @unittest.skipUnless(os.name == 'nt', 'Windows process sampler')
    def test_native_process_cpu_and_memory_are_available(self):
        probe = ProcessProbe(os.getpid())
        try:
            first, second = probe.read(), probe.read()
            self.assertGreater(first['working_set_bytes'], 0)
            self.assertGreater(first['private_bytes'], 0)
            self.assertGreaterEqual(second['cpu_s'], first['cpu_s'])
        finally:
            probe.close()

    def worker_fixture(self, crash):
        consumer, output, future = MagicMock(), MagicMock(), MagicMock()
        partition = TopicPartition('input', 0)
        message = SimpleNamespace(value=b'{}', topic='input', partition=0, offset=0)
        consumer.poll.return_value = {partition: [message]}
        consumer.assignment.return_value = {partition}
        trace = []
        future.get.side_effect = lambda **kwargs: (trace.append('ack') or SimpleNamespace(topic='result', partition=0, offset=0))
        output.send.return_value = future
        consumer.commit.side_effect = lambda *args: trace.append('commit')
        with patch('otlab.streaming.KafkaConsumer', return_value=consumer), \
             patch('otlab.streaming.producer', return_value=output), \
             patch('otlab.streaming.process_value', side_effect=lambda *a: (trace.append('store') or ({'event_id': 'e'}, True))):
            kwargs = dict(bootstrap='unused', database='unused', group='test', count=1,
                          store_factory=lambda *args: object(), crash_after_result=crash,
                          on_result_ack=lambda *args: trace.append('callback'),
                          on_committed=lambda *args: trace.append('committed_callback'))
            if crash:
                with self.assertRaisesRegex(RuntimeError, 'INJECTED_FAILURE_AFTER_RESULT_ACK'):
                    consume(**kwargs)
            else:
                result = consume(**kwargs)
                self.assertEqual(result['created'], 1)
        consumer.close.assert_called_once_with(autocommit=False)
        return consumer, trace

    def test_fault_is_after_result_ack_and_before_input_commit(self):
        consumer, trace = self.worker_fixture(True)
        self.assertEqual(trace, ['store', 'ack', 'callback'])
        consumer.commit.assert_not_called()

    def test_success_commits_input_only_after_result_ack(self):
        consumer, trace = self.worker_fixture(False)
        self.assertEqual(trace, ['store', 'ack', 'callback', 'commit', 'committed_callback'])
        consumer.commit.assert_called_once()


if __name__ == '__main__':
    unittest.main()
