import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edge_tls.benchmark import run_benchmark, run_stable_benchmark  # noqa: E402
from edge_tls.cluster import EdgeProxy, RotationController  # noqa: E402
from edge_tls.proxy import Listener, ListenerConfig, RejectReason  # noqa: E402


class ListenerIsolationTest(unittest.TestCase):
    def _make_listener(self, controller, node, identity, listener_id):
        return Listener(
            ListenerConfig(
                listener_id=listener_id,
                server_identity=identity,
            ),
            node,
            controller,
        )

    def test_rotation_on_one_identity_keeps_other_listener_serving(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()

        payments = self._make_listener(
            controller, node, "payments.example", "payments"
        )
        metrics = self._make_listener(
            controller, node, "metrics.example", "metrics"
        )

        _, payments_ticket = payments.full_handshake("c1", "tenant-a")
        _, metrics_ticket = metrics.full_handshake("c2", "tenant-b")

        controller.rotate()

        # Old tickets on both identities require fresh full handshakes, but
        # each listener continues issuing and accepting new tickets.
        self.assertEqual(
            payments.resume(payments_ticket.to_wire()).reason,
            RejectReason.KEY_REVOKED,
        )
        _, fresh_payments = payments.full_handshake("c1", "tenant-a")
        self.assertTrue(payments.resume(fresh_payments.to_wire()).resumed)

        _, fresh_metrics = metrics.full_handshake("c2", "tenant-b")
        self.assertTrue(metrics.resume(fresh_metrics.to_wire()).resumed)

        # Caches and queues are independent per listener.
        self.assertNotIn(
            payments.session_cache.snapshot_keys(),
            [metrics.session_cache.snapshot_keys()],
        )
        self.assertIsNot(payments.pending_handshakes, metrics.pending_handshakes)

    def test_identity_bound_ticket_rejected_on_sibling_listener(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        listener_a = self._make_listener(
            controller, node, "a.example", "a"
        )
        listener_b = self._make_listener(
            controller, node, "b.example", "b"
        )
        _, ticket = listener_a.full_handshake("c", "tenant-a")
        decision = listener_b.resume(ticket.to_wire())
        self.assertEqual(decision.reason, RejectReason.SERVER_IDENTITY)

    def test_concurrent_handshakes_remain_consistent_during_rotation(self):
        controller = RotationController()
        nodes = []
        listeners = []
        for index in range(4):
            node = EdgeProxy(f"proxy-{index}")
            controller.add_proxy(node)
            nodes.append(node)
            listeners.append(self._make_listener(
                controller, node, "edge.example", f"l-{index}"
            ))
        controller.bootstrap()

        errors: list[Exception] = []

        def worker(worker_id: int) -> None:
            try:
                for round_index in range(100):
                    listener = listeners[worker_id % len(listeners)]
                    _, ticket = listener.full_handshake(
                        f"c-{worker_id}", f"tenant-{worker_id % 3}"
                    )
                    decision = listener.resume(ticket.to_wire())
                    if not decision.resumed:
                        self.assertTrue(decision.full_handshake)
            except Exception as exc:  # pragma: no cover - failure capture
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        controller.rotate()
        controller.rotate()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])


class BenchmarkTest(unittest.TestCase):
    def test_benchmark_meets_performance_budget(self):
        report = run_stable_benchmark(iterations=500, proxy_count=6)
        self.assertTrue(
            report.meets_convergence_target,
            f"convergence {report.convergence_time}s exceeds 3s",
        )
        self.assertTrue(
            report.meets_throughput_target,
            f"throughput ratio {report.throughput_ratio:.3f} < 0.80",
        )
        self.assertTrue(
            report.meets_p99_target,
            f"P99 ratio {report.p99_ratio:.3f} > 1.10",
        )

    def test_single_run_benchmark_structure(self):
        report = run_benchmark(iterations=300, proxy_count=4)
        self.assertGreater(report.baseline_throughput, 0)
        self.assertGreater(report.rotated_throughput, 0)
        self.assertTrue(report.meets_convergence_target)


if __name__ == "__main__":
    unittest.main()
