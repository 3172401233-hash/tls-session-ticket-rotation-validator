import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edge_tls.bounded import CacheFullError  # noqa: E402
from edge_tls.cluster import EdgeProxy, RotationController  # noqa: E402
from edge_tls.proxy import (  # noqa: E402
    EarlyDataStatus,
    Listener,
    ListenerConfig,
    RejectReason,
)


class ProxyHarness:
    def __init__(self, proxy_count=4, queue_capacity=8, session_capacity=64):
        self.controller = RotationController()
        self.nodes: list[EdgeProxy] = []
        self.listeners: list[Listener] = []
        for index in range(proxy_count):
            node = EdgeProxy(f"proxy-{index}")
            self.controller.add_proxy(node)
            listener = Listener(
                ListenerConfig(
                    listener_id=f"listener-{index}",
                    server_identity="edge.example",
                    pending_queue_capacity=queue_capacity,
                    session_cache_capacity=session_capacity,
                ),
                node,
                self.controller,
            )
            self.nodes.append(node)
            self.listeners.append(listener)
        self.controller.bootstrap()


class ResumptionTest(unittest.TestCase):
    def setUp(self):
        self.harness = ProxyHarness()
        self.listener = self.harness.listeners[0]

    def test_full_handshake_then_resume_succeeds(self):
        _, ticket = self.listener.full_handshake("client-1", "tenant-a")
        decision = self.listener.resume(ticket.to_wire())
        self.assertTrue(decision.resumed)
        self.assertFalse(decision.full_handshake)
        self.assertEqual(decision.session.tenant, "tenant-a")

    def test_ticket_after_rotation_forces_full_handshake(self):
        _, ticket = self.listener.full_handshake("client-1", "tenant-a")
        self.harness.controller.rotate()
        decision = self.listener.resume(ticket.to_wire())
        self.assertFalse(decision.resumed)
        self.assertTrue(decision.full_handshake)
        self.assertEqual(decision.reason, RejectReason.KEY_REVOKED)
        # Fallback full handshake yields a fresh valid ticket.
        _, new_ticket = self.listener.full_handshake("client-1", "tenant-a")
        self.assertTrue(self.listener.resume(new_ticket.to_wire()).resumed)

    def test_trust_epoch_change_invalidates_old_ticket(self):
        _, ticket = self.listener.full_handshake("client-1", "tenant-a")
        result = self.harness.controller.rotate(trust_changed=True)
        self.assertEqual(result.trust_epoch, 1)
        decision = self.listener.resume(ticket.to_wire())
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.TRUST_EPOCH)

    def test_ticket_bound_to_old_backend_identity_is_rejected(self):
        _, ticket = self.listener.full_handshake("client-1", "tenant-a")
        migrated = Listener(
            ListenerConfig(
                listener_id="migrated",
                server_identity="edge-v2.example",
            ),
            self.harness.nodes[1],
            self.harness.controller,
        )
        decision = migrated.resume(ticket.to_wire())
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.SERVER_IDENTITY)

    def test_cross_tenant_resumption_is_rejected(self):
        _, ticket = self.listener.full_handshake("client-1", "tenant-a")
        decision = self.listener.resume(
            ticket.to_wire(), tenant_hint="tenant-b"
        )
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.TENANT_MISMATCH)

    def test_cross_cluster_ticket_unknown_key_forces_full_handshake(self):
        other = ProxyHarness()
        _, foreign_ticket = other.listeners[0].full_handshake(
            "client-x", "tenant-a"
        )
        decision = self.listener.resume(foreign_ticket.to_wire())
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.UNKNOWN_KEY)

    def test_malformed_ticket_forces_full_handshake(self):
        decision = self.listener.resume(b"garbage")
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.AUTH_FAILED)

    def test_session_eviction_forces_full_handshake(self):
        harness = ProxyHarness(session_capacity=2)
        listener = harness.listeners[0]
        _, ticket_a = listener.full_handshake("a", "tenant-a")
        listener.full_handshake("b", "tenant-b")
        listener.full_handshake("c", "tenant-c")
        decision = listener.resume(ticket_a.to_wire())
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.SESSION_EVICTED)

    def test_resumption_works_on_any_proxy_with_shared_key(self):
        session, ticket = self.harness.listeners[0].full_handshake(
            "client-1", "tenant-a"
        )
        # Cluster-wide key makes the ticket verifiable on the second proxy;
        # the shared session cache entry supplies the mTLS binding check.
        other = self.harness.listeners[1]
        other.session_cache.put(session.session_id.hex(), session)
        decision = other.resume(ticket.to_wire())
        self.assertTrue(decision.resumed)
        self.assertEqual(decision.session.tenant, "tenant-a")


class EarlyDataTest(unittest.TestCase):
    def setUp(self):
        self.harness = ProxyHarness(proxy_count=3)

    def test_early_data_executes_once_then_replay_is_blocked(self):
        listener_a = self.harness.listeners[0]
        listener_b = self.harness.listeners[1]
        session, ticket = listener_a.full_handshake("client-1", "tenant-a")
        # Shared session-cache view on the second proxy (cluster cache).
        listener_b.session_cache.put(session.session_id.hex(), session)
        nonce = os.urandom(16)

        decision_a, ed_a = listener_a.handle_client_hello(
            "conn-1", ticket.to_wire(), early_data=b"TRANSFER 100",
            client_hello_nonce=nonce,
        )
        self.assertTrue(decision_a.resumed)
        self.assertEqual(ed_a.status, EarlyDataStatus.ACCEPTED)
        self.assertTrue(ed_a.executed)

        # Replayed ClientHello lands on a different proxy after backend switch.
        decision_b, ed_b = listener_b.handle_client_hello(
            "conn-2", ticket.to_wire(), early_data=b"TRANSFER 100",
            client_hello_nonce=nonce,
        )
        self.assertEqual(ed_b.status, EarlyDataStatus.REPLAY_DETECTED)
        self.assertFalse(ed_b.executed)
        self.assertIsNone(ed_b.payload)

    def test_early_data_discarded_when_resumption_rejected(self):
        listener = self.harness.listeners[0]
        _, ticket = listener.full_handshake("client-1", "tenant-a")
        self.harness.controller.rotate()
        decision, ed = listener.handle_client_hello(
            "conn-1", ticket.to_wire(), early_data=b"PAYMENT",
            client_hello_nonce=os.urandom(16),
        )
        self.assertFalse(decision.resumed)
        self.assertEqual(ed.status, EarlyDataStatus.RESUMPTION_REJECTED)
        self.assertFalse(ed.executed)

    def test_early_data_after_trust_change_never_executes(self):
        listener = self.harness.listeners[0]
        _, ticket = listener.full_handshake("client-1", "tenant-a")
        self.harness.controller.rotate(trust_changed=True)
        _, ed = listener.handle_client_hello(
            "conn-1", ticket.to_wire(), early_data=b"TRANSFER 100",
            client_hello_nonce=os.urandom(16),
        )
        self.assertEqual(ed.status, EarlyDataStatus.RESUMPTION_REJECTED)
        self.assertFalse(ed.executed)

    def test_oversized_early_data_is_rejected(self):
        listener = self.harness.listeners[0]
        _, ticket = listener.full_handshake("client-1", "tenant-a")
        decision, ed = listener.handle_client_hello(
            "conn-1", ticket.to_wire(),
            early_data=b"x" * 999_999,
            client_hello_nonce=os.urandom(16),
        )
        self.assertTrue(decision.resumed)
        self.assertEqual(ed.status, EarlyDataStatus.TOO_LARGE)
        self.assertFalse(ed.executed)


class BoundedMemoryTest(unittest.TestCase):
    def test_pending_handshake_queue_is_bounded(self):
        harness = ProxyHarness(queue_capacity=3)
        listener = harness.listeners[0]
        _, ticket = listener.full_handshake("c", "tenant-a")
        harness.controller.rotate()
        for index in range(5):
            listener.handle_client_hello(
                f"conn-{index}", ticket.to_wire()
            )
        self.assertLessEqual(len(listener.pending_handshakes),
                             listener.pending_handshakes.capacity)

    def test_session_cache_never_exceeds_capacity(self):
        harness = ProxyHarness(session_capacity=10)
        listener = harness.listeners[0]
        for index in range(50):
            listener.full_handshake(f"client-{index}", f"tenant-{index % 3}")
        self.assertEqual(len(listener.session_cache), 10)
        self.assertEqual(listener.session_cache.capacity, 10)

    def test_replay_cache_is_bounded(self):
        harness = ProxyHarness()
        cache = harness.controller.replay_cache
        self.assertEqual(cache.capacity, 100_000)
        for index in range(cache.capacity + 100):
            cache.try_consume(f"token-{index}".encode())
        self.assertLessEqual(len(cache), cache.capacity)

    def test_queue_reports_backpressure(self):
        harness = ProxyHarness(queue_capacity=1)
        listener = harness.listeners[0]
        from edge_tls.proxy import HandshakeJob

        listener.pending_handshakes.put_nowait(HandshakeJob("c1", None, 0.0))
        with self.assertRaises(CacheFullError):
            listener.pending_handshakes.put_nowait(
                HandshakeJob("c2", None, 0.0)
            )

    def test_memory_usage_reports_all_bounded_components(self):
        harness = ProxyHarness()
        listener = harness.listeners[0]
        harness.controller.rotate()
        usage = listener.memory_usage()
        for name in (
            "session_cache", "pending", "replay", "revocation"
        ):
            self.assertLessEqual(usage[f"{name}_size"], usage[f"{name}_capacity"])
        self.assertGreaterEqual(usage["revocation_size"], 1)
        self.assertEqual(
            listener.metrics["fallback_full_handshakes"], 0
        )


if __name__ == "__main__":
    unittest.main()
