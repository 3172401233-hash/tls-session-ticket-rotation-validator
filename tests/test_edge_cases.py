import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import threading

from edge_tls.cluster import EdgeProxy, RotationController  # noqa: E402
from edge_tls.crypto import SessionState, TicketCodec, TicketKey  # noqa: E402
from edge_tls.keystore import KeyState, RevokedKeyError  # noqa: E402
from edge_tls.proxy import Listener, ListenerConfig, RejectReason  # noqa: E402


class StaleProxyTest(unittest.TestCase):
    def test_stale_proxy_replaying_old_revision_cannot_restore_key(self):
        controller = RotationController()
        nodes = [EdgeProxy(f"proxy-{i}") for i in range(3)]
        for node in nodes:
            controller.add_proxy(node)
        controller.bootstrap()
        old_key = controller.current_active_key()
        stale_revision = controller.revision
        controller.rotate()

        # Stale update carrying the old key at an obsolete revision is ignored.
        stale_node = EdgeProxy("stale")
        controller.add_proxy(stale_node)
        stale_node.apply_update(
            stale_revision,
            [(old_key, KeyState.ACTIVE)],
            revoked=set(),
            trust_epoch=0,
        )
        self.assertTrue(stale_node.key_store.is_generation_revoked(0))
        self.assertEqual(stale_node.key_store.active_generation, 1)

    def test_forged_same_generation_key_name_is_rejected(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        real_key = controller.current_active_key()
        controller.rotate()

        # Attacker-crafted key claiming the revoked generation with a new name.
        forged = TicketKey(
            name=os.urandom(8),
            generation=real_key.generation,
            secret=os.urandom(48),
            created_at=0.0,
            trust_epoch=0,
        )
        with self.assertRaises(RevokedKeyError):
            node.key_store.import_peer_key(forged, KeyState.ACCEPTING)

    def test_ticket_sealed_by_revoked_key_fails_on_accepting_listener(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        listener = Listener(
            ListenerConfig("l", "edge.example"), node, controller
        )
        old_key = controller.current_active_key()
        session = SessionState.new(
            "client", "tenant-a", "edge.example",
            trust_epoch=0, key_generation=0,
        )
        ticket = TicketCodec.seal(old_key, session, lifetime=3600, now=0.0)
        controller.rotate()
        decision = listener.resume(ticket.to_wire(), now=1.0)
        self.assertFalse(decision.resumed)
        self.assertEqual(decision.reason, RejectReason.KEY_REVOKED)

    def test_repeated_identical_revocations_are_idempotent(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        controller.rotate()
        revision = controller.revision
        node.apply_update(revision, [], {0}, trust_epoch=0)
        node.apply_update(revision, [], {0}, trust_epoch=0)
        self.assertTrue(node.key_store.is_generation_revoked(0))
        self.assertEqual(node.key_store.active_generation, 1)

    def test_accepting_key_never_mints_tickets(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        first = controller.current_active_key()
        second = TicketKey.generate(generation=1, trust_epoch=0)
        node.key_store.add_key(second)
        self.assertEqual(
            node.key_store.state_of(first.name), KeyState.ACCEPTING
        )
        # Only the active key is returned for minting.
        self.assertEqual(node.key_store.active_key(), second)

    def test_concurrent_rotations_keep_revocation_invariant(self):
        controller = RotationController()
        nodes = [EdgeProxy(f"proxy-{i}") for i in range(4)]
        for node in nodes:
            controller.add_proxy(node)
        controller.bootstrap()
        errors: list[Exception] = []

        def rotate_worker() -> None:
            try:
                for _ in range(5):
                    controller.rotate()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=rotate_worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        expected_generation = controller.generation
        for node in nodes:
            self.assertEqual(
                node.key_store.active_generation, expected_generation
            )
            for generation in range(expected_generation):
                self.assertTrue(
                    node.key_store.is_generation_revoked(generation),
                    f"generation {generation} not revoked",
                )

    def test_pending_queue_drain_and_backpressure(self):
        controller = RotationController()
        node = EdgeProxy("proxy-0")
        controller.add_proxy(node)
        controller.bootstrap()
        listener = Listener(
            ListenerConfig(
                "l", "edge.example", pending_queue_capacity=2
            ),
            node,
            controller,
        )
        _, ticket = listener.full_handshake("c", "tenant-a")
        controller.rotate()
        for index in range(4):
            listener.handle_client_hello(f"conn-{index}", ticket.to_wire())
        self.assertLessEqual(
            len(listener.pending_handshakes),
            listener.pending_handshakes.capacity,
        )
        drained = listener.pending_handshakes.drain()
        self.assertLessEqual(len(drained), 2)
        self.assertEqual(len(listener.pending_handshakes), 0)


if __name__ == "__main__":
    unittest.main()
