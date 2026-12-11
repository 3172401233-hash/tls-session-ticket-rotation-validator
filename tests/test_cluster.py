import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edge_tls.cluster import EdgeProxy, RotationController  # noqa: E402
from edge_tls.keystore import KeyState, RevokedKeyError  # noqa: E402


def build_fleet(size=5):
    controller = RotationController(convergence_budget=3.0)
    nodes = [EdgeProxy(f"proxy-{i}") for i in range(size)]
    for node in nodes:
        controller.add_proxy(node)
    controller.bootstrap()
    return controller, nodes


class ClusterRotationTest(unittest.TestCase):
    def test_bootstrap_installs_active_generation_zero(self):
        controller, nodes = build_fleet()
        for node in nodes:
            self.assertEqual(node.key_store.active_generation, 0)
            self.assertEqual(node.applied_revision, controller.revision)

    def test_rotation_converges_within_budget_and_revokes_old_key(self):
        controller, nodes = build_fleet()
        old_key = controller.current_active_key()
        result = controller.rotate(now=100.0)
        self.assertTrue(result.converged)
        self.assertLessEqual(result.convergence_time, 3.0)
        self.assertEqual(result.generation, 1)
        self.assertEqual(result.acks, len(nodes))
        self.assertIn(0, result.revoked_generations)
        for node in nodes:
            self.assertEqual(node.key_store.active_generation, 1)
            self.assertTrue(node.key_store.is_generation_revoked(0))
            self.assertIsNone(node.key_store.key_for(old_key.name))

    def test_old_generation_ticket_cannot_resume_after_rotation(self):
        controller, nodes = build_fleet()
        old_key = controller.current_active_key()
        controller.rotate()
        # A stale proxy cache trying to re-publish the old key must be rejected.
        stale = nodes[0]
        with self.assertRaises(RevokedKeyError):
            stale.key_store.import_peer_key(old_key, KeyState.ACCEPTING)
        self.assertTrue(controller.is_revoked(0))

    def test_rotation_with_trust_change_bumps_epoch_everywhere(self):
        controller, nodes = build_fleet()
        result = controller.rotate(trust_changed=True)
        self.assertEqual(result.trust_epoch, 1)
        for node in nodes:
            self.assertEqual(node.key_store.trust_epoch, 1)
            active = node.key_store.active_key()
            self.assertEqual(active.trust_epoch, 1)

    def test_repeated_rotations_revoke_each_previous_generation(self):
        controller, nodes = build_fleet(3)
        controller.rotate()
        controller.rotate()
        result = controller.rotate()
        self.assertEqual(result.generation, 3)
        self.assertEqual(set(result.revoked_generations), {0, 1, 2})
        for node in nodes:
            for generation in range(3):
                self.assertTrue(node.key_store.is_generation_revoked(generation))
            self.assertEqual(node.key_store.active_generation, 3)

    def test_new_proxy_joining_after_rotation_gets_revocation_history(self):
        controller, _ = build_fleet(3)
        old_key = controller.current_active_key()
        controller.rotate()
        latecomer = EdgeProxy("proxy-late")
        controller.add_proxy(latecomer)
        self.assertEqual(latecomer.key_store.active_generation, 1)
        self.assertTrue(latecomer.key_store.is_generation_revoked(0))
        with self.assertRaises(RevokedKeyError):
            latecomer.key_store.import_peer_key(old_key, KeyState.ACCEPTING)

    def test_stale_revision_is_idempotent(self):
        _, nodes = build_fleet()
        revision_before = nodes[0].applied_revision
        nodes[0].apply_update(0, [], set(), 0)
        self.assertEqual(nodes[0].applied_revision, revision_before)

    def test_replay_cache_shared_via_controller(self):
        controller, _ = build_fleet()
        token = os.urandom(32)
        self.assertTrue(controller.replay_cache.try_consume(token))
        self.assertFalse(controller.replay_cache.try_consume(token))


if __name__ == "__main__":
    unittest.main()
