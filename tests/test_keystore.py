import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edge_tls.crypto import TicketKey  # noqa: E402
from edge_tls.keystore import KeyState, KeyStore, RevokedKeyError  # noqa: E402


class KeyStoreTest(unittest.TestCase):
    def setUp(self):
        self.store = KeyStore()
        self.key0 = TicketKey.generate(generation=0, trust_epoch=0, now=0.0)
        self.key1 = TicketKey.generate(generation=1, trust_epoch=0, now=1.0)
        self.store.add_key(self.key0)

    def test_active_key_mints_and_accepts(self):
        self.assertEqual(self.store.active_key(), self.key0)
        self.assertEqual(self.store.state_of(self.key0.name), KeyState.ACTIVE)

    def test_rotation_demotes_old_key_to_accepting(self):
        self.store.add_key(self.key1)
        self.assertEqual(self.store.active_key(), self.key1)
        self.assertEqual(self.store.state_of(self.key0.name), KeyState.ACCEPTING)
        self.assertIn(0, self.store.accepting_generations())
        self.assertIn(1, self.store.accepting_generations())

    def test_revoked_key_cannot_resume_or_be_reimported(self):
        self.store.add_key(self.key1)
        self.store.revoke(self.key0.name)
        self.assertEqual(self.store.state_of(self.key0.name), KeyState.REVOKED)
        self.assertIsNone(self.store.key_for(self.key0.name))
        self.assertTrue(self.store.is_generation_revoked(0))
        with self.assertRaises(RevokedKeyError):
            self.store.import_peer_key(self.key0, KeyState.ACCEPTING)
        with self.assertRaises(RevokedKeyError):
            self.store.add_key(self.key0)

    def test_stale_peer_cache_cannot_activate_older_generation(self):
        self.store.add_key(self.key1)
        self.store.revoke(self.key0.name)
        stale = TicketKey(
            name=os.urandom(8),
            generation=0,
            secret=os.urandom(48),
            created_at=2.0,
            trust_epoch=0,
        )
        with self.assertRaises(RevokedKeyError):
            self.store.import_peer_key(stale, KeyState.ACTIVE)

    def test_trust_epoch_is_monotonic(self):
        self.assertEqual(self.store.advance_trust_epoch(), 1)
        self.assertEqual(self.store.advance_trust_epoch(), 2)
        with self.assertRaises(ValueError):
            self.store.set_trust_epoch(1)

    def test_revocation_journal_is_bounded(self):
        store = KeyStore(revocation_capacity=4)
        for generation in range(10):
            key = TicketKey.generate(generation=generation, trust_epoch=0)
            store.add_key(key)
            store.revoke(key.name)
        self.assertLessEqual(len(store.revoked_generations()), 4)
        self.assertEqual(store.revocation_capacity, 4)

    def test_revoke_unknown_generation_is_noop(self):
        self.store.revoke_generation(99)
        self.assertFalse(self.store.is_generation_revoked(99))


if __name__ == "__main__":
    unittest.main()
