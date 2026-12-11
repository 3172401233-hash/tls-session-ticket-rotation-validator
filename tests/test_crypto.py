import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edge_tls.crypto import (  # noqa: E402
    DecryptError,
    SessionState,
    TicketCodec,
    TicketKey,
)


class CryptoTest(unittest.TestCase):
    def setUp(self):
        self.key = TicketKey.generate(generation=1, trust_epoch=2, now=1000.0)
        self.session = SessionState.new(
            client_id="client-a",
            tenant="tenant-a",
            server_identity="edge.example",
            trust_epoch=2,
            key_generation=1,
            now=1000.0,
        )

    def test_seal_and_open_roundtrip(self):
        ticket = TicketCodec.seal(self.key, self.session, lifetime=3600, now=1000.0)
        restored = TicketCodec.open(self.key, ticket, now=1001.0)
        self.assertEqual(restored, self.session)
        self.assertEqual(ticket.generation, 1)
        self.assertEqual(ticket.trust_epoch, 2)

    def test_tampered_ticket_fails_authentication(self):
        ticket = TicketCodec.seal(self.key, self.session, lifetime=3600, now=1000.0)
        from edge_tls.crypto import Ticket

        # Mutate the authenticated tenant field while keeping the blob valid.
        tampered = Ticket(
            **{**ticket.__dict__, "tenant": "tenant-attacker"}
        )
        with self.assertRaises(DecryptError):
            TicketCodec.open(self.key, tampered, now=1001.0)

        wire = bytearray(ticket.to_wire())
        wire[2] = ord("A") if wire[2] != ord("A") else ord("B")
        with self.assertRaises(DecryptError):
            Ticket.from_wire(bytes(wire))

    def test_wrong_key_is_rejected(self):
        ticket = TicketCodec.seal(self.key, self.session, lifetime=3600, now=1000.0)
        other = TicketKey.generate(generation=1, trust_epoch=2, now=1000.0)
        with self.assertRaises(DecryptError):
            TicketCodec.open(other, ticket, now=1001.0)

    def test_expired_ticket_is_rejected(self):
        ticket = TicketCodec.seal(self.key, self.session, lifetime=10, now=1000.0)
        with self.assertRaises(DecryptError):
            TicketCodec.open(self.key, ticket, now=1011.0)

    def test_malformed_wire_blob(self):
        from edge_tls.crypto import Ticket

        for blob in (b"", b"not-a-ticket", b"abc.def", b"."):
            with self.assertRaises(DecryptError):
                Ticket.from_wire(blob)

    def test_distinct_nonces_produce_distinct_ciphertexts(self):
        first = TicketCodec.seal(self.key, self.session, 3600, now=1000.0)
        second = TicketCodec.seal(self.key, self.session, 3600, now=1000.0)
        self.assertNotEqual(first.ciphertext, second.ciphertext)
        self.assertNotEqual(first.nonce, second.nonce)


if __name__ == "__main__":
    unittest.main()
