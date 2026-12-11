"""Authenticated ticket primitives built only from the Python standard library.

Real TLS 1.3 ticket wrapping uses AES-GCM/AES-CBC + HMAC with keys derived via
HKDF.  The third-party ``cryptography`` package is unavailable here, so the
same encrypt-then-MAC structure is reproduced with HMAC-SHA256:

* per-ticket keys are HKDF derived from the long-lived ticket key secret;
* payload is XORed with an HMAC-based counter keystream;
* the complete ticket (including every routing/binding field) is authenticated
  with HMAC-SHA256 and verified in constant time before any payload is used.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field

HASH_LEN = 32


class DecryptError(Exception):
    """Raised when a ticket is malformed, expired or fails authentication."""


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac.new(
            prk, previous + info + bytes([counter]), hashlib.sha256
        ).digest()
        out.extend(previous)
        counter += 1
    return bytes(out[:length])


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = HASH_LEN) -> bytes:
    return _hkdf_expand(_hkdf_extract(salt, ikm), info, length)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            key, nonce + counter.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


@dataclass(frozen=True)
class TicketKey:
    """A cluster-wide ticket protection key at one key generation."""

    name: bytes
    generation: int
    secret: bytes
    created_at: float
    trust_epoch: int

    @staticmethod
    def generate(generation: int, trust_epoch: int, now: float | None = None) -> "TicketKey":
        return TicketKey(
            name=os.urandom(8),
            generation=generation,
            secret=os.urandom(48),
            created_at=time.time() if now is None else now,
            trust_epoch=trust_epoch,
        )

    def _derived(self, nonce: bytes) -> tuple[bytes, bytes]:
        prk = _hkdf_extract(b"edge-tls-ticket-v1", self.secret)
        enc_key = _hkdf_expand(prk, b"enc" + nonce, HASH_LEN)
        mac_key = _hkdf_expand(prk, b"mac" + nonce, HASH_LEN)
        return enc_key, mac_key


@dataclass(frozen=True)
class SessionState:
    """The security state a resumed connection must be bound to."""

    session_id: bytes
    master_secret: bytes
    client_id: str
    tenant: str
    server_identity: str
    trust_epoch: int
    key_generation: int
    early_data_max: int
    created_at: float

    @staticmethod
    def new(
        client_id: str,
        tenant: str,
        server_identity: str,
        trust_epoch: int,
        key_generation: int,
        now: float | None = None,
        early_data_max: int = 16384,
    ) -> "SessionState":
        return SessionState(
            session_id=os.urandom(16),
            master_secret=os.urandom(48),
            client_id=client_id,
            tenant=tenant,
            server_identity=server_identity,
            trust_epoch=trust_epoch,
            key_generation=key_generation,
            early_data_max=early_data_max,
            created_at=time.time() if now is None else now,
        )


@dataclass(frozen=True)
class Ticket:
    """An authenticated, self-contained session ticket (wire blob analogue)."""

    key_name: bytes
    generation: int
    trust_epoch: int
    server_identity: str
    tenant: str
    session_id: bytes
    issued_at: float
    expires_at: float
    nonce: bytes
    ciphertext: bytes
    tag: bytes = field(repr=False)

    def to_wire(self) -> bytes:
        body = {
            "key_name": base64.b64encode(self.key_name).decode(),
            "generation": self.generation,
            "trust_epoch": self.trust_epoch,
            "server_identity": self.server_identity,
            "tenant": self.tenant,
            "session_id": base64.b64encode(self.session_id).decode(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": base64.b64encode(self.nonce).decode(),
            "ct": base64.b64encode(self.ciphertext).decode(),
        }
        payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
        return base64.b64encode(payload) + b"." + base64.b64encode(self.tag)

    @staticmethod
    def from_wire(blob: bytes) -> "Ticket":
        try:
            payload_b64, tag_b64 = blob.split(b".", 1)
            payload = base64.b64decode(payload_b64, validate=True)
            tag = base64.b64decode(tag_b64, validate=True)
            body = json.loads(payload.decode())
            return Ticket(
                key_name=base64.b64decode(body["key_name"], validate=True),
                generation=int(body["generation"]),
                trust_epoch=int(body["trust_epoch"]),
                server_identity=str(body["server_identity"]),
                tenant=str(body["tenant"]),
                session_id=base64.b64decode(body["session_id"], validate=True),
                issued_at=float(body["issued_at"]),
                expires_at=float(body["expires_at"]),
                nonce=base64.b64decode(body["nonce"], validate=True),
                ciphertext=base64.b64decode(body["ct"], validate=True),
                tag=tag,
            )
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise DecryptError("malformed ticket") from exc


class TicketCodec:
    """Seals and opens tickets under a :class:`TicketKey`."""

    @staticmethod
    def seal(key: TicketKey, session: SessionState, lifetime: float,
             now: float | None = None) -> Ticket:
        issued_at = time.time() if now is None else now
        nonce = os.urandom(16)
        enc_key, mac_key = key._derived(nonce)

        inner = json.dumps(
            {
                "session_id": base64.b64encode(session.session_id).decode(),
                "master_secret": base64.b64encode(session.master_secret).decode(),
                "client_id": session.client_id,
                "tenant": session.tenant,
                "server_identity": session.server_identity,
                "trust_epoch": session.trust_epoch,
                "key_generation": session.key_generation,
                "early_data_max": session.early_data_max,
                "created_at": session.created_at,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        ciphertext = _xor(inner, _keystream(enc_key, nonce, len(inner)))

        ticket = Ticket(
            key_name=key.name,
            generation=key.generation,
            trust_epoch=session.trust_epoch,
            server_identity=session.server_identity,
            tenant=session.tenant,
            session_id=session.session_id,
            issued_at=issued_at,
            expires_at=issued_at + lifetime,
            nonce=nonce,
            ciphertext=ciphertext,
            tag=b"",
        )
        payload, _ = ticket.to_wire().split(b".", 1)
        tag = hmac.new(mac_key, payload, hashlib.sha256).digest()
        return Ticket(**{**ticket.__dict__, "tag": tag})

    @staticmethod
    def open(key: TicketKey, ticket: Ticket, now: float | None = None) -> SessionState:
        current = time.time() if now is None else now
        if ticket.expires_at <= current:
            raise DecryptError("ticket expired")
        if ticket.key_name != key.name:
            raise DecryptError("ticket key name mismatch")

        enc_key, mac_key = key._derived(ticket.nonce)
        payload, _ = ticket.to_wire().split(b".", 1)
        expected = hmac.new(mac_key, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, ticket.tag):
            raise DecryptError("ticket authentication failed")

        inner_raw = _xor(ticket.ciphertext, _keystream(enc_key, ticket.nonce,
                                                       len(ticket.ciphertext)))
        try:
            inner = json.loads(inner_raw.decode())
            state = SessionState(
                session_id=base64.b64decode(inner["session_id"], validate=True),
                master_secret=base64.b64decode(inner["master_secret"], validate=True),
                client_id=str(inner["client_id"]),
                tenant=str(inner["tenant"]),
                server_identity=str(inner["server_identity"]),
                trust_epoch=int(inner["trust_epoch"]),
                key_generation=int(inner["key_generation"]),
                early_data_max=int(inner["early_data_max"]),
                created_at=float(inner["created_at"]),
            )
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise DecryptError("malformed session payload") from exc

        if state.session_id != ticket.session_id:
            raise DecryptError("session id mismatch")
        if state.trust_epoch != ticket.trust_epoch:
                raise DecryptError("trust epoch mismatch")
        if state.server_identity != ticket.server_identity:
            raise DecryptError("server identity mismatch")
        if state.tenant != ticket.tenant:
            raise DecryptError("tenant mismatch")
        if state.key_generation != ticket.generation:
            raise DecryptError("key generation mismatch")
        return state
