"""TLS resumption decision logic on an edge-proxy listener.

Every resumed session must match the *currently valid* ticket key, service
identity, tenant and trust epoch.  A failure in any check means the
``ClientHello`` is answered with a complete handshake - never with a
downgraded or cross-tenant session - and any offered early data is discarded.
"""

from __future__ import annotations

import enum
import threading
import time
from dataclasses import dataclass

from .bounded import BoundedCache, BoundedQueue, CacheFullError
from .cluster import EdgeProxy, RotationController
from .crypto import (
    DecryptError,
    SessionState,
    Ticket,
    TicketCodec,
)
from .replay import ReplayCache


class RejectReason(str, enum.Enum):
    NO_TICKET = "no_ticket"
    UNKNOWN_KEY = "unknown_or_revoked_key"
    KEY_REVOKED = "key_revoked"
    TRUST_EPOCH = "trust_epoch_changed"
    SERVER_IDENTITY = "server_identity_changed"
    TENANT_MISMATCH = "tenant_mismatch"
    EXPIRED = "ticket_expired"
    AUTH_FAILED = "ticket_auth_failed"
    SESSION_EVICTED = "session_evicted"


@dataclass(frozen=True)
class ResumptionDecision:
    resumed: bool
    reason: RejectReason | None
    session: SessionState | None
    full_handshake: bool

    @staticmethod
    def accept(session: SessionState) -> "ResumptionDecision":
        return ResumptionDecision(True, None, session, False)

    @staticmethod
    def reject(reason: RejectReason) -> "ResumptionDecision":
        return ResumptionDecision(False, reason, None, True)


class EarlyDataStatus(str, enum.Enum):
    ACCEPTED = "accepted"
    REPLAY_DETECTED = "replay_detected"
    RESUMPTION_REJECTED = "resumption_rejected"
    TOO_LARGE = "too_large"


@dataclass(frozen=True)
class EarlyDataResult:
    status: EarlyDataStatus
    executed: bool
    payload: bytes | None
    decision: ResumptionDecision


@dataclass(frozen=True)
class HandshakeJob:
    connection_id: str
    reason: RejectReason | None
    queued_at: float


@dataclass
class ListenerConfig:
    listener_id: str
    server_identity: str
    ticket_lifetime: float = 3600.0
    session_cache_capacity: int = 100_000
    pending_queue_capacity: int = 10_000


class Listener:
    """TLS endpoint owning one service identity and its bounded state."""

    def __init__(self, config: ListenerConfig, node: EdgeProxy,
                 controller: RotationController,
                 replay_cache: ReplayCache | None = None,
                 clock: callable = time.time) -> None:
        self.config = config
        self.node = node
        self._controller = controller
        self._replay = replay_cache or controller.replay_cache
        self._clock = clock
        # session id -> SessionState, populated after full handshakes.
        self.session_cache = BoundedCache(
            config.session_cache_capacity,
            ttl=config.ticket_lifetime,
            name=f"sessions:{config.listener_id}",
        )
        # Connections waiting for a full handshake under backpressure.
        self.pending_handshakes = BoundedQueue(
            config.pending_queue_capacity,
            name=f"pending:{config.listener_id}",
        )
        self.metrics = {
            "full_handshakes": 0,
            "fallback_full_handshakes": 0,
            "backpressure_direct_handshakes": 0,
            "resumptions": 0,
            "rejections": 0,
            "early_data_executed": 0,
            "early_data_replays": 0,
        }
        self._lock = threading.Lock()

    @property
    def server_identity(self) -> str:
        return self.config.server_identity

    def full_handshake(self, client_id: str, tenant: str) -> tuple[SessionState, Ticket]:
        """Perform a complete handshake, cache the session and issue a ticket."""
        now = self._clock()
        key = self.node.key_store.active_key()
        if key.trust_epoch != self.node.key_store.trust_epoch:
            raise RuntimeError("active key predates current trust epoch")
        session = SessionState.new(
            client_id=client_id,
            tenant=tenant,
            server_identity=self.config.server_identity,
            trust_epoch=self.node.key_store.trust_epoch,
            key_generation=key.generation,
            now=now,
        )
        ticket = TicketCodec.seal(
            key, session, self.config.ticket_lifetime, now=now
        )
        self.session_cache.put(session.session_id.hex(), session)
        with self._lock:
            self.metrics["full_handshakes"] += 1
        return session, ticket

    def resume(self, ticket_wire: bytes, *, tenant_hint: str | None = None,
               now: float | None = None) -> ResumptionDecision:
        """Validate every binding on a ticket; reject => full handshake."""
        current = self._clock() if now is None else now
        try:
            ticket = Ticket.from_wire(ticket_wire)
        except DecryptError:
            return self._reject(RejectReason.AUTH_FAILED)

        # Trust/config binding is checked first: a trust change invalidates
        # every old ticket regardless of local key cache state.
        if ticket.trust_epoch != self.node.key_store.trust_epoch:
            return self._reject(RejectReason.TRUST_EPOCH)

        # A generation revoked cluster-wide must never resume, even if a local
        # peer cache still holds the key material.
        if self._controller.is_revoked(ticket.generation):
            return self._reject(RejectReason.KEY_REVOKED)

        key = self.node.key_store.key_for(ticket.key_name)
        if key is None:
            reason = (
                RejectReason.KEY_REVOKED
                if self.node.key_store.is_generation_revoked(ticket.generation)
                else RejectReason.UNKNOWN_KEY
            )
            return self._reject(reason)
        if ticket.server_identity != self.config.server_identity:
            return self._reject(RejectReason.SERVER_IDENTITY)

        try:
            session = TicketCodec.open(key, ticket, now=current)
        except DecryptError as exc:
            reason = (
                RejectReason.EXPIRED
                if "expired" in str(exc)
                else RejectReason.AUTH_FAILED
            )
            return self._reject(reason)

        if session.tenant != ticket.tenant:
            return self._reject(RejectReason.TENANT_MISMATCH)
        if tenant_hint is not None and session.tenant != tenant_hint:
            return self._reject(RejectReason.TENANT_MISMATCH)

        cached = self.session_cache.get(session.session_id.hex())
        if cached is None:
            return self._reject(RejectReason.SESSION_EVICTED)
        if cached.tenant != session.tenant or cached.client_id != session.client_id:
            # mTLS session must never land on a different tenant/identity.
            return self._reject(RejectReason.TENANT_MISMATCH)

        with self._lock:
            self.metrics["resumptions"] += 1
        return ResumptionDecision.accept(session)

    def handle_client_hello(
        self,
        connection_id: str,
        ticket_wire: bytes | None,
        *,
        tenant_hint: str | None = None,
        early_data: bytes | None = None,
        client_hello_nonce: bytes | None = None,
        now: float | None = None,
    ) -> tuple[ResumptionDecision, EarlyDataResult | None]:
        """Full entry point: resumption decision plus early-data handling."""
        if ticket_wire is None:
            decision = self._reject(RejectReason.NO_TICKET)
            ed = self._discard_early_data(
                early_data, decision, EarlyDataStatus.RESUMPTION_REJECTED
            )
            return decision, ed

        decision = self.resume(
            ticket_wire, tenant_hint=tenant_hint, now=now
        )
        if not decision.resumed:
            ed = self._discard_early_data(
                early_data, decision, EarlyDataStatus.RESUMPTION_REJECTED
            )
            self._enqueue_fallback(connection_id, decision.reason)
            return decision, ed

        if early_data is None:
            return decision, None

        assert decision.session is not None
        session = decision.session
        if len(early_data) > session.early_data_max:
            ed = EarlyDataResult(
                EarlyDataStatus.TOO_LARGE, False, None, decision
            )
            return decision, ed

        nonce = client_hello_nonce or session.session_id
        token = ReplayCache.token(session.session_id, nonce)
        if not self._replay.try_consume(token):
            with self._lock:
                self.metrics["early_data_replays"] += 1
            return decision, EarlyDataResult(
                EarlyDataStatus.REPLAY_DETECTED, False, None, decision
            )

        with self._lock:
            self.metrics["early_data_executed"] += 1
        return decision, EarlyDataResult(
            EarlyDataStatus.ACCEPTED, True, early_data, decision
        )

    def _discard_early_data(self, payload: bytes | None,
                            decision: ResumptionDecision,
                            status: EarlyDataStatus) -> EarlyDataResult | None:
        if payload is None:
            return None
        return EarlyDataResult(status, False, None, decision)

    def _enqueue_fallback(self, connection_id: str,
                          reason: RejectReason | None) -> None:
        job = HandshakeJob(connection_id, reason, self._clock())
        try:
            self.pending_handshakes.put_nowait(job)
        except CacheFullError:
            # Bounded backpressure: run the full handshake immediately rather
            # than queueing unbounded state; the connection still gets a
            # correct full handshake, never a wrong resumed session.
            with self._lock:
                self.metrics["backpressure_direct_handshakes"] += 1
        with self._lock:
            self.metrics["fallback_full_handshakes"] += 1

    def _reject(self, reason: RejectReason) -> ResumptionDecision:
        with self._lock:
            self.metrics["rejections"] += 1
        return ResumptionDecision.reject(reason)

    def memory_usage(self) -> dict[str, int]:
        return {
            "session_cache_size": len(self.session_cache),
            "session_cache_capacity": self.session_cache.capacity,
            "pending_size": len(self.pending_handshakes),
            "pending_capacity": self.pending_handshakes.capacity,
            "replay_size": len(self._replay),
            "replay_capacity": self._replay.capacity,
            "revocation_size": len(
                self.node.key_store.revoked_generations()
            ),
            "revocation_capacity": self.node.key_store.revocation_capacity,
        }
