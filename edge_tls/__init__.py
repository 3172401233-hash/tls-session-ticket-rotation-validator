"""Edge-proxy TLS session-ticket rotation simulator and validator.

The package models the security-critical parts of TLS 1.3 session resumption
across a fleet of edge proxies without implementing the wire protocol:

* ticket key lifecycle (active / accepting / revoked) with monotonic
   generations and a trust epoch that changes whenever certificate/mTLS trust
   configuration changes;
* session tickets bound to key generation, server identity, tenant and trust
   epoch, authenticated with an AEAD-style construction (HMAC-SHA256 +
   AES-CTR from the standard library);
* a coordinated rotation controller that revokes keys cluster-wide so that no
   peer cache can resurrect an old key;
* bounded ticket, session, revocation and pending-handshake caches;
* single-use early-data anti-replay and strict full-handshake fallback on any
   resumption failure.
"""

from .crypto import (
    TicketKey,
    Ticket,
    SessionState,
    TicketCodec,
    DecryptError,
)
from .keystore import KeyStore, KeyState
from .cluster import RotationController, EdgeProxy, RotationResult
from .replay import ReplayCache
from .bounded import BoundedCache, BoundedQueue, CacheFullError
from .proxy import ResumptionDecision, EarlyDataResult, Listener

__all__ = [
    "TicketKey",
    "Ticket",
    "SessionState",
    "TicketCodec",
    "DecryptError",
    "KeyStore",
    "KeyState",
    "RotationController",
    "EdgeProxy",
    "RotationResult",
    "ReplayCache",
    "BoundedCache",
    "BoundedQueue",
    "CacheFullError",
    "ResumptionDecision",
    "EarlyDataResult",
    "Listener",
]
