"""Single-use early-data anti-replay cache.

TLS 1.3 0-RTT early data is replayable at the wire level, so a server must
track which PSK/session identifiers have already consumed their single
early-data allowance.  The cache is bounded (LRU + TTL) and shared across the
proxy fleet's view through the rotation controller, so a replayed
``ClientHello`` cannot execute early data a second time on a different proxy or
after the backend has switched.
"""

from __future__ import annotations

import hmac
import threading

from .bounded import BoundedCache


class ReplayCache:
    """Remembers consumed early-data tokens; every token is accepted once."""

    def __init__(self, capacity: int = 100_000, ttl: float = 300.0) -> None:
        self._cache = BoundedCache(capacity, ttl=ttl, name="replay")
        self._lock = threading.Lock()
        self.duplicates_blocked = 0

    @staticmethod
    def token(session_id: bytes, client_hello_nonce: bytes) -> bytes:
        """Derive the replay token for an early-data attempt."""
        return hmac.new(session_id, client_hello_nonce, "sha256").digest()

    def try_consume(self, token: bytes) -> bool:
        """Atomically claim a token.

        Returns ``True`` exactly once per token; every subsequent attempt gets
        ``False`` so the caller must reject/discard the early data.
        """
        key = token.hex()
        with self._lock:
            if self._cache.contains(key):
                self.duplicates_blocked += 1
                return False
            self._cache.put(key, 1)
            return True

    def contains(self, token: bytes) -> bool:
        return self._cache.contains(token.hex())

    def __len__(self) -> int:
        return len(self._cache)

    @property
    def capacity(self) -> int:
        return self._cache.capacity

    @property
    def evictions(self) -> int:
        return self._cache.evictions
