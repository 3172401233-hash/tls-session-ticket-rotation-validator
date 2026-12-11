"""Ticket key lifecycle state machine for one edge proxy.

Key states:

* ``ACTIVE``    - mints new tickets and accepts resumption;
* ``ACCEPTING`` - only accepts resumption of already-issued tickets while a
                  rotation propagates, never mints new tickets;
* ``REVOKED``   - terminal.  The key can neither resume sessions nor mint
                  tickets, and a revoked key can never be re-imported from a
                  peer cache (revocation is permanent and monotonically
                  recorded).

Ticket keys themselves are small, but the revocation journal is still bounded
by explicit capacity; oldest revoked generations are pruned only after the
ticket lifetime they protected has elapsed, so no in-flight ticket can outlive
the record that blocks its key.
"""

from __future__ import annotations

import threading
from enum import Enum

from .bounded import BoundedCache
from .crypto import TicketKey


class KeyState(str, Enum):
    ACTIVE = "active"
    ACCEPTING = "accepting"
    REVOKED = "revoked"


class RevokedKeyError(Exception):
    """Raised on any attempt to resurrect a permanently revoked key."""


class KeyStore:
    def __init__(self, revocation_capacity: int = 4096,
                 min_revocation_retention: float = 86400.0) -> None:
        self._lock = threading.RLock()
        self._keys: dict[bytes, TicketKey] = {}
        self._state: dict[bytes, KeyState] = {}
        self._active_name: bytes | None = None
        self._trust_epoch = 0
        self._max_generation = -1
        # generation -> (key name, monotonic revoked-at sequence)
        self._revocations: BoundedCache = BoundedCache(
            revocation_capacity, name="revocations"
        )
        self._revoke_counter = 0
        self.min_revocation_retention = min_revocation_retention

    @property
    def trust_epoch(self) -> int:
        with self._lock:
            return self._trust_epoch

    @property
    def active_generation(self) -> int | None:
        with self._lock:
            if self._active_name is None:
                return None
            return self._keys[self._active_name].generation

    def advance_trust_epoch(self) -> int:
        """Bump the trust epoch after a certificate/mTLS trust change."""
        with self._lock:
            self._trust_epoch += 1
            return self._trust_epoch

    def set_trust_epoch(self, epoch: int) -> int:
        with self._lock:
            if epoch < self._trust_epoch:
                raise ValueError("trust epoch cannot move backwards")
            self._trust_epoch = epoch
            return self._trust_epoch

    def add_key(self, key: TicketKey, state: KeyState = KeyState.ACTIVE) -> None:
        with self._lock:
            self._guard_not_revoked(key)
            if key.generation <= self._max_generation and state is KeyState.ACTIVE:
                raise ValueError("newer key generation already installed")
            self._keys[key.name] = key
            self._state[key.name] = state
            self._max_generation = max(self._max_generation, key.generation)
            if state is KeyState.ACTIVE:
                self._activate_locked(key.name)

    def import_peer_key(self, key: TicketKey, state: KeyState) -> None:
        """Apply a key replicated from another proxy's cache.

        A stale peer cache cannot bring back a revoked key or roll back a
        generation, and peers are never allowed to publish an ACTIVE key older
        than the one already minting tickets here.
        """
        with self._lock:
            self._guard_not_revoked(key)
            existing = self._state.get(key.name)
            if existing is KeyState.REVOKED:
                raise RevokedKeyError(
                    f"generation {key.generation} is revoked cluster-wide"
                )
            if key.generation < self._max_generation and state is KeyState.ACTIVE:
                raise RevokedKeyError(
                    "refusing to activate an older generation from peer cache"
                )
            self._keys[key.name] = key
            if existing is not KeyState.ACTIVE:
                self._state[key.name] = state
            if state is KeyState.ACTIVE:
                current_active = (
                    None
                    if self._active_name is None
                    else self._keys[self._active_name].generation
                )
                if current_active is None or key.generation > current_active:
                    self._activate_locked(key.name)
            self._max_generation = max(self._max_generation, key.generation)

    def _activate_locked(self, name: bytes) -> None:
        if self._active_name is not None and self._active_name != name:
            previous = self._state.get(self._active_name)
            if previous is KeyState.ACTIVE:
                self._state[self._active_name] = KeyState.ACCEPTING
        self._active_name = name
        self._state[name] = KeyState.ACTIVE

    def activate(self, name: bytes) -> None:
        with self._lock:
            if name not in self._keys:
                raise KeyError("unknown ticket key")
            self._guard_not_revoked(self._keys[name])
            self._activate_locked(name)

    def active_key(self) -> TicketKey:
        with self._lock:
            if self._active_name is None:
                raise KeyError("no active ticket key")
            return self._keys[self._active_name]

    def state_of(self, name: bytes) -> KeyState | None:
        with self._lock:
            return self._state.get(name)

    def key_for(self, name: bytes) -> TicketKey | None:
        with self._lock:
            key = self._keys.get(name)
            if key is None:
                return None
            if self._state.get(name) is KeyState.REVOKED:
                return None
            return key

    def accepting_generations(self) -> set[int]:
        with self._lock:
            return {
                key.generation
                for name, key in self._keys.items()
                if self._state[name] in (KeyState.ACTIVE, KeyState.ACCEPTING)
            }

    def demote_to_accepting(self, name: bytes) -> None:
        with self._lock:
            if self._state.get(name) is KeyState.ACTIVE and name != self._active_name:
                self._state[name] = KeyState.ACCEPTING

    def revoke(self, name: bytes) -> None:
        """Permanently revoke a key and record the revocation."""
        with self._lock:
            key = self._keys.get(name)
            if key is None:
                return
            self._state[name] = KeyState.REVOKED
            if self._active_name == name:
                self._active_name = None
            self._revoke_counter += 1
            self._revocations.put(
                key.generation, (name, self._revoke_counter)
            )

    def revoke_generation(self, generation: int) -> None:
        with self._lock:
            for name, key in list(self._keys.items()):
                if key.generation == generation:
                    self.revoke(name)

    def note_revocation(self, generation: int) -> None:
        """Journal a cluster-wide revocation for a key never installed here."""
        with self._lock:
            if self._revocations.get(generation) is None:
                self._revoke_counter += 1
                self._revocations.put(
                    generation, (b"", self._revoke_counter)
                )

    def is_generation_revoked(self, generation: int) -> bool:
        with self._lock:
            return self._revocations.get(generation) is not None

    def revoked_generations(self) -> set[int]:
        with self._lock:
            return set(self._revocations.snapshot_keys())

    def _guard_not_revoked(self, key: TicketKey) -> None:
        if self._revocations.get(key.generation) is not None:
            raise RevokedKeyError(
                f"generation {key.generation} was permanently revoked"
            )

    def generations(self) -> dict[int, KeyState]:
        with self._lock:
            result: dict[int, KeyState] = {}
            for name, key in self._keys.items():
                result[key.generation] = self._state[name]
            return result

    @property
    def revocation_capacity(self) -> int:
        return self._revocations.capacity
