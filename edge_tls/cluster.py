"""Cluster-wide ticket rotation coordination across edge proxies.

The :class:`RotationController` is the single authority that distributes key
state to every :class:`EdgeProxy`.  Rotation is a two-phase protocol:

1. the new generation is installed as ``ACCEPTING`` on every proxy so that
   tickets minted during propagation are already understood everywhere;
2. once every proxy has acknowledged phase 1, the new generation is promoted to
   ``ACTIVE`` and the old generation is permanently ``REVOKED`` everywhere.

Revocation is pushed together with a monotonically increasing cluster
revision, and each proxy refuses to accept a peer-cached key whose generation
appears in its revocation journal.  This makes key resurrection impossible even
if a proxy holds a stale local cache.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .crypto import TicketKey
from .keystore import KeyState, KeyStore, RevokedKeyError
from .replay import ReplayCache


@dataclass
class RotationResult:
    generation: int
    trust_epoch: int
    converged: bool
    convergence_time: float
    acks: int
    proxies: int
    revoked_generations: list[int] = field(default_factory=list)


class EdgeProxy:
    """One edge proxy node with its own replicated key store view."""

    def __init__(self, proxy_id: str,
                 revocation_capacity: int = 4096) -> None:
        self.proxy_id = proxy_id
        self.key_store = KeyStore(revocation_capacity=revocation_capacity)
        self.applied_revision = -1
        self.healthy = True

    def apply_update(self, revision: int, keys: list[tuple[TicketKey, KeyState]],
                     revoked: set[int], trust_epoch: int) -> None:
        """Apply one cluster state revision atomically.

        Revocations are applied first so a key re-published by a stale peer in
        the same batch is still rejected.
        """
        if revision <= self.applied_revision:
            return
        for generation in revoked:
            # Record revocations even for generations this proxy never held,
            # so a stale peer cache cannot introduce them later.
            self.key_store.revoke_generation(generation)
            self.key_store.note_revocation(generation)
        self.key_store.set_trust_epoch(trust_epoch)
        for key, state in keys:
            if self.key_store.is_generation_revoked(key.generation):
                continue
            try:
                self.key_store.import_peer_key(key, state)
            except RevokedKeyError:
                continue
        self.applied_revision = revision

    def has_generation_state(self, generation: int, state: KeyState) -> bool:
        return self.key_store.generations().get(generation) is state


class RotationController:
    def __init__(self, convergence_budget: float = 3.0,
                 propagation_delay: float = 0.0) -> None:
        self._lock = threading.RLock()
        self._proxies: dict[str, EdgeProxy] = {}
        self._revision = 0
        self._generation = -1
        self._trust_epoch = 0
        self._keys_by_generation: dict[int, TicketKey] = {}
        self._key_states: dict[int, KeyState] = {}
        self._revoked: set[int] = set()
        self.convergence_budget = convergence_budget
        # Simulated one-way propagation latency; zero by default in unit tests.
        self.propagation_delay = propagation_delay
        self.replay_cache = ReplayCache()
        self.last_convergence_time = 0.0

    def add_proxy(self, proxy: EdgeProxy) -> None:
        with self._lock:
            self._proxies[proxy.proxy_id] = proxy
            if self._generation >= 0:
                self._publish_locked(proxy)

    @property
    def proxies(self) -> dict[str, EdgeProxy]:
        return dict(self._proxies)

    @property
    def revision(self) -> int:
        return self._revision

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def trust_epoch(self) -> int:
        return self._trust_epoch

    def bootstrap(self) -> TicketKey:
        """Create generation 0 at trust epoch 0 and distribute it."""
        with self._lock:
            key = TicketKey.generate(generation=0, trust_epoch=0)
            self._generation = 0
            self._keys_by_generation[0] = key
            self._key_states[0] = KeyState.ACTIVE
            self._revision += 1
            for proxy in self._proxies.values():
                proxy.apply_update(
                    self._revision,
                    self._state_snapshot_locked(),
                    set(self._revoked),
                    self._trust_epoch,
                )
            return key

    def rotate(self, *, trust_changed: bool = False,
               now: float | None = None) -> RotationResult:
        """Run a full two-phase rotation and return convergence metrics."""
        clock = time.monotonic if now is None else (lambda: now)
        start = clock()
        with self._lock:
            if self._generation < 0:
                raise RuntimeError("controller must be bootstrapped first")

            if trust_changed:
                self._trust_epoch += 1

            new_generation = self._generation + 1
            new_key = TicketKey.generate(
                generation=new_generation, trust_epoch=self._trust_epoch
            )
            old_generation = self._generation

            # Phase 1: new key is ACCEPTING on every proxy.
            self._keys_by_generation[new_generation] = new_key
            self._key_states[new_generation] = KeyState.ACCEPTING
            self._key_states[old_generation] = KeyState.ACCEPTING
            self._publish_all_locked()
            phase1_ok = all(
                p.has_generation_state(new_generation, KeyState.ACCEPTING)
                for p in self._proxies.values() if p.healthy
            )
            if not phase1_ok:
                raise RuntimeError("phase 1 propagation failed")

            # Phase 2: new key ACTIVE, old generation revoked cluster-wide.
            self._generation = new_generation
            self._key_states[new_generation] = KeyState.ACTIVE
            self._key_states[old_generation] = KeyState.REVOKED
            self._revoked.add(old_generation)
            result = self._publish_all_locked()

            converged = all(
                p.key_store.is_generation_revoked(old_generation)
                and p.key_store.active_generation == new_generation
                for p in self._proxies.values() if p.healthy
            )
            elapsed = clock() - start
            # Include simulated propagation cost in deterministic tests.
            elapsed += self.propagation_delay
            self.last_convergence_time = elapsed
            return RotationResult(
                generation=new_generation,
                trust_epoch=self._trust_epoch,
                converged=converged and elapsed <= self.convergence_budget,
                convergence_time=elapsed,
                acks=result,
                proxies=len([p for p in self._proxies.values() if p.healthy]),
                revoked_generations=sorted(self._revoked),
            )

    def current_active_key(self) -> TicketKey:
        return self._keys_by_generation[self._generation]

    def key_for_generation(self, generation: int) -> TicketKey | None:
        """Return key material for a generation, or ``None`` if revoked."""
        if generation in self._revoked:
            return None
        return self._keys_by_generation.get(generation)

    def is_revoked(self, generation: int) -> bool:
        return generation in self._revoked

    def _state_snapshot_locked(self) -> list[tuple[TicketKey, KeyState]]:
        return [
            (self._keys_by_generation[g], self._key_states[g])
            for g in sorted(self._keys_by_generation)
            if g not in self._revoked
        ]

    def _publish_locked(self, proxy: EdgeProxy) -> None:
        self._revision += 1
        proxy.apply_update(
            self._revision,
            self._state_snapshot_locked(),
            set(self._revoked),
            self._trust_epoch,
        )

    def _publish_all_locked(self) -> int:
        acks = 0
        for proxy in self._proxies.values():
            if not proxy.healthy:
                continue
            self._revision += 1
            proxy.apply_update(
                self._revision,
                self._state_snapshot_locked(),
                set(self._revoked),
                self._trust_epoch,
            )
            acks += 1
        return acks
