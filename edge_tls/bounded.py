"""Bounded in-memory data structures with hard, real capacity limits.

Every cache and queue used on the hot TLS path has an explicit maximum size so
memory can never grow without bound under attack traffic:

* :class:`BoundedCache` is an LRU cache that evicts the least recently used
  entry once full (never blocks the handshake path);
* :class:`BoundedQueue` rejects new entries once full, surfacing backpressure
  via :class:`CacheFullError` instead of silently growing.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator


class CacheFullError(Exception):
    """Raised when a bounded queue is full and backpressure is required."""


class BoundedCache:
    """Thread-safe LRU cache with a hard entry cap."""

    def __init__(self, capacity: int, ttl: float | None = None,
                 name: str = "cache") -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._ttl = ttl
        self.name = name
        self._data: OrderedDict[object, tuple[object, float]] = OrderedDict()
        self._lock = threading.RLock()
        self.evictions = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    def get(self, key: object) -> object | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            value, inserted_at = entry
            if self._ttl is not None and time.monotonic() - inserted_at > self._ttl:
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return value

    def put(self, key: object, value: object) -> None:
        with self._lock:
            if key in self._data:
                self._data.move_to_end(key)
            self._data[key] = (value, time.monotonic())
            while len(self._data) > self._capacity:
                self._data.popitem(last=False)
                self.evictions += 1

    def delete(self, key: object) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def contains(self, key: object) -> bool:
        return self.get(key) is not None

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def snapshot_keys(self) -> list[object]:
        with self._lock:
            return list(self._data.keys())

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __iter__(self) -> Iterator[object]:
        with self._lock:
            return iter(list(self._data.keys()))


class BoundedQueue:
    """Thread-safe FIFO queue with a hard entry cap and optional timeout."""

    def __init__(self, capacity: int, name: str = "queue") -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self.name = name
        self._items: deque[object] = deque()
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)
        self.rejected = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    def put_nowait(self, item: object) -> None:
        with self._not_full:
            if len(self._items) >= self._capacity:
                self.rejected += 1
                raise CacheFullError(f"{self.name} is full")
            self._items.append(item)
            self._not_empty.notify()

    def put(self, item: object, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._not_full:
            while len(self._items) >= self._capacity:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    self.rejected += 1
                    return False
                self._not_full.wait(remaining)
            self._items.append(item)
            self._not_empty.notify()
            return True

    def get_nowait(self) -> object | None:
        with self._not_empty:
            if not self._items:
                return None
            item = self._items.popleft()
            self._not_full.notify()
            return item

    def get(self, timeout: float | None = None) -> object | None:
        with self._not_empty:
            if not self._items:
                self._not_empty.wait(timeout)
            if not self._items:
                return None
            item = self._items.popleft()
            self._not_full.notify()
            return item

    def drain(self) -> list[object]:
        with self._lock:
            items = list(self._items)
            self._items.clear()
            self._not_full.notify_all()
            return items

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def bounded_call(cache: BoundedCache, key: object, loader: Callable[[], object]) -> object:
    """Return cached value or load it, never exceeding the cache capacity."""
    cached = cache.get(key)
    if cached is not None:
        return cached
    value = loader()
    cache.put(key, value)
    return value
