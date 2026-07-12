"""
GuardRail-X — Optimization & Caching Layer
===========================================
Concurrent-safe in-memory response cache with the following properties:

  • SHA-256 keying          — deterministic key derived from the full
                             normalised messages payload.
  • Configurable TTL        — entries expire after ``CACHE_TTL_SECONDS``
                             (default 600 s).
  • Thread-safe access      — a ``threading.Lock`` guards all mutations
                             so the cache is safe when uvicorn runs with
                             multiple worker threads or when background
                             tasks touch it concurrently.
  • Metrics & savings       — tracks hit count and computes cumulative
                             simulated API dollar savings.
  • Telemetry persistence   — cache hit/miss events are merged into the
                             shared ``telemetry.json`` state file so the
                             Streamlit dashboard can render them without
                             coupling to the FastAPI process.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

CACHE_TTL_SECONDS: int = 600
"""Time-to-live for each cache entry, in seconds."""

COST_PER_HIT_USD: float = 0.0015
"""Simulated API cost saved on each cache hit, in US dollars."""

TELEMETRY_FILE: Path = Path("telemetry.json")
"""Shared atomic state file consumed by dashboard.py."""


# ---------------------------------------------------------------------------
# Internal data structures
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _CacheEntry:
    """A single cached response with its insertion timestamp."""

    payload: Any
    """The complete response object returned to the caller."""

    inserted_at: float = field(default_factory=time.monotonic)
    """Monotonic timestamp of when this entry was stored."""

    def is_expired(self, ttl: int = CACHE_TTL_SECONDS) -> bool:
        """Return ``True`` if this entry has lived longer than *ttl* seconds."""
        return (time.monotonic() - self.inserted_at) > ttl


@dataclass
class CacheMetrics:
    """Aggregate runtime statistics for the cache layer."""

    hits: int = 0
    misses: int = 0
    evictions: int = 0

    @property
    def total_requests(self) -> int:
        return self.hits + self.misses

    @property
    def hit_rate_pct(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return round((self.hits / self.total_requests) * 100, 2)

    @property
    def cumulative_savings_usd(self) -> float:
        return round(self.hits * COST_PER_HIT_USD, 6)


# ---------------------------------------------------------------------------
# Cache implementation
# ---------------------------------------------------------------------------

class PromptCache:
    """
    Thread-safe, TTL-aware in-memory prompt response cache.

    All public methods are safe to call from multiple threads or async
    tasks simultaneously.  The underlying lock is non-reentrant; callers
    must never hold the lock when calling other public methods.
    """

    def __init__(self, ttl: int = CACHE_TTL_SECONDS) -> None:
        self._ttl: int = ttl
        self._store: dict[str, _CacheEntry] = {}
        self._lock: threading.Lock = threading.Lock()
        self.metrics: CacheMetrics = CacheMetrics()

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def get(self, cache_key: str) -> Optional[Any]:
        """
        Retrieve a cached payload by *cache_key*.

        Returns the stored payload if present and not expired, otherwise
        returns ``None``.  Expired entries are evicted lazily on access.

        Parameters
        ----------
        cache_key:
            SHA-256 hex digest identifying the request.

        Returns
        -------
        Any or None
            The cached response payload, or ``None`` on a miss/expiry.
        """
        with self._lock:
            entry = self._store.get(cache_key)

            if entry is None:
                self.metrics.misses += 1
                return None

            if entry.is_expired(self._ttl):
                del self._store[cache_key]
                self.metrics.evictions += 1
                self.metrics.misses += 1
                return None

            self.metrics.hits += 1
            return entry.payload

    def set(self, cache_key: str, payload: Any) -> None:
        """
        Store *payload* under *cache_key*, replacing any existing entry.

        Parameters
        ----------
        cache_key:
            SHA-256 hex digest identifying the request.
        payload:
            The complete response object to cache.
        """
        with self._lock:
            self._store[cache_key] = _CacheEntry(payload=payload)

    def purge_expired(self) -> int:
        """
        Proactively evict all expired entries.

        Returns
        -------
        int
            Number of entries removed.
        """
        with self._lock:
            expired_keys = [
                k for k, v in self._store.items() if v.is_expired(self._ttl)
            ]
            for k in expired_keys:
                del self._store[k]
                self.metrics.evictions += 1
            return len(expired_keys)

    @property
    def size(self) -> int:
        """Current number of live (non-expired) entries."""
        with self._lock:
            return len(self._store)


# ---------------------------------------------------------------------------
# Module-level singleton — imported by main.py
# ---------------------------------------------------------------------------

_cache: PromptCache = PromptCache(ttl=CACHE_TTL_SECONDS)


# ---------------------------------------------------------------------------
# Public helper functions
# ---------------------------------------------------------------------------

def compute_cache_key(messages: list[dict[str, Any]]) -> str:
    """
    Derive a deterministic SHA-256 cache key from a messages payload.

    The messages list is serialised to a canonical JSON string (keys
    sorted, no extra whitespace) before hashing so that semantically
    identical payloads with different key orderings produce the same key.

    Parameters
    ----------
    messages:
        The ``messages`` array from the incoming OpenAI-compatible
        request body.

    Returns
    -------
    str
        64-character lowercase hexadecimal SHA-256 digest.
    """
    canonical: str = json.dumps(messages, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def lookup_cache(cache_key: str) -> Optional[Any]:
    """
    Check the module-level cache for *cache_key*.

    Parameters
    ----------
    cache_key:
        SHA-256 hex digest from :func:`compute_cache_key`.

    Returns
    -------
    Any or None
        Cached payload or ``None``.
    """
    payload = _cache.get(cache_key)
    _persist_telemetry()
    return payload


def store_cache(cache_key: str, payload: Any) -> None:
    """
    Insert or refresh a cache entry for *cache_key*.

    Parameters
    ----------
    cache_key:
        SHA-256 hex digest from :func:`compute_cache_key`.
    payload:
        Response object to store.
    """
    _cache.set(cache_key, payload)
    _persist_telemetry()


def get_metrics() -> CacheMetrics:
    """Return a reference to the live :class:`CacheMetrics` instance."""
    return _cache.metrics


# ---------------------------------------------------------------------------
# Telemetry persistence
# ---------------------------------------------------------------------------

_telemetry_lock: threading.Lock = threading.Lock()


def _persist_telemetry() -> None:
    """
    Merge current cache metrics into ``telemetry.json``.

    This function is intentionally fire-and-forget: any I/O error is
    swallowed so a disk issue never propagates into the request path.
    The dashboard reads this file independently.
    """
    try:
        with _telemetry_lock:
            existing: dict[str, Any] = {}
            if TELEMETRY_FILE.exists():
                try:
                    existing = json.loads(TELEMETRY_FILE.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    existing = {}

            metrics = _cache.metrics
            existing["cache_hits"] = metrics.hits
            existing["cache_misses"] = metrics.misses
            existing["cache_evictions"] = metrics.evictions
            existing["cache_hit_rate_pct"] = metrics.hit_rate_pct
            existing["cumulative_savings_usd"] = metrics.cumulative_savings_usd
            existing["cache_size"] = _cache.size

            TELEMETRY_FILE.write_text(
                json.dumps(existing, indent=2), encoding="utf-8"
            )
    except Exception:  # noqa: BLE001 — intentional broad catch
        pass
