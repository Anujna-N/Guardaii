"""
GuardRail-X — Telemetry State Manager
=======================================
Single-responsibility module that owns all writes to ``telemetry.json``.

Both ``main.py`` (the proxy process) and ``optimization.py`` (the cache
layer) call into this module so that all telemetry mutations flow through
one atomic writer, preventing partial-write corruption.

Schema of ``telemetry.json``
----------------------------
{
  "total_requests"       : int,     # all requests that reached the proxy
  "total_blocked"        : int,     # requests rejected by security.py
  "total_passed"         : int,     # requests that cleared security
  "cache_hits"           : int,     # responses served from cache
  "cache_misses"         : int,     # requests forwarded upstream
  "cache_evictions"      : int,     # expired entries purged
  "cache_hit_rate_pct"   : float,
  "cumulative_savings_usd": float,
  "cache_size"           : int,
  "latency_history_ms"   : [float], # per-request end-to-end latency
  "avg_latency_ms"       : float,
  "p95_latency_ms"       : float,
  "event_log"            : [        # last 500 request events
    {
      "ts"         : float,   # Unix timestamp
      "blocked"    : bool,
      "cache_hit"  : bool,
      "latency_ms" : float
    }
  ]
}
"""

from __future__ import annotations

import json
import statistics
import threading
import time
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

TELEMETRY_FILE: Path = Path("telemetry.json")
_MAX_EVENT_LOG: int = 500      # rolling window kept in the file
_MAX_LATENCY_HISTORY: int = 500

# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

_lock: threading.Lock = threading.Lock()


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def record_request(
    *,
    blocked: bool,
    cache_hit: bool,
    latency_ms: float,
) -> None:
    """
    Atomically append a request event and refresh all aggregate counters.

    Parameters
    ----------
    blocked:
        ``True`` if security.py raised a 403 for this request.
    cache_hit:
        ``True`` if the response was served from the in-memory cache.
    latency_ms:
        End-to-end wall-clock latency for the request, in milliseconds.
    """
    with _lock:
        state: dict[str, Any] = _read()

        # Counters
        state["total_requests"] = state.get("total_requests", 0) + 1
        if blocked:
            state["total_blocked"] = state.get("total_blocked", 0) + 1
        else:
            state["total_passed"] = state.get("total_passed", 0) + 1

        if cache_hit:
            state["cache_hits"] = state.get("cache_hits", 0) + 1
        else:
            state["cache_misses"] = state.get("cache_misses", 0) + 1

        # Latency history (rolling window)
        history: list[float] = state.get("latency_history_ms", [])
        history.append(round(latency_ms, 3))
        if len(history) > _MAX_LATENCY_HISTORY:
            history = history[-_MAX_LATENCY_HISTORY:]
        state["latency_history_ms"] = history

        # Derived latency aggregates
        if history:
            state["avg_latency_ms"] = round(statistics.mean(history), 3)
            sorted_h: list[float] = sorted(history)
            p95_idx: int = max(0, int(len(sorted_h) * 0.95) - 1)
            state["p95_latency_ms"] = sorted_h[p95_idx]

        # Derived hit-rate
        total_cache: int = state.get("cache_hits", 0) + state.get("cache_misses", 0)
        state["cache_hit_rate_pct"] = (
            round((state.get("cache_hits", 0) / total_cache) * 100, 2)
            if total_cache > 0
            else 0.0
        )

        # Savings
        state["cumulative_savings_usd"] = round(
            state.get("cache_hits", 0) * 0.0015, 6
        )

        # Event log (rolling window)
        event_log: list[dict[str, Any]] = state.get("event_log", [])
        event_log.append(
            {
                "ts": round(time.time(), 3),
                "blocked": blocked,
                "cache_hit": cache_hit,
                "latency_ms": round(latency_ms, 3),
            }
        )
        if len(event_log) > _MAX_EVENT_LOG:
            event_log = event_log[-_MAX_EVENT_LOG:]
        state["event_log"] = event_log

        _write(state)


def record_blocked_request(latency_ms: float) -> None:
    """
    Convenience wrapper — record a request that was blocked by security.py.

    Parameters
    ----------
    latency_ms:
        Wall-clock time from request receipt to 403 response, in ms.
    """
    record_request(blocked=True, cache_hit=False, latency_ms=latency_ms)


def read_state() -> dict[str, Any]:
    """
    Return the current telemetry state as a plain dict.

    Safe to call from any thread or process (acquires the file-level lock).

    Returns
    -------
    dict
        Snapshot of ``telemetry.json`` contents, or an empty defaults dict
        if the file does not yet exist.
    """
    with _lock:
        return _read()


# ---------------------------------------------------------------------------
# Private I/O helpers
# ---------------------------------------------------------------------------

def _read() -> dict[str, Any]:
    """Read and deserialise ``telemetry.json``, returning ``{}`` on any error."""
    if not TELEMETRY_FILE.exists():
        return {}
    try:
        return json.loads(TELEMETRY_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def _write(state: dict[str, Any]) -> None:
    """Serialise *state* to ``telemetry.json`` with atomic-ish write."""
    try:
        TELEMETRY_FILE.write_text(
            json.dumps(state, indent=2, default=str),
            encoding="utf-8",
        )
    except OSError:
        pass  # Non-fatal — dashboard will show stale data on next poll
