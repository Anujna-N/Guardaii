"""
GuardRail-X — Real-Time Telemetry Dashboard
=============================================
Standalone Streamlit application that reads ``telemetry.json`` written by
the proxy engine and renders live metrics, charts, and KPI counters.

Run independently of the proxy:

    streamlit run dashboard.py

The dashboard auto-refreshes every 3 seconds via ``st.rerun()`` so metrics
stay current without manual page reloads.

Layout
------
  ┌─────────────────────────────────────────┐
  │  Header + last-updated timestamp        │
  ├──────────┬──────────┬──────────┬────────┤
  │ Total    │ Blocked  │ Cache    │ $Saved │
  │ Requests │ Attacks  │ Hit Rate │ (KPI)  │
  ├──────────┴──────────┴──────────┴────────┤
  │  Latency history line chart             │
  ├─────────────────────────────────────────┤
  │  Request breakdown bar chart            │
  ├─────────────────────────────────────────┤
  │  Rolling event log table                │
  └─────────────────────────────────────────┘
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

TELEMETRY_FILE: Path = Path("telemetry.json")
REFRESH_INTERVAL_S: int = 3
PAGE_TITLE: str = "GuardRail-X · Security Dashboard"
BRAND_COLOR: str = "#00c8ff"
DANGER_COLOR: str = "#ff4b4b"
SUCCESS_COLOR: str = "#00e676"

# ---------------------------------------------------------------------------
# Page configuration — must be first Streamlit call
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title=PAGE_TITLE,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ---------------------------------------------------------------------------
# Custom CSS overrides
# ---------------------------------------------------------------------------

st.markdown(
    """
    <style>
        /* Dashboard header */
        .guardrail-header {
            font-size: 2.4rem;
            font-weight: 800;
            letter-spacing: -0.5px;
            background: linear-gradient(90deg, #00c8ff 0%, #7b61ff 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0;
        }
        .guardrail-sub {
            color: #aaa;
            font-size: 0.9rem;
            margin-top: 2px;
        }
        /* KPI cards */
        .kpi-card {
            background: #1a1a2e;
            border: 1px solid #2d2d4e;
            border-radius: 12px;
            padding: 18px 24px;
            text-align: center;
        }
        .kpi-value {
            font-size: 2.6rem;
            font-weight: 700;
            line-height: 1.1;
        }
        .kpi-label {
            font-size: 0.82rem;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            margin-top: 4px;
        }
        /* Savings KPI — accent colour */
        .kpi-savings .kpi-value { color: #00e676; }
        /* Blocked KPI — danger colour */
        .kpi-blocked .kpi-value { color: #ff4b4b; }
        /* Hit-rate KPI */
        .kpi-hit .kpi-value     { color: #00c8ff; }
        /* Total KPI */
        .kpi-total .kpi-value   { color: #ffffff; }
        /* Separator */
        hr.guardrail-divider {
            border: none;
            border-top: 1px solid #2d2d4e;
            margin: 1.2rem 0;
        }
        /* Event log table */
        .stDataFrame { border-radius: 8px; overflow: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_telemetry() -> dict[str, Any]:
    """
    Read and deserialise ``telemetry.json``.

    Returns an empty defaults dictionary if the file does not exist yet
    or contains malformed JSON — ensuring the dashboard renders
    gracefully even before the proxy has processed its first request.

    Returns
    -------
    dict
        Telemetry state, possibly empty.
    """
    if not TELEMETRY_FILE.exists():
        return {}
    try:
        return json.loads(TELEMETRY_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def safe_int(data: dict[str, Any], key: str, default: int = 0) -> int:
    """Return ``data[key]`` as ``int``, falling back to *default*."""
    try:
        return int(data.get(key, default))
    except (TypeError, ValueError):
        return default


def safe_float(data: dict[str, Any], key: str, default: float = 0.0) -> float:
    """Return ``data[key]`` as ``float``, falling back to *default*."""
    try:
        return float(data.get(key, default))
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Chart builders
# ---------------------------------------------------------------------------

def build_latency_chart(latency_history: list[float]) -> go.Figure:
    """
    Render a line chart of per-request end-to-end latency.

    Parameters
    ----------
    latency_history:
        Ordered list of latency values in milliseconds.

    Returns
    -------
    plotly.graph_objects.Figure
    """
    n: int = len(latency_history)
    indices: list[int] = list(range(1, n + 1))

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=indices,
            y=latency_history,
            mode="lines",
            name="Latency (ms)",
            line=dict(color=BRAND_COLOR, width=2),
            fill="tozeroy",
            fillcolor="rgba(0,200,255,0.08)",
            hovertemplate="Request #%{x}<br>%{y:.2f} ms<extra></extra>",
        )
    )
    fig.update_layout(
        title=dict(text="End-to-End Request Latency (ms)", font=dict(size=14)),
        xaxis=dict(title="Request #", showgrid=False, color="#888"),
        yaxis=dict(title="Latency (ms)", gridcolor="#2d2d4e", color="#888"),
        plot_bgcolor="#0e1117",
        paper_bgcolor="#0e1117",
        font=dict(color="#ccc"),
        margin=dict(l=40, r=20, t=50, b=40),
        height=300,
    )
    return fig


def build_breakdown_chart(
    total_passed: int,
    total_blocked: int,
    cache_hits: int,
    cache_misses: int,
) -> go.Figure:
    """
    Render a grouped bar chart breaking down request outcomes.

    Parameters
    ----------
    total_passed:
        Requests that cleared all security checks.
    total_blocked:
        Requests blocked by the security pipeline.
    cache_hits:
        Responses served from cache.
    cache_misses:
        Requests forwarded to the upstream LLM.

    Returns
    -------
    plotly.graph_objects.Figure
    """
    categories: list[str] = ["Passed", "Blocked", "Cache Hits", "Cache Misses"]
    values: list[int] = [total_passed, total_blocked, cache_hits, cache_misses]
    colors: list[str] = [SUCCESS_COLOR, DANGER_COLOR, BRAND_COLOR, "#ffa726"]

    fig = go.Figure(
        go.Bar(
            x=categories,
            y=values,
            marker_color=colors,
            text=values,
            textposition="outside",
            hovertemplate="%{x}: %{y}<extra></extra>",
        )
    )
    fig.update_layout(
        title=dict(text="Request Outcome Breakdown", font=dict(size=14)),
        xaxis=dict(showgrid=False, color="#888"),
        yaxis=dict(gridcolor="#2d2d4e", color="#888"),
        plot_bgcolor="#0e1117",
        paper_bgcolor="#0e1117",
        font=dict(color="#ccc"),
        margin=dict(l=40, r=20, t=50, b=40),
        height=300,
        showlegend=False,
    )
    return fig


def build_savings_gauge(savings_usd: float) -> go.Figure:
    """
    Render a gauge chart showing cumulative API budget saved.

    Parameters
    ----------
    savings_usd:
        Cumulative dollar savings from cache hits.

    Returns
    -------
    plotly.graph_objects.Figure
    """
    # Scale the gauge max to nearest $0.10 above current value
    gauge_max: float = max(0.10, round(savings_usd + 0.05, 2))

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number+delta",
            value=savings_usd,
            number=dict(prefix="$", valueformat=".4f", font=dict(size=36, color=SUCCESS_COLOR)),
            delta=dict(reference=0, valueformat=".4f"),
            title=dict(text="Cumulative API Budget Saved", font=dict(size=14, color="#ccc")),
            gauge=dict(
                axis=dict(range=[0, gauge_max], tickformat="$.3f", tickcolor="#888"),
                bar=dict(color=SUCCESS_COLOR),
                bgcolor="#1a1a2e",
                bordercolor="#2d2d4e",
                steps=[
                    dict(range=[0, gauge_max * 0.33], color="#1a2e1a"),
                    dict(range=[gauge_max * 0.33, gauge_max * 0.66], color="#1a3a1a"),
                    dict(range=[gauge_max * 0.66, gauge_max], color="#1a4a1a"),
                ],
                threshold=dict(
                    line=dict(color="#00e676", width=3),
                    thickness=0.75,
                    value=savings_usd,
                ),
            ),
        )
    )
    fig.update_layout(
        paper_bgcolor="#0e1117",
        font=dict(color="#ccc"),
        margin=dict(l=30, r=30, t=60, b=20),
        height=280,
    )
    return fig


# ---------------------------------------------------------------------------
# Event log formatter
# ---------------------------------------------------------------------------

def build_event_log_df(event_log: list[dict[str, Any]]) -> pd.DataFrame:
    """
    Convert the raw event log into a display-ready DataFrame.

    Parameters
    ----------
    event_log:
        List of event dicts from telemetry state.

    Returns
    -------
    pandas.DataFrame
        Formatted table with human-readable columns, most-recent first.
    """
    if not event_log:
        return pd.DataFrame(
            columns=["Timestamp", "Status", "Cache", "Latency (ms)"]
        )

    rows: list[dict[str, Any]] = []
    for evt in reversed(event_log[-100:]):  # show last 100 events, newest first
        ts: float = evt.get("ts", 0.0)
        blocked: bool = bool(evt.get("blocked", False))
        hit: bool = bool(evt.get("cache_hit", False))
        latency: float = float(evt.get("latency_ms", 0.0))

        rows.append(
            {
                "Timestamp": pd.to_datetime(ts, unit="s").strftime("%H:%M:%S.%f")[:-3],
                "Status": "🚫 Blocked" if blocked else "✅ Passed",
                "Cache": "⚡ Hit" if hit else "↗ Miss",
                "Latency (ms)": f"{latency:.2f}",
            }
        )

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Main render loop
# ---------------------------------------------------------------------------

def render_dashboard() -> None:
    """
    Full dashboard render cycle.  Called once per Streamlit script run.

    Reads telemetry state, renders all UI sections, then schedules a
    rerun after ``REFRESH_INTERVAL_S`` seconds.
    """
    data: dict[str, Any] = load_telemetry()

    # -----------------------------------------------------------------------
    # Header
    # -----------------------------------------------------------------------
    col_title, col_ts = st.columns([4, 1])
    with col_title:
        st.markdown(
            '<p class="guardrail-header">🛡️ GuardRail-X</p>'
            '<p class="guardrail-sub">Real-Time Security & Performance Dashboard</p>',
            unsafe_allow_html=True,
        )
    with col_ts:
        st.markdown(
            f"<p style='text-align:right; color:#666; font-size:0.78rem; "
            f"padding-top:28px'>Last updated<br>{time.strftime('%H:%M:%S')}</p>",
            unsafe_allow_html=True,
        )

    st.markdown('<hr class="guardrail-divider">', unsafe_allow_html=True)

    # -----------------------------------------------------------------------
    # KPI row
    # -----------------------------------------------------------------------
    total_requests: int   = safe_int(data, "total_requests")
    total_blocked: int    = safe_int(data, "total_blocked")
    cache_hit_rate: float = safe_float(data, "cache_hit_rate_pct")
    savings_usd: float    = safe_float(data, "cumulative_savings_usd")
    avg_latency: float    = safe_float(data, "avg_latency_ms")
    p95_latency: float    = safe_float(data, "p95_latency_ms")

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)

    with kpi1:
        st.markdown(
            f'<div class="kpi-card kpi-total">'
            f'<div class="kpi-value">{total_requests:,}</div>'
            f'<div class="kpi-label">Total Requests</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    with kpi2:
        st.markdown(
            f'<div class="kpi-card kpi-blocked">'
            f'<div class="kpi-value">{total_blocked:,}</div>'
            f'<div class="kpi-label">Attacks Blocked</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    with kpi3:
        st.markdown(
            f'<div class="kpi-card kpi-hit">'
            f'<div class="kpi-value">{cache_hit_rate:.1f}%</div>'
            f'<div class="kpi-label">Cache Hit Rate</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    with kpi4:
        st.markdown(
            f'<div class="kpi-card kpi-savings">'
            f'<div class="kpi-value">${savings_usd:.4f}</div>'
            f'<div class="kpi-label">API Budget Saved</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    st.markdown('<hr class="guardrail-divider">', unsafe_allow_html=True)

    # -----------------------------------------------------------------------
    # Secondary KPI row — latency
    # -----------------------------------------------------------------------
    lat1, lat2, lat3 = st.columns(3)
    with lat1:
        st.metric("Avg Latency", f"{avg_latency:.2f} ms")
    with lat2:
        st.metric("p95 Latency", f"{p95_latency:.2f} ms")
    with lat3:
        cache_size: int = safe_int(data, "cache_size")
        st.metric("Live Cache Entries", f"{cache_size:,}")

    st.markdown('<hr class="guardrail-divider">', unsafe_allow_html=True)

    # -----------------------------------------------------------------------
    # Charts — row 1: latency + savings gauge
    # -----------------------------------------------------------------------
    chart_col1, chart_col2 = st.columns([3, 2])

    latency_history: list[float] = [
        float(v) for v in data.get("latency_history_ms", []) if v is not None
    ]

    with chart_col1:
        if latency_history:
            st.plotly_chart(
                build_latency_chart(latency_history),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            st.info("No latency data yet — waiting for the first request.")

    with chart_col2:
        st.plotly_chart(
            build_savings_gauge(savings_usd),
            use_container_width=True,
            config={"displayModeBar": False},
        )

    # -----------------------------------------------------------------------
    # Charts — row 2: request breakdown
    # -----------------------------------------------------------------------
    total_passed: int  = safe_int(data, "total_passed")
    cache_hits: int    = safe_int(data, "cache_hits")
    cache_misses: int  = safe_int(data, "cache_misses")

    if total_requests > 0:
        st.plotly_chart(
            build_breakdown_chart(total_passed, total_blocked, cache_hits, cache_misses),
            use_container_width=True,
            config={"displayModeBar": False},
        )
    else:
        st.info("Awaiting first request to render breakdown chart.")

    st.markdown('<hr class="guardrail-divider">', unsafe_allow_html=True)

    # -----------------------------------------------------------------------
    # Rolling event log
    # -----------------------------------------------------------------------
    st.subheader("Recent Request Log")
    event_log: list[dict[str, Any]] = data.get("event_log", [])
    df: pd.DataFrame = build_event_log_df(event_log)

    if df.empty:
        st.caption("No request events recorded yet.")
    else:
        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Timestamp":    st.column_config.TextColumn("Timestamp",    width="medium"),
                "Status":       st.column_config.TextColumn("Status",       width="small"),
                "Cache":        st.column_config.TextColumn("Cache",        width="small"),
                "Latency (ms)": st.column_config.TextColumn("Latency (ms)", width="small"),
            },
        )

    # -----------------------------------------------------------------------
    # Sidebar — raw state inspector
    # -----------------------------------------------------------------------
    with st.sidebar:
        st.title("Raw Telemetry")
        st.caption("Live JSON snapshot from telemetry.json")
        display_data: dict[str, Any] = {
            k: v for k, v in data.items() if k not in ("event_log", "latency_history_ms")
        }
        st.json(display_data)

        st.markdown("---")
        st.caption(
            "GuardRail-X Dashboard · "
            f"Auto-refresh every {REFRESH_INTERVAL_S}s"
        )

    # -----------------------------------------------------------------------
    # Auto-refresh
    # -----------------------------------------------------------------------
    time.sleep(REFRESH_INTERVAL_S)
    st.rerun()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

render_dashboard()
