"""
GuardRail-X — Reverse Proxy Gateway
=====================================
Async FastAPI application that sits in front of the OpenAI Chat Completions
API and enforces the following pipeline on every inbound request:

  Request
    │
    ├─ 1. Parse body            extract ``messages``, identify latest prompt
    ├─ 2. Security gate         security.validate_prompt()  → 403 on violation
    ├─ 3. Cache lookup          optimization.lookup_cache() → return hit instantly
    ├─ 4. Proxy / Mock
    │       ├─ OPENAI_API_KEY present & non-mock → forward to OpenAI via httpx
    │       └─ key absent or == "mock"           → internal mock streaming engine
    └─ 5. Cache store + telemetry persist

Environment variables (loaded via python-dotenv from a local .env file):

  OPENAI_API_KEY   OpenAI secret key.  Omit or set to "mock" to activate the
                   built-in mock streaming engine.
  OPENAI_API_BASE  Upstream base URL.  Defaults to https://api.openai.com/v1
  PROXY_HOST       Bind address for uvicorn.  Defaults to 0.0.0.0
  PROXY_PORT       Bind port for uvicorn.    Defaults to 8000
  LOG_LEVEL        Python logging level.     Defaults to INFO
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any, AsyncGenerator

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from optimization import compute_cache_key, lookup_cache, store_cache
from security import validate_prompt
from telemetry import record_request

# ---------------------------------------------------------------------------
# Request schema — makes Swagger UI render an editable request body
# ---------------------------------------------------------------------------

class ChatMessage(BaseModel):
    """A single message in the conversation history."""

    role: str = Field(
        ...,
        description="The role of the message author: 'system', 'user', or 'assistant'.",
        examples=["user"],
    )
    content: str | list[dict[str, Any]] = Field(
        ...,
        description="The text content of the message, or a list of content parts.",
        examples=["What is artificial intelligence?"],
    )


class ChatRequest(BaseModel):
    """OpenAI-compatible chat completion request body."""

    model: str = Field(
        default="gpt-4o",
        description="ID of the model to use.",
        examples=["gpt-4o"],
    )
    messages: list[ChatMessage] = Field(
        ...,
        description="Conversation history. Must contain at least one message.",
        min_length=1,
    )
    stream: bool = Field(
        default=False,
        description="If true, the response is streamed as Server-Sent Events.",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "model": "gpt-4o",
                "messages": [
                    {"role": "user", "content": "What is artificial intelligence?"}
                ],
                "stream": False,
            }
        }
    }


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger: logging.Logger = logging.getLogger("guardrail-x.main")

# ---------------------------------------------------------------------------
# Runtime configuration
# ---------------------------------------------------------------------------

_OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "mock")
_OPENAI_API_BASE: str = os.getenv("OPENAI_API_BASE", "https://api.openai.com/v1")
_PROXY_HOST: str = os.getenv("PROXY_HOST", "0.0.0.0")
_PROXY_PORT: int = int(os.getenv("PROXY_PORT", "8000"))

_USE_MOCK: bool = (not _OPENAI_API_KEY) or (_OPENAI_API_KEY.strip().lower() == "mock")

# Reusable async HTTP client — created once at startup and cleanly closed
# at shutdown so connections are not leaked between requests.
_http_client: httpx.AsyncClient = httpx.AsyncClient(
    base_url=_OPENAI_API_BASE,
    timeout=httpx.Timeout(connect=10.0, read=120.0, write=30.0, pool=5.0),
    headers={"Authorization": f"Bearer {_OPENAI_API_KEY}"},
)

# ---------------------------------------------------------------------------
# Mock streaming engine constants
# ---------------------------------------------------------------------------

_MOCK_RESPONSE_WORDS: tuple[str, ...] = (
    "This", " is", " a", " simulated", " response", " from", " the",
    " GuardRail-X", " mock", " streaming", " engine.", " Your", " prompt",
    " was", " received", " and", " passed", " all", " security", " checks.",
    " No", " live", " OpenAI", " key", " is", " configured.", " Streaming",
    " complete.",
)
_MOCK_CHUNK_DELAY_S: float = 0.05  # 50 ms between chunks

# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app: FastAPI = FastAPI(
    title="GuardRail-X Proxy Gateway",
    version="1.0.0",
    description=(
        "Security-hardened, cache-optimised reverse proxy gateway for the "
        "OpenAI Chat Completions API."
    ),
)


# ---------------------------------------------------------------------------
# Lifespan events
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def _startup() -> None:
    mode: str = "MOCK ENGINE" if _USE_MOCK else f"OpenAI → {_OPENAI_API_BASE}"
    logger.info("GuardRail-X starting. Upstream mode: %s", mode)


@app.on_event("shutdown")
async def _shutdown() -> None:
    await _http_client.aclose()
    logger.info("GuardRail-X shutdown. HTTP client closed.")


# ---------------------------------------------------------------------------
# Health probe
# ---------------------------------------------------------------------------

@app.get("/health", include_in_schema=False)
async def health_check() -> JSONResponse:
    """Lightweight liveness probe — returns HTTP 200 with status payload."""
    return JSONResponse(
        content={
            "status": "ok",
            "upstream_mode": "mock" if _USE_MOCK else "openai",
        }
    )


# ---------------------------------------------------------------------------
# Primary proxy endpoint
# ---------------------------------------------------------------------------

@app.post("/v1/chat/completions", response_model=None)
async def chat_completions(chat_request: ChatRequest) -> StreamingResponse | JSONResponse:
    """
    Reverse-proxy handler for OpenAI-compatible chat completion requests.

    Pipeline
    --------
    1. Deserialise request body via Pydantic ``ChatRequest``.
    2. Extract latest user prompt from ``messages``.
    3. Run async security validation (injection + PII checks).
    4. Compute SHA-256 cache key; return cached response if hit.
    5. Forward to OpenAI *or* activate mock streaming engine.
    6. Store response in cache; persist telemetry.

    Parameters
    ----------
    chat_request:
        Validated ``ChatRequest`` instance parsed from the JSON body.

    Returns
    -------
    StreamingResponse
        Server-sent event stream for streaming completions.
    JSONResponse
        Full JSON payload for non-streaming completions or cache hits.

    Raises
    ------
    fastapi.HTTPException
        - 403 if a security rule is violated (raised by security.py).
        - 502 if the upstream OpenAI API returns an error.
    """
    wall_start: float = time.perf_counter()

    # ------------------------------------------------------------------
    # 1. Build a plain dict from the validated Pydantic model so all
    #    downstream helpers (cache key, OpenAI proxy) receive the same
    #    structure they always have.
    # ------------------------------------------------------------------
    body: dict[str, Any] = chat_request.model_dump(mode="json")
    messages: list[dict[str, Any]] = body["messages"]

    # ------------------------------------------------------------------
    # 2. Extract latest user prompt
    # ------------------------------------------------------------------
    latest_prompt: str = _extract_latest_user_prompt(messages)

    # ------------------------------------------------------------------
    # 3. Security gate
    # ------------------------------------------------------------------
    logger.debug("Running security validation for prompt (len=%d).", len(latest_prompt))
    try:
        await validate_prompt(latest_prompt)
    except HTTPException:
        latency_ms: float = (time.perf_counter() - wall_start) * 1000
        record_request(blocked=True, cache_hit=False, latency_ms=latency_ms)
        logger.warning(
            "Security violation detected — request blocked. latency=%.2f ms",
            latency_ms,
        )
        raise

    # ------------------------------------------------------------------
    # 4. Cache lookup
    # ------------------------------------------------------------------
    cache_key: str = compute_cache_key(messages)
    cached_payload: Any = lookup_cache(cache_key)

    if cached_payload is not None:
        latency_ms = (time.perf_counter() - wall_start) * 1000
        logger.info("Cache HIT — key=%s  latency=%.2f ms", cache_key[:12], latency_ms)
        record_request(
            blocked=False,
            cache_hit=True,
            latency_ms=latency_ms,
        )
        return JSONResponse(content=cached_payload)

    # ------------------------------------------------------------------
    # 5. Proxy or mock
    # ------------------------------------------------------------------
    is_streaming: bool = chat_request.stream

    if _USE_MOCK:
        logger.info("Mock engine activated (no live API key).")
        response_payload: dict[str, Any] | None = None

        if is_streaming:
            return StreamingResponse(
                _mock_stream_generator(cache_key, wall_start),
                media_type="text/event-stream",
            )

        # Non-streaming mock
        response_payload = _build_mock_full_response()
        latency_ms = (time.perf_counter() - wall_start) * 1000
        store_cache(cache_key, response_payload)
        record_request(blocked=False, cache_hit=False, latency_ms=latency_ms)
        return JSONResponse(content=response_payload)

    # Live OpenAI proxy
    return await _proxy_to_openai(body, cache_key, is_streaming, wall_start)


# ---------------------------------------------------------------------------
# Mock streaming engine
# ---------------------------------------------------------------------------

async def _mock_stream_generator(
    cache_key: str,
    wall_start: float,
) -> AsyncGenerator[str, None]:
    """
    Async generator that yields Server-Sent Event chunks every 50 ms,
    simulating an OpenAI streaming response.

    After exhausting all mock words it emits the terminal ``[DONE]`` event,
    assembles the full text, stores it in cache, and persists telemetry.

    Parameters
    ----------
    cache_key:
        SHA-256 key for the originating request.
    wall_start:
        ``time.perf_counter()`` snapshot from the start of the request,
        used to compute end-to-end latency.

    Yields
    ------
    str
        SSE-formatted ``data: {...}\\n\\n`` lines.
    """
    assembled_text: list[str] = []

    for index, word in enumerate(_MOCK_RESPONSE_WORDS):
        chunk: dict[str, Any] = {
            "id": f"mock-guardrailx-{cache_key[:8]}",
            "object": "chat.completion.chunk",
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": word},
                    "finish_reason": None,
                }
            ],
        }
        assembled_text.append(word)
        yield f"data: {json.dumps(chunk)}\n\n"
        await asyncio.sleep(_MOCK_CHUNK_DELAY_S)

    # Terminal chunk
    final_chunk: dict[str, Any] = {
        "id": f"mock-guardrailx-{cache_key[:8]}",
        "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    }
    yield f"data: {json.dumps(final_chunk)}\n\n"
    yield "data: [DONE]\n\n"

    # Cache the assembled text as a non-streaming payload for future hits
    full_text: str = "".join(assembled_text)
    cacheable: dict[str, Any] = _build_mock_full_response(content=full_text)
    store_cache(cache_key, cacheable)

    latency_ms: float = (time.perf_counter() - wall_start) * 1000
    record_request(blocked=False, cache_hit=False, latency_ms=latency_ms)
    logger.info("Mock stream complete — latency=%.2f ms", latency_ms)


def _build_mock_full_response(content: str | None = None) -> dict[str, Any]:
    """
    Construct a non-streaming OpenAI-compatible response envelope.

    Parameters
    ----------
    content:
        Optional override for the assistant message text.  Defaults to
        the joined mock words.

    Returns
    -------
    dict
        Full response payload matching the OpenAI ``chat.completion`` shape.
    """
    text: str = content if content is not None else "".join(_MOCK_RESPONSE_WORDS)
    return {
        "id": "mock-guardrailx-full",
        "object": "chat.completion",
        "model": "guardrail-x-mock",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": len(text.split()), "total_tokens": len(text.split())},
    }


# ---------------------------------------------------------------------------
# Live OpenAI proxy
# ---------------------------------------------------------------------------

async def _proxy_to_openai(
    body: dict[str, Any],
    cache_key: str,
    is_streaming: bool,
    wall_start: float,
) -> StreamingResponse | JSONResponse:
    """
    Forward the request body to the real OpenAI API via the shared
    ``httpx.AsyncClient`` and relay the response back to the caller.

    For non-streaming responses the full payload is stored in cache.
    Streaming responses are relayed as SSE and NOT cached (content would
    need to be reassembled — left as a deliberate design boundary).

    Parameters
    ----------
    body:
        Deserialised request payload to forward upstream.
    cache_key:
        SHA-256 key for the originating request.
    is_streaming:
        Whether the caller requested a streaming response.
    wall_start:
        ``time.perf_counter()`` snapshot from the start of the request.

    Returns
    -------
    StreamingResponse | JSONResponse
        Proxied upstream response.

    Raises
    ------
    fastapi.HTTPException
        502 Bad Gateway if the upstream request fails or returns a non-2xx
        status code.
    """
    try:
        if is_streaming:
            return StreamingResponse(
                _stream_openai(body, cache_key, wall_start),
                media_type="text/event-stream",
            )

        # Non-streaming: collect full response
        response: httpx.Response = await _http_client.post(
            "/chat/completions",
            json=body,
        )

        if response.status_code != 200:
            logger.error(
                "OpenAI upstream error %d: %s",
                response.status_code,
                response.text[:512],
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Upstream API returned HTTP {response.status_code}.",
            )

        payload: dict[str, Any] = response.json()
        latency_ms: float = (time.perf_counter() - wall_start) * 1000
        store_cache(cache_key, payload)
        record_request(blocked=False, cache_hit=False, latency_ms=latency_ms)
        logger.info("OpenAI proxy success — latency=%.2f ms", latency_ms)
        return JSONResponse(content=payload)

    except httpx.TransportError as exc:
        logger.exception("Transport error communicating with OpenAI: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream API is unreachable. Check network connectivity.",
        ) from exc


async def _stream_openai(
    body: dict[str, Any],
    cache_key: str,  # noqa: ARG001 — reserved for future streaming cache
    wall_start: float,
) -> AsyncGenerator[str, None]:
    """
    Relay a streaming OpenAI response back to the caller as-is.

    Parameters
    ----------
    body:
        Deserialised request payload.
    cache_key:
        SHA-256 key (currently unused for streaming cache; reserved).
    wall_start:
        ``time.perf_counter()`` snapshot from the start of the request.

    Yields
    ------
    str
        Raw SSE lines from the OpenAI response.
    """
    try:
        async with _http_client.stream("POST", "/chat/completions", json=body) as resp:
            if resp.status_code != 200:
                error_body: str = await resp.aread()  # type: ignore[attr-defined]
                logger.error(
                    "OpenAI stream error %d: %s",
                    resp.status_code,
                    error_body[:512],
                )
                yield (
                    f"data: {json.dumps({'error': f'Upstream HTTP {resp.status_code}'})}\n\n"
                )
                return

            async for line in resp.aiter_lines():
                if line:
                    yield f"{line}\n\n"

        latency_ms: float = (time.perf_counter() - wall_start) * 1000
        record_request(blocked=False, cache_hit=False, latency_ms=latency_ms)
        logger.info("OpenAI stream relay complete — latency=%.2f ms", latency_ms)

    except httpx.TransportError as exc:
        logger.exception("Transport error during OpenAI stream: %s", exc)
        yield f"data: {json.dumps({'error': 'Upstream connection lost.'})}\n\n"


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _extract_latest_user_prompt(messages: list[dict[str, Any]]) -> str:
    """
    Walk the messages array in reverse and return the content of the
    most recent message with ``role == "user"``.

    Falls back to the content of the last message regardless of role if
    no user message is present (defensive — valid request bodies always
    contain at least one user message).

    Parameters
    ----------
    messages:
        The ``messages`` array from the request body.

    Returns
    -------
    str
        The raw prompt string to inspect.
    """
    for message in reversed(messages):
        if message.get("role") == "user":
            content: Any = message.get("content", "")
            # Content can be a plain string or an array of content parts
            if isinstance(content, list):
                return " ".join(
                    part.get("text", "") for part in content if isinstance(part, dict)
                )
            return str(content)

    # Fallback: use last message content
    last_content: Any = messages[-1].get("content", "")
    if isinstance(last_content, list):
        return " ".join(
            part.get("text", "") for part in last_content if isinstance(part, dict)
        )
    return str(last_content)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host=_PROXY_HOST,
        port=_PROXY_PORT,
        reload=False,
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
