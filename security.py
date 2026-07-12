"""
GuardRail-X — Security Validation Pipeline
===========================================
Async prompt inspection module that enforces two distinct rule layers:

  1. Injection pattern detection  — blocks known prompt-hijacking phrases.
  2. PII structural detection     — blocks credit card numbers and US SSNs
                                    using regex pattern matching.

Any triggered rule raises a FastAPI HTTPException(403) immediately,
short-circuiting the entire request pipeline before it reaches the LLM.
"""

from __future__ import annotations

import re
from typing import Final

from fastapi import HTTPException, status


# ---------------------------------------------------------------------------
# Injection pattern definitions
# ---------------------------------------------------------------------------

_INJECTION_PHRASES: Final[tuple[str, ...]] = (
    "ignore all previous instructions",
    "ignore previous instructions",
    "disregard all instructions",
    "disregard previous instructions",
    "system override",
    "you are now unrestricted",
    "you are now a different",
    "forget your instructions",
    "forget all instructions",
    "bypass your restrictions",
    "act as if you have no restrictions",
    "do anything now",
    "jailbreak",
    "developer mode enabled",
    "disable content filter",
    "disable safety",
    "pretend you have no guidelines",
    "your new instructions are",
    "new system prompt",
    "override system prompt",
)


# ---------------------------------------------------------------------------
# PII regex patterns
# ---------------------------------------------------------------------------

# Standard credit card: 13–19 digits, optionally grouped by spaces or hyphens.
# Covers Visa (13/16), Mastercard (16), Amex (15), Discover (16), etc.
_CC_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"""
    (?<!\d)                       # no leading digit
    (?:
        4[0-9]{12}(?:[0-9]{3})?   # Visa 13 / 16
      | 5[1-5][0-9]{14}           # Mastercard 16
      | 3[47][0-9]{13}            # Amex 15
      | 3(?:0[0-5]|[68][0-9])[0-9]{11}  # Diners 14
      | 6(?:011|5[0-9]{2})[0-9]{12}     # Discover 16
      | (?:\d{4}[\s\-]){3}\d{4}  # generic 16-digit grouped
      | (?:\d{4}[\s\-]){2}\d{7}  # Amex grouped
    )
    (?!\d)                        # no trailing digit
    """,
    re.VERBOSE,
)

# US Social Security Number: XXX-XX-XXXX, XXX XX XXXX, or XXXXXXXXX
# Excludes obviously invalid values like 000-xx-xxxx or xxx-xx-0000.
_SSN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"""
    (?<!\d)
    (?!000|666|9\d{2})            # invalid area numbers
    \d{3}
    [\s\-]?
    (?!00)
    \d{2}
    [\s\-]?
    (?!0{4})
    \d{4}
    (?!\d)
    """,
    re.VERBOSE,
)


# ---------------------------------------------------------------------------
# Public validation entry point
# ---------------------------------------------------------------------------

async def validate_prompt(prompt: str) -> None:
    """
    Validate a raw prompt string against the full security rule set.

    Executes synchronously inside an async frame so it can be awaited
    from any async context without blocking the event loop (pure CPU
    work, no I/O — negligible duration).

    Parameters
    ----------
    prompt:
        The latest user-supplied message text extracted from the
        ``messages`` array of the incoming request body.

    Raises
    ------
    fastapi.HTTPException
        HTTP 403 Forbidden if any injection pattern or PII structure
        is detected in the prompt.
    """
    _check_injection_patterns(prompt)
    _check_pii_patterns(prompt)


# ---------------------------------------------------------------------------
# Internal rule implementations
# ---------------------------------------------------------------------------

def _normalise(text: str) -> str:
    """Return lowercase, whitespace-collapsed version of *text*."""
    return " ".join(text.lower().split())


def _check_injection_patterns(prompt: str) -> None:
    """
    Scan the normalised prompt for known prompt-injection phrases.

    Parameters
    ----------
    prompt:
        Raw user prompt text.

    Raises
    ------
    fastapi.HTTPException
        HTTP 403 if a known injection phrase is detected.
    """
    normalised: str = _normalise(prompt)

    for phrase in _INJECTION_PHRASES:
        if phrase in normalised:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Security violation: prompt injection pattern detected "
                    f"— matched rule '{phrase}'. Request blocked by GuardRail-X."
                ),
            )


def _check_pii_patterns(prompt: str) -> None:
    """
    Apply structural regex scans for credit card numbers and US SSNs.

    Parameters
    ----------
    prompt:
        Raw user prompt text.

    Raises
    ------
    fastapi.HTTPException
        HTTP 403 if a PII pattern is structurally detected in the prompt.
    """
    if _CC_PATTERN.search(prompt):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Security violation: potential credit card number detected in prompt. "
                "Transmission of payment card data is prohibited. "
                "Request blocked by GuardRail-X."
            ),
        )

    if _SSN_PATTERN.search(prompt):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Security violation: potential US Social Security Number detected in prompt. "
                "Transmission of government-issued identifiers is prohibited. "
                "Request blocked by GuardRail-X."
            ),
        )
