"""Reading the engine's refusal envelope: one rule for every client.

The engine answers a refusal as ``{"error", "message", "status", "reason"}``:
``message`` is the sentence for a person, ``reason`` the stable machine code,
and ``error`` a generic code such as ``"bad_request"``. A body that carries
no ``message`` but a sentence in ``error`` is still read, ``error`` being the
sentence.

So the sentence is ``message`` first and ``error`` only as a fallback, and the
code is ``reason`` only, never ``error``: that field is either prose or a code
too generic to branch on.
"""

from __future__ import annotations

from typing import Any


def engine_sentence(body: Any) -> str | None:
    """The human sentence of a parsed refusal body, or ``None``."""
    if not isinstance(body, dict):
        return None
    for field in ("message", "error"):
        value = body.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def engine_reason(body: Any) -> str | None:
    """The engine's stable refusal code, or ``None`` when it named none."""
    if not isinstance(body, dict):
        return None
    value = body.get("reason")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
