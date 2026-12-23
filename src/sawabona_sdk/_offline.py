"""Verifying an **offline licence token** with no network at all.

The engine issues it to ``POST /api/v1/licenses/{id}/offline-token`` (an
operator) or ``POST /api/v1/licenses/self/offline-token`` (the holder, where
the plan allows): one JSON envelope, ``{schema_version, payload_b64,
signature, kid}``, whose ``signature`` is Ed25519 over the decoded bytes of
``payload_b64``. The product owner's registered key signs it, or the engine's
catalogue key when the owner registered none; ``kid`` names which.

This module imports no HTTP client and opens no connection. It needs the
bytes, the pinned keys and the time.

The keys are the caller's, passed in code (:class:`TrustedKeys`). Never read
them from a file or the environment the holder controls, and never fetch them:
on a machine the holder owns, a key the program obtains at run time is no
anchor.

Every Sawabona SDK runs the same checks in the same order, and all are held
to ``sawabona/docs/security/offline_token_kat.json``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Mapping, Optional, Union

from cryptography.exceptions import InvalidSignature

from sawabona_sdk._entitlement import TrustedKeys
from sawabona_sdk._exceptions import SawabonaError

#: Envelope and payload ``schema_version`` this SDK reads.
OFFLINE_TOKEN_SCHEMA_VERSION = 1
#: The payload's ``token_type``.
OFFLINE_TOKEN_TYPE = "offline_license_token_v1"
#: How far ``now`` may be before ``issued_at`` and still be accepted: a machine
#: clock a few minutes behind the engine's must not refuse a fresh token.
OFFLINE_CLOCK_SKEW_SECONDS = 300
#: The largest envelope read. An engine envelope is under 2 KiB.
OFFLINE_TOKEN_MAX_BYTES = 64 * 1024

#: Every refusal code, in the order the checks run. Never reworded once
#: published.
OFFLINE_REFUSALS = (
    "offline_token_unreadable",
    "offline_token_unknown_key",
    "offline_token_signature_invalid",
    "offline_token_unsupported",
    "offline_token_wrong_product",
    "offline_token_not_yet_valid",
    "offline_token_expired",
)

_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", re.ASCII)
_PAYLOAD_STRINGS = (
    "license_id",
    "license_key_hash",
    "tenant_id",
    "product_slug",
    "plan_slug",
    "tier",
    "issued_at",
    "expires_at",
)


class OfflineTokenRefused(SawabonaError):
    """A refused offline token. ``reason`` is one of :data:`OFFLINE_REFUSALS`."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{message} ({reason})")
        self.reason = reason
        self.message = message


@dataclass(frozen=True)
class OfflineLicence:
    """The verified payload."""

    #: The key that signed it.
    kid: str
    license_id: str
    #: SHA-256 hex of the licence key, for a product that also holds the key.
    license_key_hash: str
    tenant_id: str
    product_slug: str
    plan_slug: str
    tier: str
    issued_at: datetime
    expires_at: datetime
    #: What of the product the licence covers, in the vendor's words. ``None``
    #: means all of it; the product decides what a word opens.
    scope: Optional[tuple[str, ...]] = None
    #: Facts about the licence in the vendor's words, such as the name of the
    #: application it is sold for. Empty when the licence has none.
    metadata: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    #: How many of the vendor's unit were bought: committers, seats. ``None``
    #: when the licence sells no quantity. The SDK counts nothing against it.
    quantity: Optional[int] = None
    #: How many machines the licence may run on: the engine's "Max activations",
    #: signed for a licence that counts machines. ``None`` when the token states
    #: no ceiling, as every token issued before the field did. The SDK counts
    #: nothing against it; the product does.
    max_activations: Optional[int] = None


def _no_twice(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("a key is written twice")
    return dict(pairs)


def _no_lone_surrogate(value: object) -> None:
    # json.loads accepts an escaped lone surrogate; no UTF-8 text can carry one.
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for k, v in value.items():
            _no_lone_surrogate(k)
            _no_lone_surrogate(v)
    elif isinstance(value, list):
        for v in value:
            _no_lone_surrogate(v)


def _strict_json(text: str) -> object:
    """JSON with no key written twice and no escaped lone surrogate."""
    value = json.loads(text, object_pairs_hook=_no_twice)
    _no_lone_surrogate(value)
    return value


def _is_int(value: object) -> bool:
    # bool is an int in Python; a `true` is not a version.
    return type(value) is int


def _decode(value: str, what: str) -> bytes:
    # Canonical: the bytes re-encode to the same text. Python's decoder ignores
    # the unused trailing bits, which would accept two spellings of one value.
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raw = None
    if raw is None or base64.b64encode(raw).decode("ascii") != value:
        raise OfflineTokenRefused(
            "offline_token_unreadable", f"{what} is not canonical base64"
        )
    return raw


def _utc(value: str, what: str) -> datetime:
    if _UTC.fullmatch(value) and not value.startswith("0000"):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise OfflineTokenRefused(
        "offline_token_unreadable", f"{what} {value!r} is not YYYY-MM-DDTHH:MM:SSZ"
    )


def verify_offline_token(
    envelope: Union[bytes, str],
    keys: TrustedKeys,
    product_slug: str,
    now: Optional[float] = None,
) -> OfflineLicence:
    """Verify an offline token and return its payload.

    ``envelope`` is the file's content. ``product_slug`` is the product this
    build is. ``now`` is unix seconds, the machine's clock when omitted: the
    only one an air-gapped site has.

    The checks run in this order and the first failure is raised as
    :class:`OfflineTokenRefused`: the envelope is readable, ``kid`` is pinned,
    the signature verifies, the versions and type are this SDK's, the payload
    is complete, the product matches, and ``now`` is inside
    ``[issued_at - 300 s, expires_at)``.
    """
    unreadable = "offline_token_unreadable"
    raw = envelope.encode("utf-8") if isinstance(envelope, str) else bytes(envelope)
    if len(raw) > OFFLINE_TOKEN_MAX_BYTES:
        raise OfflineTokenRefused(
            unreadable, f"the token is {len(raw)} bytes, over the {OFFLINE_TOKEN_MAX_BYTES} read"
        )
    try:
        env = _strict_json(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise OfflineTokenRefused(unreadable, f"not an offline-token envelope: {exc}") from None
    if not (
        isinstance(env, dict)
        and _is_int(env.get("schema_version"))
        and env["schema_version"] >= 0
        and all(isinstance(env.get(f), str) for f in ("payload_b64", "signature", "kid"))
    ):
        raise OfflineTokenRefused(
            unreadable,
            "not an offline-token envelope: schema_version, payload_b64, signature and kid are required",
        )

    payload_bytes = _decode(env["payload_b64"], "payload_b64")
    signature = _decode(env["signature"], "signature")
    if len(signature) != 64:
        raise OfflineTokenRefused(unreadable, "signature is not 64 bytes of base64")

    kid = env["kid"]
    key = keys.get(kid)
    if key is None:
        raise OfflineTokenRefused("offline_token_unknown_key", f"no pinned key for kid {kid!r}")
    try:
        key.verify(signature, payload_bytes)
    except InvalidSignature:
        raise OfflineTokenRefused(
            "offline_token_signature_invalid", f"the signature does not verify with key {kid!r}"
        ) from None

    try:
        payload = _strict_json(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise OfflineTokenRefused(unreadable, f"the signed payload is not a token: {exc}") from None
    if not (isinstance(payload, dict) and "schema_version" in payload and "token_type" in payload):
        raise OfflineTokenRefused(unreadable, "the signed payload is not a token")
    version = payload["schema_version"]
    if env["schema_version"] != OFFLINE_TOKEN_SCHEMA_VERSION or not (
        _is_int(version) and version == OFFLINE_TOKEN_SCHEMA_VERSION
    ):
        raise OfflineTokenRefused(
            "offline_token_unsupported",
            f"schema_version {env['schema_version']} / {version!r} "
            f"(this SDK reads {OFFLINE_TOKEN_SCHEMA_VERSION})",
        )
    if payload["token_type"] != OFFLINE_TOKEN_TYPE:
        raise OfflineTokenRefused(
            "offline_token_unsupported",
            f"token_type {payload['token_type']!r} is not {OFFLINE_TOKEN_TYPE}",
        )

    missing = [f for f in _PAYLOAD_STRINGS if not isinstance(payload.get(f), str)]
    scope = payload.get("scope")
    if scope is not None and not (
        isinstance(scope, list) and all(isinstance(word, str) for word in scope)
    ):
        missing.append("scope")
    metadata = payload.get("metadata")
    if metadata is not None and not (
        isinstance(metadata, dict) and all(isinstance(v, str) for v in metadata.values())
    ):
        missing.append("metadata (an object of strings)")
    # Both counts read one way: absent or null is none, anything but a whole
    # number from 1 to 2**31 - 1 is unreadable, never "no limit".
    quantity = payload.get("quantity")
    if quantity is not None and not (_is_int(quantity) and 1 <= quantity <= 2**31 - 1):
        missing.append("quantity (a whole number of at least 1)")
    max_activations = payload.get("max_activations")
    if max_activations is not None and not (
        _is_int(max_activations) and 1 <= max_activations <= 2**31 - 1
    ):
        missing.append("max_activations (a whole number of at least 1)")
    if missing:
        raise OfflineTokenRefused(
            unreadable, f"the signed payload is incomplete: {', '.join(missing)}"
        )
    issued_at = _utc(payload["issued_at"], "issued_at")
    expires_at = _utc(payload["expires_at"], "expires_at")

    if payload["product_slug"] != product_slug:
        raise OfflineTokenRefused(
            "offline_token_wrong_product",
            f"the token is for {payload['product_slug']!r}, this is {product_slug!r}",
        )
    now_s = time.time() if now is None else now
    if now_s < issued_at.timestamp() - OFFLINE_CLOCK_SKEW_SECONDS:
        raise OfflineTokenRefused(
            "offline_token_not_yet_valid",
            f"the token is valid from {payload['issued_at']}; check this machine's clock",
        )
    if now_s >= expires_at.timestamp():
        raise OfflineTokenRefused(
            "offline_token_expired", f"the token expired at {payload['expires_at']}"
        )

    return OfflineLicence(
        kid=kid,
        license_id=payload["license_id"],
        license_key_hash=payload["license_key_hash"],
        tenant_id=payload["tenant_id"],
        product_slug=payload["product_slug"],
        plan_slug=payload["plan_slug"],
        tier=payload["tier"],
        issued_at=issued_at,
        expires_at=expires_at,
        scope=None if scope is None else tuple(scope),
        metadata=MappingProxyType(dict(metadata or {})),
        quantity=quantity,
        max_activations=max_activations,
    )


__all__ = [
    "OFFLINE_CLOCK_SKEW_SECONDS",
    "OFFLINE_REFUSALS",
    "OFFLINE_TOKEN_MAX_BYTES",
    "OFFLINE_TOKEN_SCHEMA_VERSION",
    "OFFLINE_TOKEN_TYPE",
    "OfflineLicence",
    "OfflineTokenRefused",
    "verify_offline_token",
]
