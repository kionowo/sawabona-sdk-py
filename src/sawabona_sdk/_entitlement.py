"""Client-side verification of the Ed25519 **signed entitlement** envelope.

The validation response carries two integrity artifacts:

* ``token`` — an HS256 JWT. *Symmetric*: only the server (holding the secret)
  can verify it. This client has no secret and must never ship one, so it
  cannot cryptographically verify the JWT — online it trusts TLS.
* ``signed_entitlement`` — an **Ed25519**-signed envelope. *Asymmetric*: this
  client verifies it against a **build-time-pinned public key**, no secret
  required. This is the real integrity anchor.

Crucially this verifier runs **both** online and **on cache load** — verifying
a cached envelope is what closes the forgeable-offline-cache-seal gap: a
forged cache entry carries no valid server signature.

There is deliberately **no ``alg`` field** on the envelope: the algorithm is
fixed Ed25519, which removes the JWT algorithm-confusion attack surface.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional, Union

from sawabona_sdk._exceptions import LicenseInvalidError

ENTITLEMENT_SCHEMA_VERSION = 1
ENTITLEMENT_TOKEN_TYPE = "entitlement_v1"

#: Domain separator for :func:`license_key_digest`. A separator, and not a bare
#: ``sha256(key)``, so the value compared here is not the same string as the
#: ``key_hash`` the engine stores: the digest sits in an artifact the licence
#: holder keeps on disk and must not double as the stored credential hash.
LICENSE_KEY_BINDING_DOMAIN = "sawabona-entitlement-key-binding:v1:"


def license_key_digest(license_key: str) -> str:
    """The digest binding a signed entitlement to the licence key presented.

    Every other identity claim names something the holder can also read off
    somebody else's envelope. The ``license_id`` a cached envelope was compared
    against came out of the cache file beside it, and that file is written
    locally — so an envelope lifted from another licence's cache, copied with
    its ``license_id`` line, verified perfectly and was served. This digest is
    derived from the key this client is **configured** with, so a transplanted
    envelope names a key the client does not hold.

    Every SDK computes the same string: lowercase hex SHA-256 over
    :data:`LICENSE_KEY_BINDING_DOMAIN` concatenated with the licence key.
    """
    from sawabona_sdk._crypto import sha256_hex

    return sha256_hex((LICENSE_KEY_BINDING_DOMAIN + license_key).encode("utf-8"))

# pins may be a {kid: pubkey_b64} mapping or an iterable of (kid, pubkey_b64).
PinSource = Union[Mapping[str, str], Iterable[tuple[str, str]]]


class TrustedKeys:
    """A set of pinned ``{kid -> Ed25519 public key}`` trust anchors.

    Pin the publisher's key(s) at build/init time. Ship more than one so the
    signer can rotate (add the next kid to clients, wait for adoption, then
    switch the signer). **Never** fetch the key from the server at runtime —
    when the adversary is the client operator, a fetched key is no anchor.
    """

    def __init__(self) -> None:
        self._keys: dict[str, object] = {}

    def with_key(self, kid: str, public_key_b64: str) -> "TrustedKeys":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        try:
            raw = base64.b64decode(public_key_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise LicenseInvalidError(f"bad pinned key base64: {exc}") from exc
        if len(raw) != 32:
            raise LicenseInvalidError(
                f"pinned Ed25519 key must be 32 bytes, got {len(raw)}"
            )
        self._keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        return self

    @classmethod
    def from_pins(cls, pins: Optional[PinSource]) -> "TrustedKeys":
        tk = cls()
        if not pins:
            return tk
        items = pins.items() if isinstance(pins, Mapping) else pins
        for kid, b64 in items:
            tk.with_key(kid, b64)
        return tk

    def is_empty(self) -> bool:
        return not self._keys

    def get(self, kid: str):
        return self._keys.get(kid)


@dataclass(frozen=True)
class EntitlementClaims:
    schema_version: int
    token_type: str
    kid: str
    license_id: str
    tenant_id: str
    product_slug: str
    jti: str
    iat: int
    nbf: int
    exp: int
    features: list = None  # type: ignore[assignment]
    plan: Optional[str] = None
    #: Commercial LEVEL (``tier0``..``tier3``). Absent on envelopes signed
    #: before the field existed — callers must handle ``None`` rather than
    #: guessing the level from :attr:`plan`.
    tier: Optional[str] = None
    plan_name: Optional[str] = None
    entitlements: Optional[dict] = None
    device_hash: Optional[str] = None
    challenge_nonce: Optional[str] = None
    #: Binds the envelope to the licence KEY, not merely the licence row's id.
    #: ``None`` only on envelopes signed before the field existed — an offline
    #: envelope without it is refused (it cannot be bound to a key).
    license_key_digest: Optional[str] = None
    #: The product demands the geometric second factor from the holder's own
    #: device. Set on the envelope a key lookup returns, where nothing has
    #: been proved yet; absent (``False``) on a validation's.
    require_gpv: bool = False


def _strict_bool(value: object, name: str) -> bool:
    """A policy flag is a JSON boolean or the envelope is malformed.

    Reading anything else as ``False`` would waive a second factor on a value
    nobody meant as "no".
    """
    if not isinstance(value, bool):
        raise ValueError(f"{name} is not a boolean: {value!r}")
    return value


def _claims_from_payload(payload: dict) -> EntitlementClaims:
    try:
        return EntitlementClaims(
            schema_version=payload["schema_version"],
            token_type=payload["token_type"],
            kid=payload["kid"],
            license_id=payload["license_id"],
            tenant_id=payload["tenant_id"],
            product_slug=payload["product_slug"],
            jti=payload["jti"],
            iat=int(payload["iat"]),
            nbf=int(payload["nbf"]),
            exp=int(payload["exp"]),
            features=list(payload.get("features", [])),
            plan=payload.get("plan"),
            tier=payload.get("tier"),
            plan_name=payload.get("plan_name"),
            entitlements=payload.get("entitlements"),
            device_hash=payload.get("device_hash"),
            challenge_nonce=payload.get("challenge_nonce"),
            license_key_digest=payload.get("license_key_digest"),
            require_gpv=_strict_bool(payload.get("require_gpv", False), "require_gpv"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise LicenseInvalidError(
            f"malformed entitlement payload: {exc}"
        ) from exc


def verify_entitlement(
    envelope: object,
    keys: TrustedKeys,
    now: Optional[float] = None,
) -> EntitlementClaims:
    """Verify a signed-entitlement envelope and return its claims.

    **Every** failure raises :class:`LicenseInvalidError` — an authoritative
    denial. Callers MUST NOT fall back to the unsigned body or a cached value
    on error.
    """
    from cryptography.exceptions import InvalidSignature

    if now is None:
        now = time.time()
    if not isinstance(envelope, Mapping):
        raise LicenseInvalidError("entitlement envelope is not an object")

    if envelope.get("schema_version") != ENTITLEMENT_SCHEMA_VERSION:
        raise LicenseInvalidError(
            f"unsupported entitlement schema_version "
            f"{envelope.get('schema_version')!r} (this SDK speaks "
            f"{ENTITLEMENT_SCHEMA_VERSION})"
        )

    kid = envelope.get("kid")
    vk = keys.get(kid) if isinstance(kid, str) else None
    if vk is None:
        # Unknown kid -> denial (never "skip the check").
        raise LicenseInvalidError(f"no pinned public key for kid {kid!r}")

    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        payload_bytes = base64.b64decode(envelope["payload_b64"], validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        raise LicenseInvalidError(f"malformed entitlement envelope: {exc}") from exc

    try:
        vk.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseInvalidError(
            "entitlement signature verification failed"
        ) from exc

    try:
        payload = json.loads(payload_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise LicenseInvalidError(
            f"entitlement payload is not valid JSON: {exc}"
        ) from exc
    if not isinstance(payload, dict):
        raise LicenseInvalidError("entitlement payload is not an object")

    # The signed copies are authoritative — reject a swapped envelope.
    if payload.get("schema_version") != envelope.get("schema_version"):
        raise LicenseInvalidError("entitlement schema_version mismatch")
    if payload.get("kid") != kid:
        raise LicenseInvalidError(
            "entitlement kid mismatch between envelope and signed payload"
        )
    if payload.get("token_type") != ENTITLEMENT_TOKEN_TYPE:
        raise LicenseInvalidError(
            f"unexpected entitlement token_type {payload.get('token_type')!r}"
        )

    claims = _claims_from_payload(payload)

    # Authenticity != currency: enforce the temporal window. Reject an expired
    # entitlement even within an offline grace window — the grace window
    # replays a cached token and ``exp`` is what bounds that replay.
    if now < claims.nbf:
        raise LicenseInvalidError(
            f"entitlement not yet valid (nbf={claims.nbf}, now={int(now)})"
        )
    if now >= claims.exp:
        raise LicenseInvalidError(
            f"entitlement expired (exp={claims.exp}, now={int(now)})"
        )

    return claims
