"""The licence client: ``LicenseClientBuilder`` and ``LicenseClient``, over httpx.

The geometric proof is computed by the native ``sawabona-proof`` kernel.
"""

from __future__ import annotations

import base64
import json
import logging
import platform
import threading
import time
import uuid
import warnings
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import httpx

from sawabona_sdk._cache import CachedToken, TokenCache
from sawabona_sdk._crypto import compute_proof, sha256_hex
from sawabona_sdk._entitlement import (
    EntitlementClaims,
    TrustedKeys,
    license_key_digest,
    verify_entitlement,
)
from sawabona_sdk._envelope import engine_reason, engine_sentence
from sawabona_sdk._environment import _environment_is_production
from sawabona_sdk._exceptions import (
    LicenseInvalidError,
    SawabonaError,
    UsageQuotaExhaustedError,
)
from sawabona_sdk._types import DroppedUsage, UsageTrackingResult, ValidationResult

logger = logging.getLogger(__name__)

#: How a request carries the engine's signed entitlement to a gateway.
ENTITLEMENT_HEADER = "X-Sawabona-Entitlement"

#: Seconds before an entitlement ends from which another one is asked for.
_ATTESTATION_MARGIN = 3600


def _decode_jwt_payload(token: str) -> dict:
    """Decode the payload (claims) from a JWT.

    ⚠️ SECURITY — NOT cryptographically verified client-side.
    This function ONLY base64url-decodes the JWT payload segment; it does
    **not** verify the signature.  The validation JWT is signed HS256
    (symmetric) with a server-side secret that this client does not have
    and MUST NOT have, so client-side signature verification is impossible.
    The integrity of these claims rests entirely on TLS to the
    authoritative Sawabona server (the only entity that can mint a valid
    token).  Do not treat a successfully-decoded payload as "verified".

    We still prefer these claims over the unsigned HTTP response body so a
    body-only tamper (e.g. a proxy rewriting JSON) cannot influence
    entitlement decisions without also forging the token transported under
    TLS — but that is defence-in-depth, not cryptographic verification.

    This JWT path is now only a FALLBACK: when a publisher key is pinned
    (:meth:`LicenseClientBuilder.trusted_key`) and the server emits a
    ``signed_entitlement``, the client verifies that Ed25519 envelope
    instead — see :mod:`sawabona_sdk._entitlement` — both online and on cache
    load. The JWT decode here runs only when no
    key is pinned or the server isn't signing yet.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise SawabonaError(f"Malformed JWT: expected 3 parts, got {len(parts)}")
    payload_b64 = parts[1]
    # JWT uses base64url encoding — add padding and decode
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        payload_bytes = base64.urlsafe_b64decode(padded)
        payload = json.loads(payload_bytes)
    except (ValueError, json.JSONDecodeError) as exc:
        raise SawabonaError(f"Failed to decode JWT payload: {exc}") from exc
    # A payload that decodes to ``null``, a list or a number is not a set of
    # claims. Read as one, it raised an AttributeError out of the validation
    # instead of the protocol error the state machine handles.
    if not isinstance(payload, dict):
        raise SawabonaError(
            f"JWT payload is not a JSON object: {type(payload).__name__}"
        )
    return payload


def _str_or_none(value: object, field: str) -> Optional[str]:
    """A claim that is a string or absent; anything else is a protocol error."""
    if value is None or isinstance(value, str):
        return value
    raise SawabonaError(f"JWT {field!r} claim is not a string: {type(value).__name__}")


# The validated reads of a server document. Each answers the field or raises
# the SDK's own error — the one the validation loop retries, falls back on,
# and drops the previous grant behind — never the TypeError or AttributeError
# that indexing a value of another type raises. ``where`` names the document.


def _optional_str(doc: dict, field: str, where: str) -> Optional[str]:
    value = doc.get(field)
    if value is None or isinstance(value, str):
        return value
    raise SawabonaError(f"{where} {field!r} is not a string: {type(value).__name__}")


def _optional_int(doc: dict, field: str, where: str) -> Optional[int]:
    value = doc.get(field)
    # ``bool`` is an ``int`` to Python; it is not a count.
    if value is None or (isinstance(value, int) and not isinstance(value, bool)):
        return value
    raise SawabonaError(f"{where} {field!r} is not an integer: {type(value).__name__}")


def _optional_bool(doc: dict, field: str, where: str) -> Optional[bool]:
    value = doc.get(field)
    if value is None or isinstance(value, bool):
        return value
    raise SawabonaError(f"{where} {field!r} is not a boolean: {type(value).__name__}")


def _engine_refusal(resp: Any) -> LicenseInvalidError:
    """The engine's refusal of this licence (HTTP 400/401/403/404), with its
    status, its sentence and its machine code ``reason`` on the public error.

    One reading of the body for both steps of a validation. The challenge step
    used to read no ``reason`` — and it is the step an SDK is refused at for a
    licence that is expired, revoked, suspended or awaiting its replacement
    key, since the engine resolves the key before any proof is exchanged. The
    code is what a caller branches on; collapsing it with the sentence into one
    string is how "Activation limit reached (3/3). Deactivate a device first."
    reached a customer as "Invalid license key".
    """
    body = resp.text
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        parsed = None
    # The shared envelope rule: the sentence is `message`, else the legacy
    # `error` sentence; the code is `reason` only. `error` is a generic code
    # ("bad_request") on the engine's current envelope.
    detail = engine_sentence(parsed)
    reason = engine_reason(parsed)
    return LicenseInvalidError(
        f"License validation failed: {body}",
        status_code=resp.status_code,
        detail=detail,
        reason=reason,
    )


def _required_str(doc: dict, field: str, where: str) -> str:
    value = doc.get(field)
    if isinstance(value, str) and value:
        return value
    raise SawabonaError(
        f"{where} missing required field: a non-empty string {field!r}"
    )


def _required_int(doc: dict, field: str, where: str) -> int:
    value = doc.get(field)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise SawabonaError(f"{where} missing required field: an integer {field!r}")


def _jwt_is_temporally_valid(claims: dict, *, leeway_seconds: int = 60) -> bool:
    """Check JWT ``exp``/``nbf`` claims as DEFENSE-IN-DEPTH ONLY.

    This is NOT a substitute for signature verification (see
    ``_decode_jwt_payload``): an attacker who can forge the unverified
    payload can also forge ``exp``.  Its sole purpose is to stop a *stale
    cached* entitlement (a token genuinely minted by the server but now
    past ``exp``) from being served as valid during the offline grace
    window.  Returns ``True`` when the token has no ``exp``/``nbf`` claims.
    """
    now = time.time()
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and now > exp + leeway_seconds:
        return False
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and now + leeway_seconds < nbf:
        return False
    return True


#: Hosts an insecure ``http://`` server URL may name, and only in development.
#: Anything else — a LAN address, a container name, a public host — is a
#: network a third party can sit on, and the licence key travels in the body.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})

#: The engines Sawabona hosts. A client whose server URL names one of these
#: hosts (exact match, case-insensitive) trusts :data:`HOSTED_TRUST_ANCHORS`
#: without the caller pinning anything. Canonical source:
#: ``sawabona/docs/hosted-trust-anchors.json`` in the engine repository.
HOSTED_ENGINE_HOSTS: frozenset[str] = frozenset({"api.sawabona.dev"})

#: The Ed25519 keys the hosted engine signs entitlements with, ``{kid:
#: public_key_b64}``. Canonical source: ``sawabona/docs/hosted-trust-anchors.json``
#: in the engine repository, which a parity test checks every SDK against.
#: Compiled in on purpose: a licence's adversary is the machine's own user, who
#: can install a CA and intercept https, so a key fetched at run time anchors
#: nothing. Added to the caller's pinned keys for a hosted host only; a
#: self-hosted engine signs with its own key, which its caller pins.
HOSTED_TRUST_ANCHORS: dict[str, str] = {
    "ed25519-catalog-1": "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=",
}


def _hosted_trust_anchors(server_url: str) -> dict[str, str]:
    """The embedded keys when *server_url* names a hosted engine, else none."""
    from urllib.parse import urlsplit

    host = (urlsplit(server_url).hostname or "").lower()
    return dict(HOSTED_TRUST_ANCHORS) if host in HOSTED_ENGINE_HOSTS else {}


def _refuse_dev_opt_ins_in_production(is_production: bool, **opt_ins: bool) -> None:
    """Refuse, in production, every development opt-in that was turned on."""
    if not is_production:
        return
    named = [name for name, on in opt_ins.items() if on]
    if named:
        raise ValueError(
            f"{', '.join(named)} is a development-only option and is refused when "
            "SAWABONA_ENVIRONMENT is production, prod or staging."
        )


def _is_loopback_host(host: str) -> bool:
    """True for the machine itself, including the 127/8 block."""
    host = host.strip().lower()
    if host in _LOOPBACK_HOSTS:
        return True
    # 127.0.0.0/8 — 127.0.0.1 is the usual one but not the only one.
    parts = host.split(".")
    if len(parts) == 4 and parts[0] == "127":
        return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    return False


def _private_hosts(hosts: Iterable[str]) -> frozenset[str]:
    """The host names a caller declared private, each checked to be one name.

    A scheme, a port, a path, user information or a wildcard is refused: the
    declaration is compared with the URL's host exactly, so anything but a bare
    name would either never match or match more than was meant.
    """
    if isinstance(hosts, str):
        hosts = [hosts]
    names = set()
    for host in hosts:
        name = str(host).strip().lower()
        if not name or any(c in name for c in "/:@*") or any(c.isspace() for c in name):
            raise ValueError(
                f"private_network_hosts takes bare host names, got {host!r}"
            )
        names.add(name)
    return frozenset(names)


def check_server_url(
    server_url: str,
    *,
    allow_insecure_http: bool = False,
    is_production: bool = False,
    private_network_hosts: Iterable[str] = (),
) -> str:
    """Refuse a server URL the licence key must not be sent to.

    The key travels in the body of every challenge and validate, so the
    transport is what keeps it secret — and ``http://`` keeps nothing. It was
    accepted silently, which also meant a client could be pointed at a plain
    HTTP proxy and never notice it had stopped verifying anything.

    ``https://`` is the only scheme accepted. ``allow_insecure_http`` is a
    development-only opt-in, it reaches loopback addresses ONLY, and it is
    refused whenever the environment says production or staging.

    ``private_network_hosts`` is the one ``http://`` accepted in production:
    host names the caller declares reachable only over a private network that
    encrypts its own traffic, such as a hosting platform's internal network.
    The URL's host must be one of them exactly; nothing is resolved.

    Returns the URL with any trailing slashes removed.
    """
    from urllib.parse import urlsplit

    if not isinstance(server_url, str) or not server_url.strip():
        raise ValueError("server_url is required")
    url = server_url.strip().rstrip("/")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if not scheme or not parts.hostname:
        raise ValueError(
            f"server_url must be an absolute URL with a scheme and a host, got {server_url!r}"
        )
    # ``a@b`` is host ``b`` with user ``a``, which is the opposite of how it
    # reads — and credentials in a URL reach logs, proxies and ``Referer``
    # headers besides. Nothing here needs them: the licence key is the
    # credential and it travels in the body.
    if parts.username or parts.password:
        raise ValueError(
            f"server_url must not carry user information, and {server_url!r} does. The "
            "part before '@' is the host to a reader and credentials to a parser, so a "
            "URL written that way reaches a different engine than it appears to."
        )
    if scheme == "https":
        return url
    if scheme != "http":
        raise ValueError(
            f"server_url scheme must be https, got {scheme!r} — the licence key "
            "travels in the request body and only TLS keeps it secret"
        )
    if parts.hostname.lower() in _private_hosts(private_network_hosts):
        return url
    if not allow_insecure_http:
        raise ValueError(
            f"server_url must use https, got {url!r}. The licence key travels in "
            "the request body, so plain HTTP hands it to anyone on the path. For "
            "a local engine during development pass allow_insecure_http=True."
        )
    if is_production:
        raise ValueError(
            "allow_insecure_http is a development-only option and is refused when "
            "the environment is production or staging."
        )
    # Asked of the PARSER's host, and a name is loopback only when it is the
    # literal ``localhost``: nothing is resolved, so a name whose zone answers
    # 127.0.0.1 is refused. The policy must not depend on an answer somebody
    # else controls, and can change between this check and the connection.
    if not _is_loopback_host(parts.hostname):
        raise ValueError(
            f"allow_insecure_http reaches loopback addresses only, not {parts.hostname!r} "
            "— anywhere else the licence key crosses a network in the clear. A name other "
            "than 'localhost' is refused whatever it resolves to."
        )
    return url


_DEFAULT_TIMEOUT = 10
_DEFAULT_RETRY_ATTEMPTS = 3
_DEFAULT_OFFLINE_GRACE_HOURS = 72
_DEFAULT_CACHE_DIR = Path.home() / ".sawabona_license_cache"


class LicenseClient:
    """Synchronous license client.

    Use :class:`LicenseClientBuilder` to construct one with full control
    over configuration, or call ``LicenseClient(url, key, slug)`` for
    quick setup with defaults.
    """

    def __init__(
        self,
        server_url: str,
        license_key: str,
        product_slug: str,
        *,
        tenant_id: Optional[str] = None,
        cache_dir: Path = _DEFAULT_CACHE_DIR,
        offline_grace_hours: int = _DEFAULT_OFFLINE_GRACE_HOURS,
        retry_attempts: int = _DEFAULT_RETRY_ATTEMPTS,
        timeout_seconds: int = _DEFAULT_TIMEOUT,
        enable_telemetry: Optional[bool] = None,
        trusted_keys: object = None,
        allow_unsigned_fallback: bool = False,
        require_signed: Optional[bool] = None,
        allow_insecure_offline_cache: bool = False,
        allow_insecure_http: bool = False,
        private_network_hosts: Iterable[str] = (),
    ) -> None:
        self._is_production = _environment_is_production()
        # The development opt-ins weaken what the client accepts; none of them
        # is honoured in production, whatever URL it names.
        _refuse_dev_opt_ins_in_production(
            self._is_production,
            allow_unsigned_fallback=allow_unsigned_fallback,
            allow_insecure_offline_cache=allow_insecure_offline_cache,
            allow_insecure_http=allow_insecure_http,
        )
        # Checked BEFORE anything else is stored: the licence key must not be
        # assigned to a client that would send it over a transport that does
        # not protect it.
        self._server_url = check_server_url(
            server_url,
            allow_insecure_http=allow_insecure_http,
            is_production=self._is_production,
            private_network_hosts=private_network_hosts,
        )
        self._license_key = license_key
        #: Compared against the envelope's signed ``license_key_digest``.
        self._license_key_digest = license_key_digest(license_key)
        self._product_slug = product_slug
        self._offline_grace_hours = offline_grace_hours
        self._retry_attempts = retry_attempts
        # Two options nothing ever read. Still accepted, so code that passes them
        # keeps running, and said out loud so it can stop passing them.
        _warn_ignored_options(tenant_id=tenant_id, enable_telemetry=enable_telemetry)

        # Trust anchors: the caller's pinned Ed25519 keys ({kid: pubkey_b64} or
        # (kid, b64) pairs), plus the embedded hosted-engine keys when the URL
        # names a hosted engine. A key the caller pinned under the same kid is
        # kept. The SDK fails closed on a missing/unverifiable entitlement
        # (downgrade protection) unless allow_unsigned_fallback is set.
        self._trusted_keys = TrustedKeys.from_pins(trusted_keys)  # type: ignore[arg-type]
        for kid, public_key_b64 in _hosted_trust_anchors(self._server_url).items():
            if self._trusted_keys.get(kid) is None:
                self._trusted_keys.with_key(kid, public_key_b64)

        # ``allow_unsigned_fallback`` gates the ONLINE path ONLY: it lets an
        # unsigned ONLINE validation response through (a staged-rollout knob).
        # It NEVER authorizes serving an unsigned OFFLINE cache — an offline
        # cached token is served only when its Ed25519 envelope verifies against
        # a pinned key. The two concerns are deliberately separate.
        self._allow_unsigned_fallback = allow_unsigned_fallback
        # ``allow_insecure_offline_cache`` is a DISTINCT, dev-only escape hatch
        # that permits serving an unsigned offline cache (temporal-check only).
        # It is DISABLED in production and is NEVER implied by the online
        # rollout flag above.
        self._allow_insecure_offline_cache = allow_insecure_offline_cache

        if require_signed is False:
            # Signed entitlements are required everywhere now; the way to run
            # without them is the development opt-in, which says what it does.
            warnings.warn(
                "LicenseClient option 'require_signed=False' is ignored and "
                "deprecated: signed entitlements are always required. For "
                "development, pass allow_unsigned_fallback=True instead.",
                DeprecationWarning,
                stacklevel=2,
            )

        # Strict by default, everywhere: a client with no trust anchor could
        # never verify an answer. Refuse to build it rather than run on TLS
        # trust, unless the caller opted into that for development.
        if self._trusted_keys.is_empty() and not allow_unsigned_fallback:
            raise ValueError(
                f"LicenseClient has no trust anchor for {self._server_url!r}: the "
                "keys built into this SDK cover the hosted engine "
                f"({', '.join(sorted(HOSTED_ENGINE_HOSTS))}) only, and a self-hosted "
                "engine signs with its own key. Pin it with trusted_keys={kid: "
                "public_key_b64} (the builder's .trusted_key()), from the engine's "
                "GET /api/v1/catalog/public-key. For development only, "
                "allow_unsigned_fallback=True runs without one (refused in production)."
            )

        self._device_hash = sha256_hex(
            f"{product_slug}:{platform.node()}".encode()
        )

        # Redirects are not followed, and httpx does not follow them unless
        # asked — said here so it stays that way. Every request carries the
        # licence key, and a 307 or a 308 re-sends the body to wherever it
        # points: following one would hand the key to a host that passed none
        # of the checks above.
        self._http = httpx.Client(timeout=timeout_seconds, follow_redirects=False)
        self._cache = TokenCache(cache_dir, self._device_hash)
        self._token: Optional[str] = None
        self._features: list[str] = []
        #: What :meth:`gateway_headers` shows, and when it ends.
        self._attestation: Optional[tuple[dict, int]] = None
        self._attesting = threading.Lock()
        #: Set when this client refused its licence: a server denial, a cached
        #: entitlement it would not serve, or :meth:`invalidate_cache`. While
        #: set, the offline cache is not read at all — not by :meth:`validate`,
        #: not by :meth:`check_quota` — so a file that could not be removed, or
        #: one another process wrote after the refusal, cannot bring the licence
        #: back. Only a successful online validation clears it.
        self._cache_rejected = False
        #: Set when a validation found neither the server nor a cache this
        #: client would serve, and so dropped the token and features. Usage
        #: tracked in that state is kept locally instead of being sent with no
        #: token (which the keyless usage endpoint answers with 401). Cleared by
        #: an online success, by an accepted cache fallback, and by a refusal.
        self._awaiting_revalidation = False
        #: Buffered events the engine refused for good during a replay. They
        #: are already out of the spool; :meth:`take_dropped_usage` hands them
        #: to the caller.
        self._dropped_usage: list[DroppedUsage] = []

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> LicenseClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate(self) -> ValidationResult:
        """Validate the license.

        Strategy: online-first, cache-fallback.
        The server is authoritative — if it rejects the license, that
        verdict is final regardless of cache state.  The cache is ONLY
        used as a grace-period fallback when the server is unreachable.

        A denial raises :class:`LicenseInvalidError`. When the server cannot
        be reached and no cache can be served, :class:`SawabonaError` is
        raised (a :class:`RuntimeError` subclass). Either way :meth:`has_feature`
        answers no afterwards and the token is no longer sent; usage tracked
        until the next successful validation is kept locally and replayed then.

        A refusal — a server denial, or a cached entitlement the SDK rejects —
        clears the token and features before the cache files are deleted, and
        this client then ignores the cache until an online validation
        succeeds. If deleting the files fails, the ``OSError`` is set on the
        raised refusal as ``cache_cleanup_error``.
        """
        return self._validate_online()

    def _verify_signed(
        self,
        envelope: object,
        *,
        challenge_nonce: Optional[str] = None,
        expect_license_id: Optional[str] = None,
        require_key_binding: bool = False,
        now: Optional[float] = None,
    ) -> Optional[EntitlementClaims]:
        """Verify a signed-entitlement envelope against the pinned keys.

        Policy:

        - **No trust anchor** → ``None``: only reachable with the development
          opt-in ``allow_unsigned_fallback`` (construction refuses it
          otherwise), so the caller falls back to TLS-trust.
        - **Key pinned, envelope present** → verify; a bad signature / unknown
          kid / expired / identity mismatch raises :class:`LicenseInvalidError`.
        - **Key pinned, envelope absent** → raise by default: refusing to
          silently downgrade to unsigned is the point of pinning a key. Only
          ``allow_unsigned_fallback`` turns this back into ``None``.

        **A valid signature is not an answer to "is this MY entitlement".** It
        says the engine issued the envelope, not that it issued it to this
        licence, for this product, to this machine, in answer to the exchange
        happening now. Every one of those is compared here, and a claim that is
        missing is a denial rather than a skipped check: an envelope lifted from
        another licence, another product, or an earlier exchange verifies
        perfectly.

        *challenge_nonce* is the challenge id of the exchange in progress
        (online only — the engine signs it as ``challenge_nonce``).
        *expect_license_id* binds a CACHED envelope to the licence the entry was
        written for. *now* is for tests with fixed-time fixtures.

        Runs both online and on cache load.
        """
        if self._trusted_keys.is_empty():
            return None  # no trust anchor → TLS-trust
        if envelope is not None:
            claims = (
                verify_entitlement(envelope, self._trusted_keys)
                if now is None
                else verify_entitlement(envelope, self._trusted_keys, now=now)
            )
            self._assert_entitlement_is_ours(
                claims,
                challenge_nonce=challenge_nonce,
                expect_license_id=expect_license_id,
                require_key_binding=require_key_binding,
            )
            return claims
        # Key pinned but no signed entitlement — downgrade attempt or an engine
        # not signing yet. Fail closed unless the rollout escape hatch is set.
        if self._allow_unsigned_fallback:
            return None
        raise LicenseInvalidError(
            "server returned no signed entitlement but a public key is pinned "
            "— refusing to downgrade to unsigned (set allow_unsigned_fallback "
            "only during rollout)"
        )

    def _assert_entitlement_is_ours(
        self,
        claims: EntitlementClaims,
        *,
        challenge_nonce: Optional[str] = None,
        expect_license_id: Optional[str] = None,
        require_key_binding: bool = False,
    ) -> None:
        """Refuse a validly-signed entitlement that is not this one.

        Identity claims must be present AND match. Absent is a denial: a client
        that skips a comparison it cannot make accepts precisely the envelope an
        attacker can supply.
        """
        for name in ("license_id", "tenant_id", "product_slug", "jti"):
            if not getattr(claims, name, None):
                raise LicenseInvalidError(
                    f"entitlement carries no {name} — refusing an entitlement "
                    "whose identity cannot be checked"
                )
        if claims.product_slug != self._product_slug:
            raise LicenseInvalidError(
                "entitlement is for another product "
                f"({claims.product_slug!r}, not {self._product_slug!r})"
            )
        # Anti-copy: the signed device_hash must be present and match. It was
        # compared only when present, so an envelope signed without one was
        # usable on every machine at once.
        if not claims.device_hash:
            raise LicenseInvalidError("entitlement is not bound to a device")
        if claims.device_hash != self._device_hash:
            raise LicenseInvalidError("entitlement is bound to a different device")
        if challenge_nonce is not None:
            # Anti-replay: the engine signs the challenge it consumed, so an
            # entitlement from an earlier exchange cannot answer this one.
            if not claims.challenge_nonce:
                raise LicenseInvalidError(
                    "entitlement is not bound to a challenge"
                )
            if claims.challenge_nonce != challenge_nonce:
                raise LicenseInvalidError(
                    "entitlement answers a different challenge"
                )
        # Anti-transplant: the entitlement names the licence KEY it was issued
        # for, and the comparison is made every time the claim is there — online
        # and offline alike. Everything above compares the envelope against
        # something the holder can also copy; this compares it against the key
        # THIS client is configured with, which a transplanted envelope cannot
        # name.
        if claims.license_key_digest is not None:
            if claims.license_key_digest != self._license_key_digest:
                raise LicenseInvalidError(
                    "entitlement was issued for another licence key"
                )
        elif require_key_binding:
            # An envelope with no key binding is refused OFFLINE, where the only
            # other anchor is the cache document — which is written locally and
            # can be transplanted whole. Online the engine answered the key we
            # just sent it, so an envelope from an engine that does not sign the
            # field yet is still tolerated there.
            raise LicenseInvalidError(
                "cached entitlement carries no licence-key binding — refusing an "
                "offline envelope that cannot be tied to the configured key"
            )
        # Kept as defence in depth, never as the sole identity: this value comes
        # out of the cache document beside the envelope, and that document is
        # written locally.
        if expect_license_id is not None and claims.license_id != expect_license_id:
            raise LicenseInvalidError(
                "cached entitlement belongs to another licence"
            )

    def _validate_online(self) -> ValidationResult:
        last_error: Exception | None = None
        for attempt in range(1, self._retry_attempts + 1):
            try:
                return self._validate_online_impl()
            except LicenseInvalidError as exc:
                # Authoritative server denial (HTTP 400/401/403). Never
                # retry, never fall back to cache — invalidate any cached
                # token for this license and surface the denial.
                self._revoke(exc)
                raise
            except (httpx.HTTPError, SawabonaError) as exc:
                last_error = exc
                if attempt < self._retry_attempts:
                    backoff = min(0.1 * (2 ** (attempt - 1)), 30)
                    logger.debug(
                        "Validation attempt %d/%d failed: %s — retrying in %.1fs",
                        attempt, self._retry_attempts, exc, backoff,
                    )
                    time.sleep(backoff)

        # All retries exhausted because the server was unreachable / timed
        # out / returned an unparseable response. Only in this case may we
        # fall back to a cached entitlement. A cache this client already
        # refused stays refused until the server says otherwise: the fallback
        # is not even read.
        cached = (
            None
            if self._cache_rejected
            else self._cache.load_token(self._license_key, self._offline_grace_hours)
        )
        # Raised at the end; built first so a cache refused below can attach
        # its cleanup failure to it.
        refusal = SawabonaError(
            f"License validation failed after {self._retry_attempts} attempts: {last_error}"
        )
        if cached is not None:
            features = list(cached.features)
            plan = cached.plan
            tier = cached.tier
            plan_name = cached.plan_name
            serve = False
            # Attested tenant identity is only served when the cached envelope
            # RE-VERIFIES below; the unsigned/JWT fallback never provides it.
            attested_tenant_id: Optional[str] = None

            if cached.signed_entitlement is not None and not self._trusted_keys.is_empty():
                # Cryptographically RE-VERIFY the cached envelope on load. A
                # forged cache entry no longer carries a valid server
                # signature — this is what closes the forgeable-cache-seal gap.
                # verify_entitlement also enforces nbf/exp, so it
                # subsumes the JWT temporal check below.
                try:
                    claims = self._verify_signed(
                        cached.signed_entitlement,
                        expect_license_id=cached.license_id,
                        require_key_binding=True,
                    )
                except LicenseInvalidError as exc:
                    logger.warning(
                        "Cached signed entitlement failed verification (%s) — "
                        "refusing offline fallback; invalidating cache entry",
                        exc,
                    )
                    self._revoke(refusal)
                    claims = None
                if claims is not None:
                    features = list(claims.features or [])
                    plan = claims.plan
                    tier = claims.tier
                    plan_name = claims.plan_name
                    attested_tenant_id = claims.tenant_id
                    serve = True
            elif not (self._allow_insecure_offline_cache and not self._is_production):
                # No verifiable signed entitlement → refuse the offline fallback
                # and invalidate the entry. This covers every case that must
                # never be served offline: a pinned-but-unsigned entry, no trust
                # anchor at all, and the online-TLS-only rollout (which is
                # ``allow_unsigned_fallback`` — an ONLINE flag that deliberately
                # does NOT authorize the offline cache here). Serving an
                # unsigned offline cache is possible ONLY via the distinct,
                # non-production ``allow_insecure_offline_cache`` dev flag below.
                logger.warning(
                    "no verifiable signed entitlement in the cached entry "
                    "(pinned=%s) — refusing offline fallback; invalidating",
                    not self._trusted_keys.is_empty(),
                )
                self._revoke(refusal)
            else:
                # DEV-ONLY insecure offline cache (never in production): fall back
                # to the JWT temporal check (defence-in-depth, NOT a signature
                # check — see ``_decode_jwt_payload``). Reject an EXPIRED token.
                try:
                    jwt_claims = _decode_jwt_payload(cached.token)
                    temporally_valid = _jwt_is_temporally_valid(jwt_claims)
                except SawabonaError:
                    # A token that cannot be read cannot be dated: refused,
                    # as in the Go, C, C# and TypeScript SDKs.
                    temporally_valid = False
                if not temporally_valid:
                    logger.warning(
                        "Cached token is expired (exp claim) — refusing offline "
                        "grace fallback; invalidating cache entry"
                    )
                    self._revoke(refusal)
                else:
                    serve = True

            if serve:
                self._token = cached.token
                self._features = features
                # A token is held again: usage goes back to the server. Only
                # the server lifts a refusal, so _cache_rejected is untouched.
                self._awaiting_revalidation = False
                return ValidationResult(
                    status="success",
                    token=cached.token,
                    features=features,
                    source="cache_fallback",
                    plan=plan,
                    tier=tier,
                    plan_name=plan_name,
                    tenant_id=attested_tenant_id,
                )

        # Neither the server nor a cache this client accepts said yes: no
        # licence now. A cache that is missing, unreadable or older than the
        # grace window is not a refusal, so the files and the buffered usage
        # stay where they are for the next replay — but what a previous success
        # granted must stop answering yes, and its token must not be sent.
        self._token = None
        self._features = []
        self._awaiting_revalidation = True
        # A SawabonaError, which is a RuntimeError: callers catching either
        # keep working, and the cleanup failure has somewhere to travel.
        raise refusal

    def _revoke(self, refusal: Optional[SawabonaError] = None) -> Optional[OSError]:
        """The one way this client drops its licence.

        Memory is cleared FIRST, before any filesystem work: while the files
        are being removed — or if removing them fails — :meth:`has_feature`
        must already answer no. The cache is then marked refused, so whatever
        the removal leaves behind is never served by this client.

        A removal failure is attached to *refusal* as ``cache_cleanup_error``
        rather than raised in its place; it is also returned, so a caller with
        no refusal to carry it (:meth:`invalidate_cache`) can raise it.
        """
        self._token = None
        self._features = []
        self._attestation = None
        self._cache_rejected = True
        self._awaiting_revalidation = False
        try:
            self._cache.invalidate(self._license_key)
        except OSError as exc:
            logger.warning(
                "licence refused, but its cache files could not be removed: %s", exc
            )
            if refusal is not None:
                refusal.cache_cleanup_error = exc
            return exc
        return None

    def _validate_online_impl(self) -> ValidationResult:
        # Step 1 — request challenge
        resp = self._http.post(
            f"{self._server_url}/api/v1/geometric-proof/challenge",
            json={
                "license_key": self._license_key,
                "product_slug": self._product_slug,
                "device_hash": self._device_hash,
            },
        )
        if not resp.is_success:
            # The challenge step resolves the licence key BEFORE any proof is
            # exchanged, so an unrecognised or inactive key is refused here and
            # never reaches /validate. Raising a generic SawabonaError made that
            # indistinguishable from an unreachable engine, and a gateway told
            # the customer "could not verify the licence — this is on our side"
            # for a key that simply does not exist.
            if resp.status_code in (400, 401, 403, 404):
                raise _engine_refusal(resp)
            raise SawabonaError(f"Challenge request failed: {resp.status_code}")

        try:
            challenge = resp.json()
        except ValueError as exc:
            raise SawabonaError(f"Challenge response is not valid JSON: {exc}") from exc
        # The shape is checked at the boundary, before anything is indexed or
        # handed to the proof kernel. ``null`` or a list raised a TypeError at
        # ``challenge["challenge_id"]``; a seed that was a string, an ``ops``
        # that was not a list, reached the kernel and raised whatever it
        # raised. None of it was a SawabonaError, so none of it went through
        # the retry and fallback path, and the features a previous validation
        # granted stayed in memory behind a validation that had failed.
        if not isinstance(challenge, dict):
            raise SawabonaError(
                f"Challenge response is not a JSON object: {type(challenge).__name__}"
            )
        challenge_id = _required_str(challenge, "challenge_id", "Challenge response")
        seed = _required_int(challenge, "seed", "Challenge response")
        ops = challenge.get("ops")
        if not isinstance(ops, list) or not all(isinstance(op, dict) for op in ops):
            raise SawabonaError(
                "Challenge response missing required field: a list of objects 'ops'"
            )
        # What the kernel reads of an operation: a named type and a params
        # object. Checked here so a malformed one is this exchange's protocol
        # error, and never the kernel's exception.
        for op in ops:
            if not isinstance(op.get("op_type"), str) or not op["op_type"]:
                raise SawabonaError(
                    "Challenge response 'ops' holds an operation without a string 'op_type'"
                )
            if not isinstance(op.get("params"), dict):
                raise SawabonaError(
                    "Challenge response 'ops' holds an operation without a 'params' object"
                )
        # Single canonical protocol; defaults keep older/missing fields working.
        # The version the challenge advertises goes to the kernel as is: the
        # kernel is what knows which versions this build computes, and its
        # refusal of a newer one names the upgrade (see ``compute_proof``).
        # Refusing it here, against a constant of our own, is what every other
        # SDK does not do, and the shared conformance suite checks that the
        # advertised version reaches the proof.
        proof_version = _optional_int(challenge, "proof_version", "Challenge response")
        if proof_version is None:
            proof_version = 1
        if proof_version < 1:
            raise SawabonaError(
                f"Challenge response 'proof_version' is not a protocol version: {proof_version}"
            )
        # No `target_set`: the family is derived from the bootstrap secret by the
        # kernel, the same way the figure index already was. The challenge does
        # not carry it and the server does not send it.
        require_gpv = _optional_bool(challenge, "require_gpv", "Challenge response") or False

        # Step 2 — compute proof (canonical protocol: descriptor-bound key +
        # seeded GPV when the challenge requires it)
        proof_data = compute_proof(
            self._license_key,
            self._device_hash,
            challenge_id,
            seed,
            ops,
            proof_version,
            require_gpv,
        )

        # Step 3 — submit proof
        resp = self._http.post(
            f"{self._server_url}/api/v1/licenses/validate",
            json={
                "license_key": self._license_key,
                "product_slug": self._product_slug,
                "client_id": self._device_hash,
                # The server binds the challenge to the device_hash sent at
                # challenge time and rejects a validate that does not carry
                # the matching fingerprint (anti-replay across devices).
                "device_fingerprint": self._device_hash,
                "proof": proof_data,
            },
        )
        if not resp.is_success:
            body = resp.text
            # 404 included: an unrecognised licence is the engine REFUSING this
            # key, not a transport failure. Mapping it to a generic error made
            # a gateway report "could not verify the licence — this is on our
            # side" for a key that simply does not exist, sending the customer
            # to wait for an outage that was never happening.
            if resp.status_code in (400, 401, 403, 404):
                raise _engine_refusal(resp)
            raise SawabonaError(f"Server returned status {resp.status_code}: {body}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise SawabonaError(f"Validation response is not valid JSON: {exc}") from exc
        # The shape is checked at the boundary, not discovered by indexing.
        # ``null``, a list or a string raised a TypeError at ``data["token"]``;
        # a token that was not a string raised an AttributeError decoding it.
        # Neither was a SawabonaError, so neither went through the retry and
        # fallback path, and the features a previous validation granted
        # stayed in memory behind a validation that had failed.
        if not isinstance(data, dict):
            raise SawabonaError(
                f"Validation response is not a JSON object: {type(data).__name__}"
            )
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise SawabonaError(
                "Validation response missing required field: a non-empty string 'token'"
            )

        # --- Authoritative claims: prefer the Ed25519-signed entitlement ---
        # The signed entitlement is the only artifact this client can
        # cryptographically verify (against a build-pinned public key); it
        # supersedes the HS256 JWT (unverifiable client-side) and the unsigned
        # body. Fall back to JWT-decoded claims only when no key is pinned /
        # the server isn't signing yet (and enforce is off).
        envelope = data.get("signed_entitlement")
        signed_claims = self._verify_signed(envelope, challenge_nonce=challenge_id)
        # Tenant identity comes ONLY from the VERIFIED signed entitlement — the
        # HS256 JWT does not carry it (and could not be verified client-side
        # anyway). None ⇒ no attested binding available (auto-bind stays off).
        attested_tenant_id: Optional[str] = None
        if signed_claims is not None:
            features = list(signed_claims.features or [])
            plan = signed_claims.plan
            tier = signed_claims.tier
            plan_name = signed_claims.plan_name
            attested_tenant_id = signed_claims.tenant_id
        else:
            # Security: plan and features come from the signed JWT, not the
            # unsigned response body which could be tampered with.
            claims = _decode_jwt_payload(token)
            features = claims.get("features", [])
            if not isinstance(features, list) or not all(
                isinstance(f, str) for f in features
            ):
                raise SawabonaError("JWT 'features' claim is not a list of strings")
            plan = _str_or_none(claims.get("plan"), "plan")
            tier = _str_or_none(claims.get("tier"), "tier")
            plan_name = _str_or_none(claims.get("plan_name"), "plan_name")

        # The optional fields the response may carry, each of the type it is
        # read as later: a cache entry written with ``expires_at: 5`` or a
        # ``device_count: "1"`` is a protocol error here, not a surprise there.
        where = "Validation response"
        expires_at = _optional_str(data, "expires_at", where) or ""
        permit = _optional_str(data, "permit", where)
        quota = _optional_int(data, "quota", where)
        device_count = _optional_int(data, "device_count", where)
        device_limit = _optional_int(data, "device_limit", where)
        environment = _optional_str(data, "environment", where)

        self._token = token
        self._features = list(features)
        # The server has just answered yes: a cache refused earlier is usable
        # again.
        self._cache_rejected = False
        self._awaiting_revalidation = False

        if signed_claims is not None and isinstance(envelope, dict):
            self._attestation = (envelope, signed_claims.exp)

        # Persist to cache, INCLUDING the signed envelope so it can be
        # re-verified on offline cache load.
        self._cache.save_token(
            self._license_key,
            CachedToken(
                token=token,
                features=features,
                expires_at=expires_at,
                permit=permit,
                quota=quota,
                plan=plan,
                tier=tier,
                plan_name=plan_name,
                cached_at=time.time(),
                signed_entitlement=envelope,
                license_id=signed_claims.license_id if signed_claims else None,
            ),
        )

        return ValidationResult(
            status="success",
            token=token,
            features=features,
            source="online",
            device_count=device_count,
            device_limit=device_limit,
            plan=plan,
            tier=tier,
            plan_name=plan_name,
            tenant_id=attested_tenant_id,
            environment=environment,
        )

    # ------------------------------------------------------------------
    # Showing a gateway what was proved
    # ------------------------------------------------------------------

    def gateway_headers(self) -> dict[str, str]:
        """Headers that tell a gateway this device holds this licence.

        For a product whose gateway asks for a proof from the holder's device
        beside the key. The device proves itself to the engine once; the
        engine's signed entitlement says so for a day, and a gateway checks the
        signature by itself. So call this for every request: it costs nothing
        until the entitlement is about to end, and then validates again.

        The entitlement kept on disk by an earlier run serves as well. Raises
        what :meth:`validate` raises; an engine that cannot be reached is no
        error while the last entitlement still holds.
        """
        with self._attesting:
            held = self._attestation or self._cached_attestation()
            if held is None or held[1] - time.time() < _ATTESTATION_MARGIN:
                try:
                    self.validate()
                except LicenseInvalidError:
                    raise
                except SawabonaError:
                    if held is None or held[1] <= time.time():
                        raise
                else:
                    # Unset when the engine did not answer and the cache did.
                    held = self._attestation or held
            if held is None:
                raise SawabonaError("the engine signs no entitlement: there is nothing to show")
            self._attestation = held
        text = json.dumps(held[0], separators=(",", ":"), sort_keys=True)
        value = base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
        return {ENTITLEMENT_HEADER: value}

    def _cached_attestation(self) -> Optional[tuple[dict, int]]:
        """The entitlement an earlier run left on disk, verified again."""
        if self._cache_rejected:
            return None
        cached = self._cache.load_token(self._license_key, self._offline_grace_hours)
        if cached is None or not isinstance(cached.signed_entitlement, dict):
            return None
        try:
            claims = self._verify_signed(
                cached.signed_entitlement,
                expect_license_id=cached.license_id,
                require_key_binding=True,
            )
        except LicenseInvalidError:
            return None  # ended, or not ours: a validation makes another
        return None if claims is None else (cached.signed_entitlement, claims.exp)

    # ------------------------------------------------------------------
    # Feature gating
    # ------------------------------------------------------------------

    def has_feature(self, feature: str) -> bool:
        return feature in self._features

    def features(self) -> list[str]:
        return list(self._features)

    # ------------------------------------------------------------------
    # Usage tracking
    # ------------------------------------------------------------------

    def _replay_offline_usage(self, headers: Dict[str, str]) -> None:
        """Flush usage buffered while offline to the server.

        Claim, send, acknowledge — never take-and-clear. The spool is emptied
        only for a bucket the server has taken; until then it sits in the
        in-flight section ON DISK, so a crash mid-replay loses nothing and the
        re-send dedupes on the key it already carried.

        Best-effort: any transport failure, a throttle (``429`` with no
        ``reason``) or any other refusal releases the bucket back to the buffer
        for the next attempt, under the same key.

        The one exception is ``429`` with ``reason: "quota_exhausted"``: the
        period's allowance cannot hold the event, so it can never be counted
        where it belongs. The bucket is retired — removed from the spool and
        recorded for :meth:`take_dropped_usage` — instead of being replayed
        forever, filling the buffer and, after the reset, being charged to a
        period it was never part of.
        """
        buckets = self._cache.claim_usage_deltas(self._license_key)
        if not buckets:
            return
        replays = [(evt, qty, key) for evt, bucket_list in buckets.items() for qty, key in bucket_list]
        for evt, qty, idem_key in replays:
            try:
                resp = self._http.post(
                    # Keyless: the licence is derived from the Bearer JWT in
                    # ``headers`` — no plaintext key in the URL.
                    f"{self._server_url}/api/v1/licenses/usage",
                    # Stable per-bucket idempotency key: if the server commits
                    # this delta but the response is lost, we re-buffer with the
                    # SAME key below and the retry dedups server-side rather than
                    # re-billing (UNIQUE(license_id, idempotency_key)).
                    json={
                        "units": qty,
                        "event_type": evt,
                        "idempotency_key": idem_key,
                    },
                    headers=headers,
                )
            except httpx.HTTPError:
                # Server unreachable / response lost — release it back to the
                # buffer under the SAME key so the retry cannot re-bill.
                self._cache.release_delta(self._license_key, evt, qty, idem_key)
                continue
            quota = _quota_refusal(resp)
            if quota is not None:
                reason, resets_at = quota
                logger.warning(
                    "Offline usage %r x%s refused for good (%s, resets at %s) — "
                    "dropped from the buffer",
                    evt, qty, reason, resets_at,
                )
                self._cache.acknowledge_delta(self._license_key, evt, idem_key)
                self._dropped_usage.append(
                    DroppedUsage(
                        event_type=evt,
                        units=qty,
                        idempotency_key=idem_key,
                        reason=reason,
                        resets_at=resets_at,
                    )
                )
                continue
            if not resp.is_success:
                logger.debug(
                    "Offline usage replay for %r got HTTP %s — releasing",
                    evt, resp.status_code,
                )
                self._cache.release_delta(self._license_key, evt, qty, idem_key)
                continue
            # Acknowledged, and only now removed. Everything between the claim
            # and this line is recoverable: the bucket is on disk, in flight,
            # under the key the server deduped on.
            self._cache.acknowledge_delta(self._license_key, evt, idem_key)

    def take_dropped_usage(self) -> list[DroppedUsage]:
        """Return, and forget, the buffered events the engine refused for good.

        A buffered event the engine answers with ``quota_exhausted`` is removed
        from the offline buffer and never sent again; this is where the caller
        learns which ones, with ``resets_at``. Each event is returned once.
        """
        dropped, self._dropped_usage = self._dropped_usage, []
        return dropped

    def track_usage(
        self,
        event_type: str,
        quantity: int = 1,
        metadata: Optional[Dict[str, str]] = None,
    ) -> UsageTrackingResult:
        """Track a usage event.  Falls back to offline caching on failure.

        On a successful server contact, any usage buffered while offline is
        first replayed to the server then cleared (replay-and-clear) so
        the server does not permanently undercount and the local buffer does
        not grow without bound.

        After a validation that found neither the server nor a usable cache,
        the event is stored locally without being sent, and goes out with the
        first call after a validation succeeds.
        """
        # One idempotency key for THIS live event, minted before the POST. If
        # the server commits but the response is lost (transport error below),
        # we buffer the delta under this SAME key so the eventual replay dedups
        # server-side instead of re-billing the live usage.
        live_idem_key = uuid.uuid4().hex
        if self._awaiting_revalidation:
            # No token is held: sent now, the event would carry no Bearer and
            # be refused with 401. Keep it for the replay after revalidation.
            return self._buffer_usage(event_type, quantity, live_idem_key)
        try:
            headers: Dict[str, str] = {}
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"

            # Replay-and-clear buffered offline usage before the live event.
            self._replay_offline_usage(headers)

            # Keyless usage endpoint: the licence is derived from the Bearer JWT
            # (validate-issued token) — the plaintext key never goes in the URL.
            # ``metadata`` is kept for signature compatibility but is not
            # part of the keyless contract, so it is not sent.
            resp = self._http.post(
                f"{self._server_url}/api/v1/licenses/usage",
                json={
                    "units": quantity,
                    "event_type": event_type,
                    "idempotency_key": live_idem_key,
                },
                headers=headers,
            )
            if resp.is_success:
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise SawabonaError(f"Usage response is not valid JSON: {exc}") from exc
                return UsageTrackingResult(
                    status=data.get("status", "ok"),
                    message=data.get("message", ""),
                    current_usage=data.get("current_usage"),
                    usage_limit=data.get("usage_limit"),
                )
            quota = _quota_refusal(resp)
            if quota is not None:
                # The allowance is used up: nothing was counted, and the event
                # is NOT buffered — it can never be counted in this period.
                reason, resets_at = quota
                raise UsageQuotaExhaustedError(
                    f"Usage quota exhausted; the allowance resets at {resets_at}",
                    resets_at=resets_at,
                    reason=reason,
                )
            # Surface authorization and validation failures to callers
            # instead of silently converting them to offline success.
            if resp.status_code in (401, 403):
                raise SawabonaError(
                    f"Usage tracking authorization failed: {resp.status_code}"
                )
            raise SawabonaError(f"Usage tracking failed: {resp.status_code}")
        except httpx.HTTPError:
            # Offline fallback — only for transport-level failures where
            # the server cannot be reached (DNS, timeout, connection reset).
            # Buffer under the live key so that if the server DID commit before
            # dropping the response, the later replay resends the same key and
            # dedups instead of re-billing.
            return self._buffer_usage(event_type, quantity, live_idem_key)

    def _buffer_usage(
        self, event_type: str, quantity: int, idem_key: str
    ) -> UsageTrackingResult:
        """Record one usage event in the local spool, or raise if it cannot be."""
        recorded = self._cache.update_usage_delta(
            self._license_key, event_type, quantity, idem_key=idem_key
        )
        if not recorded:
            # "Tracked locally" was returned whatever happened, including
            # when nothing had been written — an unwritable cache directory,
            # a full buffer, or (until now) simply having no cached token
            # yet. The caller then dropped an event it believed was safe.
            raise SawabonaError(
                "Usage could not be tracked: the event could not be sent (the "
                "server is unreachable, or the licence awaits revalidation) AND "
                "could not be recorded locally, so it is lost unless you retry it."
            )
        return UsageTrackingResult(
            status="offline",
            message="Usage tracked locally",
        )

    # ------------------------------------------------------------------
    # Quota
    # ------------------------------------------------------------------

    #: Which signed limit an event type is measured against. The engine signs
    #: ``entitlements.limits``; anything not named here has no signed limit.
    _SIGNED_LIMIT_FOR_EVENT = {
        "api_call": "api_calls_month",
        "api_calls": "api_calls_month",
        "device": "devices",
        "devices": "devices",
    }

    def check_quota(self, event_type: str, quantity: int = 1) -> bool:
        """Optimistic local pre-check: can ``quantity`` more units of
        *event_type* fit under the signed limit, as far as this client knows?

        **This is not the engine's answer.** It compares the signed monthly
        limit with the usage this client has buffered offline and not yet sent.
        It does not know what the engine has already counted this period —
        usage sent and acknowledged earlier, usage from other devices — nor
        that the month rolled over. So it can answer ``True`` to an event the
        engine will refuse. The engine's ``429 quota_exhausted`` on
        :meth:`track_usage` is the decision; use this to skip work that is
        certainly over the limit, never to prove there is room.

        **The allowance comes from the signed entitlement, never from the cache
        file's own ``quota``.** The cache is sealed with a key derived from this
        machine, which a local attacker can recompute — so the number that used
        to decide this was one the person being limited could edit. The envelope
        is re-verified here exactly as an offline validation re-verifies it, and
        the limit is read from its ``entitlements.limits``.

        Fails closed when no signed limit is available: no cache entry, no
        verifiable envelope, or an event type the signed limits do not name.
        Refusing is the safe direction — the alternative is trusting a number
        anyone can raise. A cache this client refused is not read at all until
        an online validation succeeds.
        """
        if self._cache_rejected:
            return False
        cached = self._cache.load_token(
            self._license_key, self._offline_grace_hours
        )
        if cached is None:
            return False

        try:
            claims = self._verify_signed(
                cached.signed_entitlement,
                expect_license_id=cached.license_id,
                # A cache read, so the licence-key binding is required here for
                # the same reason it is on the offline validation path.
                require_key_binding=True,
            )
        except LicenseInvalidError as exc:
            logger.warning("quota check refused: %s", exc)
            return False
        if claims is None:
            # No trust anchor pinned, or no envelope: nothing signed says what
            # this licence may do.
            return False

        limits = {}
        if isinstance(claims.entitlements, dict):
            maybe = claims.entitlements.get("limits")
            if isinstance(maybe, dict):
                limits = maybe
        limit_name = self._SIGNED_LIMIT_FOR_EVENT.get(event_type)
        if limit_name is None or limit_name not in limits:
            return False
        limit = limits[limit_name]
        if limit is None:
            return True  # signed as unlimited
        if not isinstance(limit, (int, float)):
            return False

        from sawabona_sdk._cache import usage_units

        # Every bucket of every event type that shares this signed limit,
        # whichever key it carries: ``api_call`` and ``api_calls`` are one
        # allowance, so usage buffered under either spelling counts against
        # it. Each bucket keeps its spelling and its idempotency key — only
        # the sum reads across them; the replay is untouched.
        used = sum(
            usage_units(cached, alias)
            for alias, shared in self._SIGNED_LIMIT_FOR_EVENT.items()
            if shared == limit_name
        )
        return used + quantity <= limit

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------

    def invalidate_cache(self) -> None:
        """Delete the cached token and clear the in-memory licence.

        The in-memory licence is gone before any file is touched, and the cache
        stays unusable to this client until an online validation succeeds.
        Raises :class:`OSError` when the files could not be removed — the
        licence is dropped either way.
        """
        failure = self._revoke()
        if failure is not None:
            raise failure


class LicenseClientBuilder:
    """Builder for :class:`LicenseClient`.

    Each setter returns the builder, so calls chain or follow one another::

        builder = LicenseClientBuilder(url, key, slug)
        builder.cache_dir("/tmp/cache")
        builder.offline_grace_hours(24)
        client = builder.build()
    """

    def __init__(
        self,
        server_url: str,
        license_key: str,
        product_slug: str,
    ) -> None:
        self._server_url = server_url
        self._license_key = license_key
        self._product_slug = product_slug
        self._cache_dir: Path = _DEFAULT_CACHE_DIR
        self._offline_grace_hours: int = _DEFAULT_OFFLINE_GRACE_HOURS
        self._retry_attempts: int = _DEFAULT_RETRY_ATTEMPTS
        self._timeout_seconds: int = _DEFAULT_TIMEOUT
        self._pinned_keys: dict[str, str] = {}
        self._allow_unsigned_fallback: bool = False
        self._allow_insecure_offline_cache: bool = False
        self._allow_insecure_http: bool = False
        self._private_network_hosts: list[str] = []

    # Each setter returns ``self`` so both mutable and fluent styles work.

    def tenant_id(self, tenant_id: str) -> LicenseClientBuilder:
        """Ignored, and deprecated: the client never used it."""
        _warn_ignored_options(tenant_id=tenant_id)
        return self

    def cache_dir(self, cache_dir: str) -> LicenseClientBuilder:
        self._cache_dir = Path(cache_dir)
        return self

    def offline_grace_hours(self, hours: int) -> LicenseClientBuilder:
        self._offline_grace_hours = hours
        return self

    def retry_attempts(self, attempts: int) -> LicenseClientBuilder:
        self._retry_attempts = attempts
        return self

    def telemetry(self, enable: bool) -> LicenseClientBuilder:
        """Ignored, and deprecated: the client never collected telemetry."""
        _warn_ignored_options(enable_telemetry=enable)
        return self

    def timeout_seconds(self, seconds: int) -> LicenseClientBuilder:
        self._timeout_seconds = seconds
        return self

    def trusted_key(self, kid: str, public_key_b64: str) -> LicenseClientBuilder:
        """Pin a publisher Ed25519 **public** key (base64, 32 bytes) under a
        ``kid`` so the client can verify the signed entitlement. Call once per
        trusted key (current + next, for rotation). The hosted engine's keys
        are built in; a self-hosted engine's key must be pinned, or the client
        refuses to build."""
        self._pinned_keys[kid] = public_key_b64
        return self

    def allow_unsigned_fallback(self, allow: bool = True) -> LicenseClientBuilder:
        """Development-only: accept an online answer that carries **no** signed
        entitlement (TLS trust instead of a denial), and build a client with
        no trust anchor at all. **Default off**, and refused when
        ``SAWABONA_ENVIRONMENT`` says production. Never serves an unsigned
        offline cache."""
        self._allow_unsigned_fallback = allow
        return self

    def allow_insecure_offline_cache(self, allow: bool = True) -> LicenseClientBuilder:
        """Development-only: serve an offline cache that carries no verifiable
        signature (its ``exp`` is still checked). Refused when
        ``SAWABONA_ENVIRONMENT`` says production."""
        self._allow_insecure_offline_cache = allow
        return self

    def allow_insecure_http(self, allow: bool = True) -> LicenseClientBuilder:
        """Development-only: accept an ``http://`` server URL.

        Accepted for loopback addresses only, and refused outright when the
        environment says production or staging. Without it an ``http://`` URL is
        refused at construction — the licence key travels in the request body.
        """
        self._allow_insecure_http = allow
        return self

    def private_network_host(self, host: str) -> LicenseClientBuilder:
        """Accept ``http://`` to ``host``, which the caller declares private.

        For an engine reached over a network that encrypts its own traffic,
        such as a hosting platform's internal network. Accepted in production;
        the URL's host must be this name exactly. Call once per host.
        """
        self._private_network_hosts.append(host)
        return self

    def build(self) -> LicenseClient:
        return LicenseClient(
            server_url=self._server_url,
            license_key=self._license_key,
            product_slug=self._product_slug,
            cache_dir=self._cache_dir,
            offline_grace_hours=self._offline_grace_hours,
            retry_attempts=self._retry_attempts,
            timeout_seconds=self._timeout_seconds,
            trusted_keys=self._pinned_keys,
            allow_unsigned_fallback=self._allow_unsigned_fallback,
            allow_insecure_offline_cache=self._allow_insecure_offline_cache,
            allow_insecure_http=self._allow_insecure_http,
            private_network_hosts=self._private_network_hosts,
        )


def _warn_ignored_options(**options: object) -> None:
    """Warn for each deprecated option actually given.

    ``tenant_id`` and ``enable_telemetry`` were accepted and read by nothing:
    the tenant comes from the licence key, and the client collects no
    telemetry. They stay accepted so existing callers keep working.
    """
    for name, value in options.items():
        if value is not None:
            warnings.warn(
                f"LicenseClient option {name!r} is ignored and deprecated; "
                "the client never used it. Stop passing it.",
                DeprecationWarning,
                stacklevel=3,
            )


def _quota_refusal(resp: httpx.Response) -> "Optional[tuple[str, Optional[str]]]":
    """``(reason, resets_at)`` when *resp* is the engine's quota refusal.

    Only ``429`` carrying ``reason: "quota_exhausted"`` counts. A ``429``
    without a reason is the request throttle, which is temporary.
    """
    if resp.status_code != 429:
        return None
    try:
        body = resp.json()
    except ValueError:
        return None
    if not isinstance(body, dict) or body.get("reason") != "quota_exhausted":
        return None
    resets_at = body.get("resets_at")
    return "quota_exhausted", resets_at if isinstance(resets_at, str) else None
