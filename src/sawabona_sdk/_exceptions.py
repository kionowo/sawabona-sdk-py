"""Exception types for Sawabona SDK."""

from __future__ import annotations


class SawabonaError(RuntimeError):
    """Base exception for all Sawabona SDK errors.

    ``cache_cleanup_error`` is set when the SDK refused a licence, then failed
    to remove the cached licence files. The refusal is still what is raised: a
    cleanup failure must never replace it, or a revoked licence would surface
    as a disk error. The client has already dropped the licence from memory and
    will not read that cache again until an online validation succeeds, so the
    files left behind grant nothing to this client. They are worth reporting
    because another process, or the next start, could still find them.
    """

    cache_cleanup_error: "OSError | None" = None


class LicenseInvalidError(SawabonaError):
    """Raised when a Sawabona license fails validation.

    A subclass of :class:`SawabonaError`, so consumers can
    ``except LicenseInvalidError`` without catching every bare
    ``RuntimeError``.

    Semantics: this represents an AUTHORITATIVE server denial (HTTP
    400/401/403/404 from the challenge or validate endpoint), or a signed
    entitlement the SDK refused. Callers MUST treat the
    license as invalid and MUST NOT fall back to a cached token.

    ``status_code`` and ``detail`` carry WHICH denial it was, because the three
    statuses do not mean the same thing to the person holding the key. 401 is
    "this key is not valid"; 403 is "Activation limit reached (3/3). Deactivate
    a device first." — actionable, and worthless once a gateway has flattened
    it into "invalid key". Both are ``None`` when the refusal did not arrive in
    the engine's error envelope, so callers must tolerate their absence.
    """

    def __init__(
        self,
        *args: object,
        status_code: "int | None" = None,
        detail: "str | None" = None,
        reason: "str | None" = None,
    ) -> None:
        super().__init__(*args)
        self.status_code = status_code
        self.detail = detail
        self.reason = reason


class UsageQuotaExhaustedError(SawabonaError):
    """The plan's usage allowance for the current billing period is used up.

    Raised by :meth:`LicenseClient.track_usage` when the engine answers
    ``429`` with ``reason: "quota_exhausted"``. Nothing was counted, and the
    event is NOT buffered: sent again in this period it is refused again, and
    sent after ``resets_at`` it would be charged to a period it was never part
    of. Track new usage after ``resets_at``.

    A ``429`` without a reason is the engine's request throttle, which is
    temporary; that one is not this error.
    """

    def __init__(
        self,
        *args: object,
        resets_at: "str | None" = None,
        reason: str = "quota_exhausted",
    ) -> None:
        super().__init__(*args)
        self.status_code = 429
        self.reason = reason
        #: RFC 3339 start of the next billing period, as the engine sent it.
        self.resets_at = resets_at


class BillingRefusedError(SawabonaError):
    """The engine answered a billing call, and the answer was no.

    Raised by :class:`sawabona_sdk.billing.BillingClient` on any non-2xx
    answer. It is an answer, not an outage: retrying the same call gets the
    same refusal until something about the subscription changes. A request
    that never got an answer — DNS, timeout, connection reset — is a plain
    :class:`SawabonaError`, never this, so a portal can tell "you cannot do
    that" from "try again in a minute".

    ``reason`` is the engine's stable machine code and is what a caller
    branches on; ``message`` is the engine's sentence, or, when the body was
    not the engine's envelope, a sentence naming the HTTP status. ``reason`` is
    ``None`` when the engine named none, as its authentication refusals do.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.reason = reason
