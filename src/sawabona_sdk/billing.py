"""Billing management for an ISV's own backend. Server-side only.

Everything else in this package is a licence client: it ships inside the
ISV's application, on machines the ISV does not control, and holds nothing
more than a licence key. This module is the opposite. It drives a customer's
subscription — show it, change the plan, cancel at period end, resume, open the
payment provider's portal — with an **engine API key**, and an API key can act
on every customer of the account. It must stay on the ISV's server: never in a
desktop build, a mobile app, or anything a browser loads. The customer's
portal calls the ISV's backend; the backend calls this.

That is also why it is a separate module that ``import sawabona_sdk`` does not
load: an application that only validates licences never has a billing client
within reach.

``provider`` is required on every call and has no default. An account can sell
through more than one payment provider, and a default would quietly act on the
wrong subscription the day a second one is added.

Dates are returned as the engine sent them (RFC 3339 strings), as everywhere
else in this SDK.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import urlsplit

import httpx

from sawabona_sdk._client import (
    _is_loopback_host,
    _optional_str,
    check_server_url,
)
from sawabona_sdk._envelope import engine_reason, engine_sentence
from sawabona_sdk._environment import _environment_is_production
from sawabona_sdk._exceptions import BillingRefusedError, SawabonaError

__all__ = [
    "BillingClient",
    "BillingRefusedError",
    "PaymentCapabilities",
    "PlanChange",
    "RenewalChange",
    "Subscription",
]

_DEFAULT_TIMEOUT = 10.0

#: What ``billing_interval`` may be. Checked here so a typo fails before a
#: request, with the accepted values in the sentence.
_BILLING_INTERVALS = ("monthly", "annual")


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PaymentCapabilities:
    """What a payment provider can do, so a portal offers only what works.

    A button the provider cannot honour is a support ticket: read
    :attr:`cancels_at_period_end` before showing "Cancel", and
    :attr:`billing_portal` before showing "Manage payment method".
    """

    hosted_checkout: bool
    one_off_checkout: bool
    billing_portal: bool
    states_period_end: bool
    mobile_money: bool
    owns_prices: bool
    emails_receipt: bool
    #: What a price id looks like at this provider, for a settings form.
    price_id_example: str
    changes_plan_in_place: bool
    meters_usage: bool
    bills_plan_change_now: bool
    cancels_at_period_end: bool
    resumes_cancellation: bool


@dataclass(frozen=True)
class Subscription:
    """A tenant's subscription at one provider, and what may be done to it.

    ``status`` is one of ``active``, ``trialing``, ``past_due``, ``paused``,
    ``incomplete``, ``unpaid``, ``canceling`` or ``canceled``. It is kept as a
    string so a status the engine adds later reaches the caller instead of
    failing the call. ``canceling`` means set to stop renewing and still paid
    for: access continues until :attr:`current_period_end`.

    The ``can_*`` flags are the engine's answer for THIS subscription at THIS
    provider; a portal shows a button when its flag is true, rather than
    deriving it from ``status``.
    """

    provider: str
    plan_slug: str | None
    plan_name: str | None
    status: str
    renews: bool
    #: RFC 3339, or ``None`` when the provider states no period end.
    current_period_end: str | None
    can_cancel: bool
    can_resume: bool
    can_change_plan: bool
    #: Whether a plan change is charged now (prorated) rather than at renewal.
    plan_change_billed_now: bool
    billing_portal: bool


@dataclass(frozen=True)
class RenewalChange:
    """The subscription after a cancel or a resume.

    A cancel answers ``status="canceling"`` and ``renews=False``: renewals
    stop, and access is kept until :attr:`current_period_end`. A resume
    answers ``status="active"`` and ``renews=True``.
    """

    status: str
    renews: bool
    current_period_end: str | None


@dataclass(frozen=True)
class PlanChange:
    """The outcome of a plan change.

    ``effective`` is ``"immediately"`` or ``"at_renewal"``, and
    :attr:`effective_at` is when, in RFC 3339. A portal says which: a customer
    who downgraded and still sees the old plan needs to be told it changes at
    renewal.
    """

    from_plan: str | None
    to_plan: str
    effective: str
    effective_at: str | None


# ---------------------------------------------------------------------------
# Reading the engine's answers
#
# A field of the wrong type is the SDK's own error, never the KeyError or
# TypeError that indexing would raise. Unknown fields are ignored: the engine
# adds fields, and an older SDK must keep reading the ones it knows.
# ---------------------------------------------------------------------------


def _bool(doc: dict, field: str, where: str) -> bool:
    value = doc.get(field)
    if isinstance(value, bool):
        return value
    raise SawabonaError(f"{where} missing required field: a boolean {field!r}")


def _str(doc: dict, field: str, where: str) -> str:
    value = doc.get(field)
    if isinstance(value, str):
        return value
    raise SawabonaError(f"{where} missing required field: a string {field!r}")


def _check_url(base_url: str) -> str:
    """https, or plain http to this machine only.

    The API key travels in the ``Authorization`` header of every call, so the
    transport is the only thing keeping it secret. Loopback is accepted over
    http for a local engine during development, and refused when the
    environment says production or staging — the same rule the licence client
    applies, through the same check.
    """
    production = _environment_is_production()
    if isinstance(base_url, str):
        parts = urlsplit(base_url.strip())
        # Said here, in this client's terms: the shared check would talk about
        # an ``allow_insecure_http`` option this client does not have.
        if parts.scheme.lower() == "http":
            if not (parts.hostname and _is_loopback_host(parts.hostname)):
                raise ValueError(
                    f"base_url must use https, got {base_url!r}. The engine API key "
                    "travels in the Authorization header, so plain HTTP hands it to "
                    "anyone on the path. Plain http is accepted for a loopback address "
                    "only."
                )
            if production:
                raise ValueError(
                    f"base_url must use https when the environment is production or "
                    f"staging, got {base_url!r}. Plain http to a loopback address is a "
                    "development-only allowance."
                )
    return check_server_url(
        base_url, allow_insecure_http=True, is_production=production
    )


def _refusal(resp: httpx.Response) -> BillingRefusedError:
    """The engine's refusal envelope, or the status alone.

    Read with the shared envelope rule (:mod:`sawabona_sdk._envelope`): the
    sentence is ``message``, else the legacy ``error`` sentence, and the code
    is ``reason`` only. On the engine's current envelope ``error`` is a generic
    code such as ``"bad_request"``, which is neither shown nor branched on.

    A body that is not an envelope — a proxy's HTML page, an empty 502 —
    still yields a refusal that names the status, and no ``reason``: a code
    the engine did not send would be branched on.
    """
    try:
        parsed = json.loads(resp.text)
    except (ValueError, TypeError):
        parsed = None
    sentence = engine_sentence(parsed)
    reason = engine_reason(parsed)
    message = (
        sentence or f"The engine refused the billing call (HTTP {resp.status_code})"
    )
    return BillingRefusedError(message, status=resp.status_code, reason=reason)


def _required_arg(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")
    return value


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class BillingClient:
    """Server-side client for the engine's billing endpoints.

    ``api_key`` is an engine API key. It can manage the subscription of every
    tenant on the account, so it belongs on the ISV's server only — never in
    an application shipped to end users, and never in a browser.

    Every method raises :class:`BillingRefusedError` when the engine answers no,
    and :class:`SawabonaError` when no answer arrived or the answer could not
    be read. :meth:`billing_portal_url` returns ``None`` when there is no
    subscription to manage. Redirects are not followed: a response must not
    choose where the API key goes next.

    Use it as a context manager, or call :meth:`close`, to release the
    connection pool.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        # Checked BEFORE the key is stored, as the licence client does: the key
        # must not be held by a client that would send it unprotected.
        self._base_url = _check_url(base_url)
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key is required: an engine API key")
        self._http = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={
                "Authorization": f"ApiKey {api_key}",
                "Accept": "application/json",
            },
        )

    def __repr__(self) -> str:
        # Never the key: a repr ends up in logs and tracebacks.
        return f"BillingClient(base_url={self._base_url!r})"

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------------------
    # Transport
    # ---------------------------------------------------------------------

    def _send(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        body: dict | None = None,
    ) -> httpx.Response:
        try:
            return self._http.request(
                method, f"{self._base_url}{path}", params=params, json=body
            )
        except httpx.HTTPError as exc:
            raise SawabonaError(
                f"Could not reach the engine for {method} {path}: {exc}"
            ) from exc

    def _call(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        body: dict | None = None,
    ) -> dict:
        resp = self._send(method, path, params=params, body=body)
        if not resp.is_success:
            raise _refusal(resp)
        return self._document(resp, path)

    @staticmethod
    def _document(resp: httpx.Response, path: str) -> dict:
        try:
            doc: Any = resp.json()
        except ValueError as exc:
            raise SawabonaError(f"{path} answered a body that is not JSON") from exc
        if not isinstance(doc, dict):
            raise SawabonaError(f"{path} answered {type(doc).__name__}, not an object")
        return doc

    # ---------------------------------------------------------------------
    # Endpoints
    # ---------------------------------------------------------------------

    def payment_capabilities(
        self, *, provider: str, tenant: str | None = None
    ) -> PaymentCapabilities:
        """What ``provider`` can do, for this account or for one ``tenant``."""
        params = {"provider": _required_arg(provider, "provider")}
        if tenant is not None:
            params["tenant"] = _required_arg(tenant, "tenant")
        where = "payment-capabilities"
        doc = self._call("GET", "/api/v1/payment-capabilities", params=params)
        return PaymentCapabilities(
            hosted_checkout=_bool(doc, "hosted_checkout", where),
            one_off_checkout=_bool(doc, "one_off_checkout", where),
            billing_portal=_bool(doc, "billing_portal", where),
            states_period_end=_bool(doc, "states_period_end", where),
            mobile_money=_bool(doc, "mobile_money", where),
            owns_prices=_bool(doc, "owns_prices", where),
            emails_receipt=_bool(doc, "emails_receipt", where),
            price_id_example=_str(doc, "price_id_example", where),
            changes_plan_in_place=_bool(doc, "changes_plan_in_place", where),
            meters_usage=_bool(doc, "meters_usage", where),
            bills_plan_change_now=_bool(doc, "bills_plan_change_now", where),
            cancels_at_period_end=_bool(doc, "cancels_at_period_end", where),
            resumes_cancellation=_bool(doc, "resumes_cancellation", where),
        )

    def subscription(self, tenant: str, *, provider: str) -> Subscription:
        """The tenant's subscription at ``provider``."""
        params = {
            "tenant": _required_arg(tenant, "tenant"),
            "provider": _required_arg(provider, "provider"),
        }
        where = "subscription"
        doc = self._call("GET", "/api/v1/subscription", params=params)
        return Subscription(
            provider=_str(doc, "provider", where),
            plan_slug=_optional_str(doc, "plan_slug", where),
            plan_name=_optional_str(doc, "plan_name", where),
            status=_str(doc, "status", where),
            renews=_bool(doc, "renews", where),
            current_period_end=_optional_str(doc, "current_period_end", where),
            can_cancel=_bool(doc, "can_cancel", where),
            can_resume=_bool(doc, "can_resume", where),
            can_change_plan=_bool(doc, "can_change_plan", where),
            plan_change_billed_now=_bool(doc, "plan_change_billed_now", where),
            billing_portal=_bool(doc, "billing_portal", where),
        )

    def cancel_subscription(self, tenant: str, *, provider: str) -> RenewalChange:
        """Stop renewals. The customer keeps access until the paid period ends.

        Nothing is cut off now: this is "cancel at period end", which is what
        a customer clicking Cancel expects, and :meth:`resume_subscription`
        undoes it until then.
        """
        return self._renewal("/api/v1/subscription/cancel", tenant, provider)

    def resume_subscription(self, tenant: str, *, provider: str) -> RenewalChange:
        """Undo a cancellation that has not taken effect yet."""
        return self._renewal("/api/v1/subscription/resume", tenant, provider)

    def _renewal(self, path: str, tenant: str, provider: str) -> RenewalChange:
        body = {
            "tenant": _required_arg(tenant, "tenant"),
            "provider": _required_arg(provider, "provider"),
        }
        doc = self._call("POST", path, body=body)
        return RenewalChange(
            status=_str(doc, "status", path),
            renews=_bool(doc, "renews", path),
            current_period_end=_optional_str(doc, "current_period_end", path),
        )

    def change_plan(
        self,
        tenant: str,
        plan_slug: str,
        *,
        billing_interval: str,
        provider: str,
    ) -> PlanChange:
        """Move the tenant to ``plan_slug``, billed ``monthly`` or ``annual``.

        Whether it applies now or at renewal is the engine's decision, and the
        answer says which.
        """
        if billing_interval not in _BILLING_INTERVALS:
            raise ValueError(
                f"billing_interval must be one of {', '.join(_BILLING_INTERVALS)}, "
                f"got {billing_interval!r}"
            )
        body = {
            "tenant": _required_arg(tenant, "tenant"),
            "plan_slug": _required_arg(plan_slug, "plan_slug"),
            "billing_interval": billing_interval,
            "provider": _required_arg(provider, "provider"),
        }
        where = "subscription/plan"
        doc = self._call("POST", "/api/v1/subscription/plan", body=body)
        return PlanChange(
            from_plan=_optional_str(doc, "from_plan", where),
            to_plan=_str(doc, "to_plan", where),
            effective=_str(doc, "effective", where),
            effective_at=_optional_str(doc, "effective_at", where),
        )

    def billing_portal_url(
        self, tenant: str, *, return_url: str, provider: str
    ) -> str | None:
        """A one-time link to the provider's own billing portal.

        ``None`` when the tenant has no subscription to manage there — the
        engine's 404. That is an ordinary state for a portal (a customer on a
        free plan), not a failure, so it is a value rather than an exception.
        Redirect the customer to the link rather than storing it: it is a
        session the provider opened for this visit.
        """
        body = {
            "tenant": _required_arg(tenant, "tenant"),
            "return_url": _required_arg(return_url, "return_url"),
            "provider": _required_arg(provider, "provider"),
        }
        path = "/api/v1/billing-portal"
        resp = self._send("POST", path, body=body)
        if resp.status_code == 404:
            return None
        if not resp.is_success:
            raise _refusal(resp)
        return _str(self._document(resp, path), "portal_url", path)
