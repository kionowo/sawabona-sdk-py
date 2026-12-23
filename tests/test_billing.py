"""The server-side billing client: every endpoint, its refusals, its guards.

The billing client holds an engine API key, which can act on every customer of
the account, so the guards matter as much as the happy paths: no client is
built without a key, and none sends it over plain HTTP to another machine.
"""

import json

import httpx
import pytest

from sawabona_sdk import SawabonaError
from sawabona_sdk.billing import (
    BillingClient,
    BillingRefusedError,
    PaymentCapabilities,
    PlanChange,
    RenewalChange,
    Subscription,
)

BASE = "https://api.example.com"
API_KEY = "sk_live_billing_test"
TENANT = "tenant-42"
PROVIDER = "paddle"
PERIOD_END = "2027-01-13T00:00:00Z"

CAPABILITIES = {
    "hosted_checkout": True,
    "one_off_checkout": True,
    "billing_portal": True,
    "states_period_end": True,
    "mobile_money": False,
    "owns_prices": True,
    "emails_receipt": True,
    "price_id_example": "pri_01h...",
    "changes_plan_in_place": True,
    "meters_usage": False,
    "bills_plan_change_now": True,
    "cancels_at_period_end": True,
    "resumes_cancellation": True,
}

SUBSCRIPTION = {
    "provider": PROVIDER,
    "plan_slug": "pro_monthly",
    "plan_name": "Pro",
    "status": "active",
    "renews": True,
    "current_period_end": PERIOD_END,
    "can_cancel": True,
    "can_resume": False,
    "can_change_plan": True,
    "plan_change_billed_now": True,
    "billing_portal": True,
}


@pytest.fixture
def client():
    c = BillingClient(BASE, API_KEY, timeout=5)
    yield c
    c.close()


def _only_request(httpx_mock) -> httpx.Request:
    [request] = httpx_mock.get_requests()
    return request


# ---------------------------------------------------------------------------
# Every endpoint: what is sent, and what comes back
# ---------------------------------------------------------------------------


def test_payment_capabilities(client, httpx_mock):
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/api/v1/payment-capabilities?provider={PROVIDER}&tenant={TENANT}",
        # A field this SDK does not know is ignored, not an error.
        json={**CAPABILITIES, "added_later": "ignored"},
    )
    caps = client.payment_capabilities(provider=PROVIDER, tenant=TENANT)
    assert caps == PaymentCapabilities(**CAPABILITIES)
    assert _only_request(httpx_mock).headers["Authorization"] == f"ApiKey {API_KEY}"


def test_payment_capabilities_without_a_tenant_sends_none(client, httpx_mock):
    httpx_mock.add_response(
        url=f"{BASE}/api/v1/payment-capabilities?provider={PROVIDER}", json=CAPABILITIES
    )
    assert client.payment_capabilities(provider=PROVIDER).cancels_at_period_end is True
    assert "tenant" not in _only_request(httpx_mock).url.params


def test_subscription(client, httpx_mock):
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/api/v1/subscription?tenant={TENANT}&provider={PROVIDER}",
        json=SUBSCRIPTION,
    )
    sub = client.subscription(TENANT, provider=PROVIDER)
    assert sub == Subscription(**SUBSCRIPTION)
    assert _only_request(httpx_mock).headers["Authorization"] == f"ApiKey {API_KEY}"


def test_a_subscription_with_no_plan_and_no_period_end(client, httpx_mock):
    httpx_mock.add_response(
        json={
            **SUBSCRIPTION,
            "plan_slug": None,
            "plan_name": None,
            "status": "canceled",
            "renews": False,
            "current_period_end": None,
        }
    )
    sub = client.subscription(TENANT, provider=PROVIDER)
    assert (sub.plan_slug, sub.plan_name, sub.current_period_end) == (None, None, None)
    assert sub.status == "canceled"


def test_cancel_subscription(client, httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/api/v1/subscription/cancel",
        json={"status": "canceling", "renews": False, "current_period_end": PERIOD_END},
    )
    change = client.cancel_subscription(TENANT, provider=PROVIDER)
    assert change == RenewalChange("canceling", False, PERIOD_END)
    request = _only_request(httpx_mock)
    assert json.loads(request.content) == {"tenant": TENANT, "provider": PROVIDER}
    assert request.headers["Authorization"] == f"ApiKey {API_KEY}"


def test_resume_subscription(client, httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/api/v1/subscription/resume",
        json={"status": "active", "renews": True, "current_period_end": PERIOD_END},
    )
    change = client.resume_subscription(TENANT, provider=PROVIDER)
    assert change == RenewalChange("active", True, PERIOD_END)
    request = _only_request(httpx_mock)
    assert json.loads(request.content) == {"tenant": TENANT, "provider": PROVIDER}
    assert request.headers["Authorization"] == f"ApiKey {API_KEY}"


def test_change_plan(client, httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/api/v1/subscription/plan",
        json={
            "from_plan": "pro_monthly",
            "to_plan": "team_annual",
            "effective": "at_renewal",
            "effective_at": PERIOD_END,
        },
    )
    change = client.change_plan(
        TENANT, "team_annual", billing_interval="annual", provider=PROVIDER
    )
    assert change == PlanChange("pro_monthly", "team_annual", "at_renewal", PERIOD_END)
    request = _only_request(httpx_mock)
    assert json.loads(request.content) == {
        "tenant": TENANT,
        "plan_slug": "team_annual",
        "billing_interval": "annual",
        "provider": PROVIDER,
    }
    assert request.headers["Authorization"] == f"ApiKey {API_KEY}"


def test_a_billing_interval_the_engine_does_not_take_is_refused_before_a_request(
    client,
):
    with pytest.raises(ValueError, match="monthly, annual"):
        client.change_plan(TENANT, "team", billing_interval="yearly", provider=PROVIDER)


def test_billing_portal_url(client, httpx_mock):
    portal = "https://billing.example.com/session/abc"
    httpx_mock.add_response(
        method="POST", url=f"{BASE}/api/v1/billing-portal", json={"portal_url": portal}
    )
    url = client.billing_portal_url(
        TENANT, return_url="https://app.example.com/account", provider=PROVIDER
    )
    assert url == portal
    request = _only_request(httpx_mock)
    assert json.loads(request.content) == {
        "tenant": TENANT,
        "return_url": "https://app.example.com/account",
        "provider": PROVIDER,
    }
    assert request.headers["Authorization"] == f"ApiKey {API_KEY}"


def test_no_subscription_to_manage_is_none_not_an_error(client, httpx_mock):
    httpx_mock.add_response(
        status_code=404,
        json={"error": "No subscription to manage", "reason": "no_subscription"},
    )
    assert (
        client.billing_portal_url(
            TENANT, return_url="https://app.example.com", provider=PROVIDER
        )
        is None
    )


# ---------------------------------------------------------------------------
# Refusals and failures
# ---------------------------------------------------------------------------


# Both shapes the engine answers: the legacy one, where `error` is the
# sentence, and the current one, where `error` is a generic code and the
# sentence is `message`. The sentence shown is the sentence in both, never the
# code.
_LEGACY = {"error": "Nothing to resume", "reason": "not_canceling"}
_CURRENT = {
    "error": "bad_request",
    "message": "Nothing to resume",
    "status": 400,
    "reason": "not_canceling",
}


@pytest.mark.parametrize("body", [_LEGACY, _CURRENT], ids=["legacy", "current"])
@pytest.mark.parametrize("status", [400, 402, 404, 409, 501, 502, 503])
def test_a_refusal_carries_its_status_reason_and_message(client, httpx_mock, status, body):
    httpx_mock.add_response(status_code=status, json=body)
    with pytest.raises(BillingRefusedError) as err:
        client.resume_subscription(TENANT, provider=PROVIDER)
    assert err.value.status == status
    assert err.value.reason == "not_canceling"
    assert err.value.message == "Nothing to resume"
    assert str(err.value) == "Nothing to resume"
    assert isinstance(err.value, SawabonaError)


def test_an_authentication_refusal_reads_the_engines_sentence(client, httpx_mock):
    # The engine's auth layer answers {error: code, message: sentence, status}
    # and no reason: the sentence is the message, and no reason is invented.
    httpx_mock.add_response(
        status_code=401,
        json={
            "error": "unauthorized",
            "message": "Unauthorized: Invalid API key",
            "status": 401,
        },
    )
    with pytest.raises(BillingRefusedError) as err:
        client.subscription(TENANT, provider=PROVIDER)
    assert err.value.status == 401
    assert err.value.reason is None
    assert err.value.message == "Unauthorized: Invalid API key"


def test_a_refusal_outside_the_envelope_names_the_status(client, httpx_mock):
    httpx_mock.add_response(status_code=502, text="<html>Bad gateway</html>")
    with pytest.raises(BillingRefusedError) as err:
        client.subscription(TENANT, provider=PROVIDER)
    assert err.value.status == 502
    assert err.value.reason is None
    assert "HTTP 502" in err.value.message


def test_a_portal_refusal_other_than_404_is_raised(client, httpx_mock):
    httpx_mock.add_response(
        status_code=501,
        json={"error": "This provider has no billing portal", "reason": "unsupported"},
    )
    with pytest.raises(BillingRefusedError) as err:
        client.billing_portal_url(
            TENANT, return_url="https://app.example.com", provider=PROVIDER
        )
    assert (err.value.status, err.value.reason) == (501, "unsupported")


def test_a_transport_failure_is_not_a_refusal(client, httpx_mock):
    httpx_mock.add_exception(httpx.ConnectError("connection refused"))
    with pytest.raises(SawabonaError) as err:
        client.cancel_subscription(TENANT, provider=PROVIDER)
    assert not isinstance(err.value, BillingRefusedError)
    assert isinstance(err.value.__cause__, httpx.ConnectError)


def test_an_answer_of_the_wrong_shape_is_the_sdks_error(client, httpx_mock):
    httpx_mock.add_response(json={**SUBSCRIPTION, "renews": "yes"})
    with pytest.raises(SawabonaError, match="renews"):
        client.subscription(TENANT, provider=PROVIDER)


def test_a_redirect_is_not_followed(client, httpx_mock):
    # The API key is in the header: a response must not choose where it goes.
    httpx_mock.add_response(
        status_code=307, headers={"Location": "https://elsewhere.example.com/x"}
    )
    with pytest.raises(BillingRefusedError) as err:
        client.subscription(TENANT, provider=PROVIDER)
    assert err.value.status == 307
    assert len(httpx_mock.get_requests()) == 1


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["", "   ", None])
def test_an_empty_api_key_is_refused(key):
    with pytest.raises(ValueError, match="api_key"):
        BillingClient(BASE, key)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "url",
    ["http://api.example.com", "http://192.168.1.10:8080", "http://localtest.me:8080"],
)
def test_plain_http_off_this_machine_is_refused(url):
    with pytest.raises(ValueError, match="https"):
        BillingClient(url, API_KEY)


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"]
)
def test_plain_http_to_loopback_is_accepted(url, monkeypatch):
    monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
    BillingClient(url, API_KEY).close()


@pytest.mark.parametrize("env", ["production", "prod", "staging", "Production"])
def test_loopback_http_is_refused_in_production(monkeypatch, env):
    monkeypatch.setenv("SAWABONA_ENVIRONMENT", env)
    with pytest.raises(ValueError, match="development-only"):
        BillingClient("http://127.0.0.1:8080", API_KEY)


@pytest.mark.parametrize("var", ["ENVIRONMENT", "NODE_ENV"])
def test_only_sawabona_environment_says_production(monkeypatch, var):
    # ENVIRONMENT and NODE_ENV belong to the host application: they mean
    # nothing to the SDK, so loopback http stays accepted.
    monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
    monkeypatch.setenv(var, "production")
    BillingClient("http://localhost:8080", API_KEY).close()


def test_https_is_accepted_in_production(monkeypatch):
    monkeypatch.setenv("SAWABONA_ENVIRONMENT", "production")
    BillingClient(BASE, API_KEY).close()


def test_the_shared_url_checks_still_apply():
    # User information in the URL, refused by the licence client's own check.
    with pytest.raises(ValueError, match="user information"):
        BillingClient("https://user@api.example.com", API_KEY)


def test_provider_is_required_and_has_no_default(client):
    with pytest.raises(TypeError):
        client.subscription(TENANT)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="provider"):
        client.subscription(TENANT, provider="")


def test_the_key_is_not_in_the_repr(client):
    assert API_KEY not in repr(client)


def test_importing_the_package_does_not_load_the_billing_client():
    import subprocess
    import sys

    code = "import sys, sawabona_sdk; print('sawabona_sdk.billing' in sys.modules)"
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "False"
