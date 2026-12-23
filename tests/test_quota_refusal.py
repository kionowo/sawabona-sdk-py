"""A quota refusal retires a buffered event; a throttle keeps it.

The engine answers ``POST /licenses/usage`` with ``429`` and
``reason: "quota_exhausted"`` when the period's allowance cannot hold the
event. That refusal is permanent for the event: replayed later it would be
refused again, and after the reset it would be charged to the wrong period.
A ``429`` with no reason is the request throttle and is worth retrying.
"""

import json
import time

import httpx
import pytest

from sawabona_sdk._cache import CachedToken
from sawabona_sdk._client import LicenseClient
from sawabona_sdk._exceptions import SawabonaError, UsageQuotaExhaustedError

SERVER = "https://license.example.com"
KEY = "saw_test_key"
SLUG = "test-product"
USAGE_URL = f"{SERVER}/api/v1/licenses/usage"
RESETS_AT = "2026-11-01T00:00:00Z"


@pytest.fixture
def client(tmp_path):
    c = LicenseClient(
        SERVER, KEY, SLUG, cache_dir=tmp_path / "cache",
        retry_attempts=1, timeout_seconds=5,
        # An engine that does not sign: the development opt-in.
        allow_unsigned_fallback=True,
    )
    c._cache.save_token(
        KEY,
        CachedToken(token="t", features=[], expires_at="2099-01-01", cached_at=time.time()),
    )
    yield c
    c.close()


class Engine:
    """A usage endpoint with an allowance, a period reset and key dedup."""

    def __init__(self, allowance: int) -> None:
        self.allowance = allowance
        self.used = 0
        self.seen: dict[str, int] = {}
        self.keys_received: list[str] = []
        self.throttle_next = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        key, units = body["idempotency_key"], int(body["units"])
        self.keys_received.append(key)
        if self.throttle_next:
            self.throttle_next -= 1
            return httpx.Response(429, json={"error": "rate_limited", "message": "slow down", "status": 429})
        if key in self.seen:
            return httpx.Response(200, json={"status": "ok", "message": "dup"})
        if self.used + units > self.allowance:
            return httpx.Response(429, json={
                "error": "rate_limited", "message": "Usage quota exhausted",
                "status": 429, "reason": "quota_exhausted", "resets_at": RESETS_AT,
            })
        self.seen[key] = units
        self.used += units
        return httpx.Response(200, json={"status": "ok", "message": "tracked"})

    def reset_period(self, allowance: int) -> None:
        self.used = 0
        self.allowance = allowance


def _buffer_offline(client, httpx_mock, n: int) -> list[str]:
    """Track *n* events while the engine is unreachable; return their keys."""
    httpx_mock.add_exception(httpx.ConnectError("offline"), url=USAGE_URL, is_reusable=True)
    for _ in range(n):
        assert client.track_usage("api_call", 1).status == "offline"
    claimed = client._cache.claim_usage_deltas(KEY)["api_call"]
    for units, k in claimed:  # look, then put them back
        client._cache.release_delta(KEY, "api_call", units, k)
    httpx_mock.reset()
    return [k for _, k in claimed]


def test_quota_refusal_retires_buffered_events_and_new_ones_pass_after_reset(client, httpx_mock):
    keys = _buffer_offline(client, httpx_mock, 3)

    engine = Engine(allowance=0)
    httpx_mock.add_callback(engine, url=USAGE_URL, is_reusable=True)

    # Back online, allowance used up: the three buffered events are retired,
    # and the live one raises without being buffered.
    with pytest.raises(UsageQuotaExhaustedError) as err:
        client.track_usage("api_call", 1)
    assert err.value.reason == "quota_exhausted"
    assert err.value.resets_at == RESETS_AT
    assert isinstance(err.value, SawabonaError)

    dropped = client.take_dropped_usage()
    assert sorted(d.idempotency_key for d in dropped) == sorted(keys)
    assert {(d.reason, d.resets_at, d.units) for d in dropped} == {("quota_exhausted", RESETS_AT, 1)}
    assert client.take_dropped_usage() == []  # each is handed over once
    assert client._cache.take_usage_deltas(KEY) == {}

    # The period resets: new usage is accepted, and nothing retired is resent.
    engine.reset_period(allowance=10)
    sent_before = len(engine.keys_received)
    assert client.track_usage("api_call", 1).status == "ok"
    new = engine.keys_received[sent_before:]
    assert len(new) == 1 and new[0] not in keys
    assert engine.used == 1


def test_a_throttle_without_reason_keeps_the_event_under_its_key(client, httpx_mock):
    [key] = _buffer_offline(client, httpx_mock, 1)

    engine = Engine(allowance=10)
    engine.throttle_next = 1
    httpx_mock.add_callback(engine, url=USAGE_URL, is_reusable=True)

    client._replay_offline_usage({"Authorization": "Bearer t"})
    assert client.take_dropped_usage() == []
    assert client._cache.claim_usage_deltas(KEY) == {"api_call": [(1, key)]}
    client._cache.release_delta(KEY, "api_call", 1, key)

    client._replay_offline_usage({"Authorization": "Bearer t"})
    assert engine.keys_received == [key, key]
    assert engine.used == 1
    assert client._cache.take_usage_deltas(KEY) == {}


def test_a_live_throttle_is_not_a_quota_refusal(client, httpx_mock):
    httpx_mock.add_response(url=USAGE_URL, status_code=429, json={"error": "rate_limited"})
    with pytest.raises(SawabonaError) as err:
        client.track_usage("api_call", 1)
    assert not isinstance(err.value, UsageQuotaExhaustedError)
