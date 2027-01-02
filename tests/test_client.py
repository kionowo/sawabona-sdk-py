"""Tests for the license client."""

import base64
import json
import platform
import time

import httpx
import pytest

from sawabona_sdk._cache import CachedToken, TokenCache
from sawabona_sdk._client import LicenseClient, LicenseClientBuilder, _decode_jwt_payload
from sawabona_sdk._crypto import sha256_hex
from sawabona_sdk._entitlement import license_key_digest
from sawabona_sdk._exceptions import LicenseInvalidError, SawabonaError
from tests.dev import dev_builder, dev_client

# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

SERVER = "https://license.example.com"
KEY = "saw_test_key"
SLUG = "test-product"

CHALLENGE_RESPONSE = {
    "challenge_id": "ch-001",
    "seed": 42,
    "ops": [{"op_type": "translate", "params": {"x": 10}}],
    "expires_at": "2099-01-01T00:00:00Z",
}


def _make_jwt(claims: dict) -> str:
    """Build a minimal unsigned JWT (header.payload.signature) for testing."""
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(b"fake-sig").rstrip(b"=").decode()
    return f"{header}.{payload}.{sig}"


# JWT with plan, plan_name, and features embedded in claims
_JWT_CLAIMS = {
    "sub": KEY,
    "plan": "pro",
    "plan_name": "Pro Plan",
    "features": ["pro", "export"],
    "exp": 4102444800,
}
_TEST_JWT = _make_jwt(_JWT_CLAIMS)

VALIDATION_RESPONSE = {
    "token": _TEST_JWT,
    # Body values intentionally DIFFERENT from JWT claims to prove
    # the client trusts the JWT, not the body.
    "features": ["body-only-feature"],
    "expires_at": "2099-01-01T00:00:00Z",
    "device_count": 1,
    "device_limit": 5,
    "plan": "body-tier",
    "plan_name": "Body Plan",
}


@pytest.fixture
def cache_dir(tmp_path):
    return tmp_path / "cache"


@pytest.fixture
def client(cache_dir):
    c = dev_client(
        SERVER, KEY, SLUG,
        cache_dir=cache_dir,
        retry_attempts=1,
        timeout_seconds=5,
    )
    yield c
    c.close()


# --------------------------------------------------------------------------
# Builder tests
# --------------------------------------------------------------------------

class TestLicenseClientBuilder:
    def test_build_with_defaults(self):
        client = dev_builder(SERVER, KEY, SLUG).build()
        client.close()

    def test_fluent_api(self, cache_dir):
        client = (
            dev_builder(SERVER, KEY, SLUG)
            .cache_dir(str(cache_dir))
            .offline_grace_hours(24)
            .retry_attempts(5)
            .timeout_seconds(15)
            .build()
        )
        client.close()

    def test_builder_returns_self(self):
        b = dev_builder(SERVER, KEY, SLUG)
        assert b.cache_dir("/tmp") is b
        assert b.offline_grace_hours(1) is b
        assert b.retry_attempts(1) is b
        assert b.timeout_seconds(1) is b
        with pytest.warns(DeprecationWarning):
            assert b.tenant_id("t") is b
        with pytest.warns(DeprecationWarning):
            assert b.telemetry(False) is b


# --------------------------------------------------------------------------
# Context manager
# --------------------------------------------------------------------------

class TestContextManager:
    def test_with_statement(self, cache_dir):
        with dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir) as c:
            assert c is not None


# --------------------------------------------------------------------------
# Validation (online)
# --------------------------------------------------------------------------

class TestValidateOnline:
    def test_successful_validation(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        result = client.validate()
        assert result.is_valid()
        assert result.token == _TEST_JWT
        # Features and plan come from JWT claims, NOT the unsigned body
        assert result.features == ["pro", "export"]
        assert result.plan == "pro"
        assert result.plan_name == "Pro Plan"
        assert result.source == "online"
        assert result.device_count == 1
        assert result.device_limit == 5

    def test_challenge_failure_raises(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            status_code=500,
        )

        with pytest.raises(RuntimeError):
            client.validate()

    def test_validation_401_raises_license_invalid(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=401,
            text="invalid key",
        )

        with pytest.raises(RuntimeError):
            client.validate()

    def test_validation_500_raises_sawabona_error(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=500,
            text="server error",
        )

        with pytest.raises(RuntimeError):
            client.validate()


# --------------------------------------------------------------------------
# Validation (cached)
# --------------------------------------------------------------------------

class TestValidateCached:
    def test_always_online_when_server_reachable(self, client, httpx_mock):
        """Even with a warm cache, validate() must contact the server."""
        # Pre-populate cache
        client._cache.save_token(
            KEY,
            CachedToken(
                token="cached-token",
                features=["cached-feat"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )

        # Mock server — validate must go online despite cache hit
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        result = client.validate()
        assert result.source == "online"

    def test_revoked_license_does_not_cache_fallback(self, cache_dir, httpx_mock):
        """Server authoritatively rejects (401) — cache must NOT mask it.

        Regression: previously, a cached token plus a 401 from the server
        would still return ValidationResult(source='cache_fallback'),
        keeping revoked licenses operational. The fix is to surface
        LicenseInvalidError immediately and invalidate the cache.
        """
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=2,
            offline_grace_hours=72,
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="stale-but-cached-token",
                features=["should-not-be-honored"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )

        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=401,
            text="revoked",
        )

        with pytest.raises(LicenseInvalidError):
            c.validate()

        # Cache must have been invalidated, so any later load returns None.
        assert c._cache.load_token(KEY, 72) is None
        c.close()

    def test_cache_fallback_when_server_down(self, cache_dir, httpx_mock):
        """When server is unreachable, an unsigned cache is served ONLY via the
        distinct dev-only allow_insecure_offline_cache option (non-production).

        The online rollout flag (allow_unsigned_fallback) does NOT enable this —
        see test_rollout_flag_does_not_authorize_offline_cache."""
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
            allow_insecure_offline_cache=True,
        )
        # Populate cache
        c._cache.save_token(
            KEY,
            CachedToken(
                token="a.e30.c",  # a readable payload with no exp: datable
                features=["fb"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )

        # Mock server as unreachable
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
        )

        result = c.validate()
        assert result.source == "cache_fallback"
        assert result.token == "a.e30.c"
        c.close()

    def test_insecure_cache_refuses_an_undecodable_token(self, cache_dir, httpx_mock):
        """Even with the dev-only opt-in, a cached token whose payload cannot be
        read cannot be dated, so it is not served (as in Go, C, C#, TS)."""
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
            allow_insecure_offline_cache=True,
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="fallback-token",
                features=["fb"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
        )

        with pytest.raises(Exception):
            c.validate()
        assert not c.has_feature("fb")
        assert c._cache.load_token(KEY, 72) is None
        c.close()

    def test_unsigned_cache_refused_offline_without_trust_anchor(self, cache_dir, httpx_mock):
        """With NO pinned key and no explicit opt-in, an unsigned cached
        token must NOT be served offline — it's forgeable. validate() fails
        instead of serving a fabricated entitlement."""
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="forged-token",
                features=["admin"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
        )
        with pytest.raises(RuntimeError):
            c.validate()
        c.close()

    def test_rollout_flag_does_not_authorize_offline_cache(self, cache_dir, httpx_mock):
        """allow_unsigned_fallback is an ONLINE rollout flag — it must NOT
        cause an unsigned OFFLINE cache to be served. With the server down and an
        unsigned cached token, validate() is rejected even with the flag set."""
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
            allow_unsigned_fallback=True,  # ONLINE rollout only
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="forged-token",
                features=["admin"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
        )
        with pytest.raises(RuntimeError):
            c.validate()
        c.close()

    def test_insecure_offline_cache_refused_in_production(self, monkeypatch):
        """The dev-only insecure offline cache is refused in production,
        even with a trust anchor."""
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", "production")
        with pytest.raises(ValueError, match="development-only"):
            LicenseClient(
                SERVER, KEY, SLUG,
                trusted_keys={"ed25519-catalog-1": _KAT_PUBKEY},
                allow_insecure_offline_cache=True,
            )

    def test_require_signed_without_key_raises(self):
        """A client with no trust anchor is refused."""
        with pytest.raises(ValueError, match="no trust anchor"):
            LicenseClient(SERVER, KEY, SLUG, require_signed=True)

    def test_require_signed_allows_explicit_unsigned(self):
        """Online-TLS-only is still possible via the explicit opt-in."""
        c = dev_client(
            SERVER, KEY, SLUG, require_signed=True, allow_unsigned_fallback=True
        )
        c.close()

    def test_require_signed_false_no_longer_weakens(self):
        with (
            pytest.warns(DeprecationWarning, match="require_signed"),
            pytest.raises(ValueError, match="no trust anchor"),
        ):
            LicenseClient(SERVER, KEY, SLUG, require_signed=False)

    def test_expired_cached_token_not_served_offline(self, cache_dir, httpx_mock):
        """A cached token past its JWT ``exp`` must not be served during grace."""
        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
        )
        expired_jwt = _make_jwt({"sub": KEY, "features": ["fb"], "exp": 1})  # 1970
        c._cache.save_token(
            KEY,
            CachedToken(
                token=expired_jwt,
                features=["fb"],
                expires_at="1970-01-01",
                cached_at=time.time(),  # fresh by age, but JWT exp is past
            ),
        )
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
        )
        with pytest.raises(RuntimeError):
            c.validate()
        c.close()


# --------------------------------------------------------------------------
# Feature gating
# --------------------------------------------------------------------------

class TestFeatureGating:
    def test_has_feature_after_validate(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        client.validate()
        assert client.has_feature("pro")
        assert client.has_feature("export")
        assert not client.has_feature("nonexistent")

    def test_features_returns_copy(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        client.validate()
        feats = client.features()
        feats.clear()
        # Features come from JWT claims
        assert client.features() == ["pro", "export"]

    def test_no_features_before_validate(self, client):
        assert client.features() == []
        assert not client.has_feature("anything")


# --------------------------------------------------------------------------
# Usage tracking
# --------------------------------------------------------------------------

class TestUsageTracking:
    def test_successful_tracking(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage",
            json={"status": "ok", "message": "tracked", "current_usage": 10, "usage_limit": 100},
        )

        result = client.track_usage("api_call", quantity=1)
        assert result.status == "ok"
        assert result.current_usage == 10

    def test_offline_fallback_on_server_error(self, client, httpx_mock):
        # Save a token first so offline delta storage works
        client._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )

        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage",
            status_code=500,
        )

        # 500 raises SawabonaError which is NOT caught by offline fallback
        with pytest.raises(SawabonaError):
            client.track_usage("api_call", quantity=3)

    def test_401_raises_instead_of_offline(self, client, httpx_mock):
        """HTTP 401 must surface to callers, not silently become offline."""
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage",
            status_code=401,
            text="unauthorized",
        )

        with pytest.raises(SawabonaError, match="authorization failed"):
            client.track_usage("api_call")

    def test_403_raises_instead_of_offline(self, client, httpx_mock):
        """HTTP 403 must surface to callers, not silently become offline."""
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage",
            status_code=403,
            text="forbidden",
        )

        with pytest.raises(SawabonaError, match="authorization failed"):
            client.track_usage("api_call")

    def test_transport_error_falls_back_offline(self, client, httpx_mock):
        """Transport-level failures (connection refused, DNS, timeout) use offline fallback."""
        client._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )

        httpx_mock.add_exception(
            httpx.ConnectError("connection refused"),
            url=f"{SERVER}/api/v1/licenses/usage",
        )

        result = client.track_usage("api_call", quantity=3)
        assert result.status == "offline"

    def test_offline_usage_replayed_and_cleared_on_reconnect(self, client, httpx_mock):
        """Buffered offline deltas are flushed to the server then cleared."""
        client._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        # Simulate usage accumulated while offline.
        client._cache.update_usage_delta(KEY, "api_call", 4)
        client._cache.update_usage_delta(KEY, "export", 2)

        # One response per replayed event + one for the live call = 3.
        for _ in range(3):
            httpx_mock.add_response(
                url=f"{SERVER}/api/v1/licenses/usage",
                json={"status": "ok", "message": "tracked"},
            )

        result = client.track_usage("api_call", quantity=1)
        assert result.status == "ok"

        # Buffer cleared after replay.
        assert client._cache.take_usage_deltas(KEY) == {}
        # Three usage POSTs were made (2 replay + 1 live).
        usage_reqs = [
            r for r in httpx_mock.get_requests()
            if r.url.path.endswith("/licenses/usage")
        ]
        assert len(usage_reqs) == 3

    def test_live_track_sends_idempotency_key(self, client, httpx_mock):
        """Every live usage POST carries a top-level ``idempotency_key`` so a
        lost live response can dedup on the eventual replay."""
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage",
            json={"status": "ok", "message": "tracked"},
        )
        client.track_usage("api_call", quantity=1)
        req = next(
            r for r in httpx_mock.get_requests()
            if r.url.path.endswith("/licenses/usage")
        )
        body = json.loads(req.content)
        assert isinstance(body.get("idempotency_key"), str) and body["idempotency_key"]

    def test_lost_live_response_rebuffers_same_key(self, client, httpx_mock):
        """A transport error on the live POST buffers the delta under the SAME
        key the live POST used, so a later replay dedups instead of re-billing."""
        client._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        httpx_mock.add_exception(
            httpx.ConnectError("response dropped"),
            url=f"{SERVER}/api/v1/licenses/usage",
        )
        result = client.track_usage("api_call", quantity=2)
        assert result.status == "offline"

        live_req = next(
            r for r in httpx_mock.get_requests()
            if r.url.path.endswith("/licenses/usage")
        )
        live_key = json.loads(live_req.content)["idempotency_key"]
        assert client._cache.take_usage_deltas(KEY)["api_call"] == [(2, live_key)]

    def test_replay_commit_then_dropped_response_bills_exactly_once(
        self, client, httpx_mock
    ):
        """Fault injection: the server COMMITS the usage but DROPS the response
        on the first replay attempt, then succeeds on retry. The SDK must resend
        the SAME idempotency key so the server records the delta EXACTLY once.

        The stateful callback below models the server-side dedup contract
        (``UNIQUE(license_id, idempotency_key)``): a key seen for the first time
        increments; a repeated key does not.
        """
        client._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        # One buffered offline delta to replay.
        client._cache.update_usage_delta(KEY, "api_call", 5)

        server = {"recorded": {}, "total": 0, "attempts": 0, "drop_next": True}

        def usage_endpoint(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            key = body.get("idempotency_key")
            units = int(body["units"])
            server["attempts"] += 1
            # Dedup: only a key seen for the first time increments (mirrors the
            # server's UNIQUE(license_id, idempotency_key) semantics).
            if key not in server["recorded"]:
                server["recorded"][key] = units
                server["total"] += units
            # COMMIT then DROP the response on the first attempt: the row is
            # already recorded above, but the client never sees the reply.
            if server["drop_next"]:
                server["drop_next"] = False
                raise httpx.ConnectError("response dropped after commit")
            return httpx.Response(200, json={"status": "ok", "message": "tracked"})

        httpx_mock.add_callback(usage_endpoint, is_reusable=True)

        headers = {"Authorization": "Bearer t"}
        # Attempt 1: server records 5, then drops the response → SDK re-buffers
        # under the SAME key.
        client._replay_offline_usage(headers)
        # Attempt 2: SDK resends the SAME key → server dedups (no increment).
        client._replay_offline_usage(headers)

        assert server["attempts"] == 2
        # Recorded EXACTLY once despite the retry.
        assert server["total"] == 5
        assert len(server["recorded"]) == 1
        # Both POSTs carried the identical idempotency key.
        usage_reqs = [
            r for r in httpx_mock.get_requests()
            if r.url.path.endswith("/licenses/usage")
        ]
        assert len(usage_reqs) == 2
        keys = {json.loads(r.content)["idempotency_key"] for r in usage_reqs}
        assert len(keys) == 1
        # Buffer fully drained after the successful retry.
        assert client._cache.take_usage_deltas(KEY) == {}


    def test_a_lost_replay_interleaved_with_new_usage_charges_each_key_once(
        self, client, httpx_mock
    ):
        """Ported from sawabona-sdk-ts/test/concurrent_replay.test.ts.

        The server commits key A and drops the answer while new usage of the
        same event (key B) arrives. On the next flush A dedupes and B commits
        once: never one POST of 8 units, never a double charge.
        """
        client._cache.save_token(
            KEY,
            CachedToken(token="t", features=[], expires_at="2099-01-01", cached_at=time.time()),
        )
        client._cache.update_usage_delta(KEY, "api", 5, idem_key="A")

        recorded: dict = {}
        commits: list = []
        bodies: list = []
        injected = {"b": False}

        def usage_endpoint(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            bodies.append(body)
            key, units = body["idempotency_key"], int(body["units"])
            if key in recorded:
                return httpx.Response(200, json={"status": "ok", "message": "duplicate"})
            recorded[key] = units
            commits.append((key, units))
            if key == "A" and not injected["b"]:
                injected["b"] = True
                client._cache.update_usage_delta(KEY, "api", 3, idem_key="B")
                raise httpx.ConnectError("response dropped after commit")
            return httpx.Response(200, json={"status": "ok", "message": "tracked"})

        httpx_mock.add_callback(usage_endpoint, is_reusable=True)

        client.track_usage("live", 1)  # replays A: commits, B arrives, answer lost
        client.track_usage("live", 1)  # replays B (commits) and A (dedupes)

        assert [b for b in bodies if int(b["units"]) == 8] == []
        assert [c for c in commits if c[0] == "A"] == [("A", 5)]
        assert [c for c in commits if c[0] == "B"] == [("B", 3)]
        assert client._cache.take_usage_deltas(KEY) == {}


# --------------------------------------------------------------------------
# Quota checking
# --------------------------------------------------------------------------

class TestCheckQuota:
    """The allowance comes from the signed entitlement, never from the cache.

    The cache file is sealed with a key derived from this machine, so the person
    being limited can recompute it — the `quota` field it carries is theirs to
    edit. These tests pin the decision to `entitlements.limits`, which is inside
    the Ed25519-signed payload.
    """

    def _client_with(self, cache_dir, limits, *, quota_in_cache=None, **envelope_kwargs):
        envelope, pub_b64 = _ephemeral_signed_envelope(
            "tenant-q", limits=limits, **envelope_kwargs
        )
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub_b64},
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=[], expires_at="2099-01-01",
                cached_at=time.time(), quota=quota_in_cache,
                signed_entitlement=envelope, license_id=LICENSE_ID,
            ),
        )
        return c

    def test_no_cache_returns_false(self, client):
        assert not client.check_quota("api_call")

    def test_within_a_signed_limit(self, cache_dir):
        c = self._client_with(cache_dir, {"api_calls_month": 100})
        assert c.check_quota("api_call", quantity=50)
        c.close()

    def test_beyond_a_signed_limit(self, cache_dir):
        c = self._client_with(cache_dir, {"api_calls_month": 10})
        c._cache.update_usage_delta(KEY, "api_call", 8, idem_key="A")
        assert not c.check_quota("api_call", quantity=5)
        c.close()

    def test_every_bucket_counts(self, cache_dir):
        c = self._client_with(cache_dir, {"api_calls_month": 10})
        c._cache.update_usage_delta(KEY, "api_call", 4, idem_key="A")
        c._cache.update_usage_delta(KEY, "api_call", 5, idem_key="B")
        assert c.check_quota("api_call", quantity=1)
        assert not c.check_quota("api_call", quantity=2)
        c.close()

    def test_usage_under_an_alias_counts_against_the_shared_limit(self, cache_dir):
        """``api_call`` and ``api_calls`` are one signed allowance. Usage
        buffered under one spelling used to be invisible to a check made with
        the other, so the limit could be passed by alternating them."""
        c = self._client_with(cache_dir, {"api_calls_month": 10})
        c._cache.update_usage_delta(KEY, "api_call", 4, idem_key="A")
        c._cache.update_usage_delta(KEY, "api_calls", 5, idem_key="B")
        for spelling in ("api_call", "api_calls"):
            assert c.check_quota(spelling, quantity=1), spelling
            assert not c.check_quota(spelling, quantity=2), spelling
        # The buckets keep their spelling: the replay sends each as recorded.
        entry = c._cache.load_token(KEY, 72)
        by_event = {k: sorted(int(b["units"]) for b in v) for k, v in entry.usage_deltas.items()}
        assert by_event == {"api_call": [4], "api_calls": [5]}
        c.close()

    def test_signed_as_unlimited(self, cache_dir):
        c = self._client_with(cache_dir, {"api_calls_month": None})
        assert c.check_quota("api_call", quantity=10**9)
        c.close()

    def test_raising_the_cached_quota_changes_nothing(self, cache_dir):
        """The envelope stays valid and only the cache's own number is edited."""
        c = self._client_with(cache_dir, {"api_calls_month": 10}, quota_in_cache=10)
        c._cache.update_usage_delta(KEY, "api_call", 9, idem_key="A")
        assert not c.check_quota("api_call", quantity=5)

        entry = c._cache.load_token(KEY, 72)
        entry.quota = 10**9  # what a local attacker can do, and re-seal
        c._cache.save_token(KEY, entry)

        assert not c.check_quota("api_call", quantity=5), (
            "the cached quota decided the answer — it is not signed"
        )
        c.close()

    def test_no_signed_limit_fails_closed(self, cache_dir):
        """A cached quota with nothing signed behind it grants nothing."""
        c = self._client_with(cache_dir, None, quota_in_cache=10**6)
        assert not c.check_quota("api_call")
        c.close()

    def test_an_event_with_no_signed_limit_fails_closed(self, cache_dir):
        c = self._client_with(cache_dir, {"api_calls_month": 100})
        assert not c.check_quota("exports")
        c.close()


# --------------------------------------------------------------------------
# A valid signature is not an answer to "is this MY entitlement"
# --------------------------------------------------------------------------


class TestEntitlementIsBoundToThisClient:
    """An envelope from another licence, product, machine or exchange verifies
    perfectly — the signature is genuine. What must refuse it is the identity
    comparison."""

    def _serve(self, cache_dir, httpx_mock, envelope, pub_b64):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        return dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub_b64},
        )

    def test_another_products_entitlement_is_refused(self, cache_dir, httpx_mock):
        envelope, pub = _ephemeral_signed_envelope("t", product_slug="someone-else")
        c = self._serve(cache_dir, httpx_mock, envelope, pub)
        with pytest.raises(LicenseInvalidError, match="another product"):
            c.validate()
        c.close()

    def test_an_entitlement_for_another_machine_is_refused(self, cache_dir, httpx_mock):
        envelope, pub = _ephemeral_signed_envelope("t", device_hash="somebody-elses-machine")
        c = self._serve(cache_dir, httpx_mock, envelope, pub)
        with pytest.raises(LicenseInvalidError, match="different device"):
            c.validate()
        c.close()

    def test_an_entitlement_bound_to_no_machine_is_refused(self, cache_dir, httpx_mock):
        envelope, pub = _ephemeral_signed_envelope("t", device_hash=None)
        c = self._serve(cache_dir, httpx_mock, envelope, pub)
        with pytest.raises(LicenseInvalidError, match="not bound to a device"):
            c.validate()
        c.close()

    def test_an_entitlement_from_an_earlier_exchange_is_refused(self, cache_dir, httpx_mock):
        """Replay: validly signed, for this licence and machine, but answering
        a challenge that is over."""
        envelope, pub = _ephemeral_signed_envelope("t", challenge_nonce="ch-000-old")
        c = self._serve(cache_dir, httpx_mock, envelope, pub)
        with pytest.raises(LicenseInvalidError, match="different challenge"):
            c.validate()
        c.close()

    def test_a_cached_entitlement_from_another_licence_is_refused(self, cache_dir):
        """Offline: an envelope lifted from another licence's cache file."""
        envelope, pub = _ephemeral_signed_envelope(
            "t", license_id="99999999-9999-9999-9999-999999999999"
        )
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )
        c._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=["pro"], expires_at="2099-01-01",
                cached_at=time.time(), signed_entitlement=envelope,
                license_id=LICENSE_ID,  # the licence this entry was written for
            ),
        )
        with pytest.raises(LicenseInvalidError):
            c._verify_signed(envelope, expect_license_id=LICENSE_ID)
        # And it is not served as an offline fallback either.
        assert not c.check_quota("api_call")
        c.close()


# --------------------------------------------------------------------------
# Cache invalidation
# --------------------------------------------------------------------------

class TestTamperedCacheForcesOnline:
    """When cache integrity check fails, client must go online."""

    def test_tampered_cache_triggers_online_validation(self, cache_dir, httpx_mock):
        import json as _json

        c = dev_client(
            SERVER, KEY, SLUG,
            cache_dir=cache_dir,
            retry_attempts=1,
        )

        # Save a valid cache entry, then tamper it
        c._cache.save_token(
            KEY,
            CachedToken(
                token="cached-token",
                features=["cached-feat"],
                expires_at="2099-01-01",
                cached_at=time.time(),
            ),
        )
        # Tamper the file
        path = c._cache._cache_file(KEY)
        sealed = _json.loads(path.read_text(encoding="utf-8"))
        inner = _json.loads(sealed["data"])
        inner["features"] = ["admin", "enterprise"]
        sealed["data"] = _json.dumps(inner, separators=(",", ":"), sort_keys=True)
        path.write_text(_json.dumps(sealed), encoding="utf-8")

        # Now validate — should fall through to online
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        result = c.validate()
        assert result.source == "online"
        assert result.features == ["pro", "export"]
        c.close()


class TestInvalidateCache:
    def test_invalidate_clears_state(self, client, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json=VALIDATION_RESPONSE,
        )

        client.validate()
        assert client.has_feature("pro")

        client.invalidate_cache()
        assert client.features() == []


# --------------------------------------------------------------------------
# A refusal drops the licence from memory, whatever the disk does.
#
# Every refusal used to remove the cache files FIRST and clear the in-memory
# licence after. A rejected cached entitlement did not clear it at all, so a
# client that had validated once kept answering ``has_feature()`` with yes
# after its cache had been refused. And a removal failure vanished: the cache
# swallowed it, so nobody learned the refused licence was still on disk.
# --------------------------------------------------------------------------


class TestRefusalDropsTheLicence:
    @staticmethod
    def _publisher():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        sk = Ed25519PrivateKey.generate()
        now = int(time.time())

        def envelope(valid_from, valid_until):
            return _ephemeral_signed_envelope(
                "tenant-abc", signing_key=sk, valid_from=valid_from,
                valid_until=valid_until, limits={"api_calls_month": None},
            )

        valid, pub = envelope(now - 60, now + 3600)
        expired, _ = envelope(now - 7200, now - 3600)
        return valid, expired, pub

    @staticmethod
    def _online(httpx_mock, envelope):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )

    @staticmethod
    def _unreachable(httpx_mock):
        httpx_mock.add_exception(httpx.ConnectError("connection refused"))

    @staticmethod
    def _denied(httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=403,
            json={"error": "license_revoked", "message": "Licence revoked",
                  "reason": "license_revoked"},
        )

    @staticmethod
    def _cache_envelope(client, envelope):
        client._cache.save_token(
            KEY,
            CachedToken(
                token=_TEST_JWT, features=["pro"], expires_at="2099-01-01",
                cached_at=time.time(), signed_entitlement=envelope,
                license_id=LICENSE_ID,
            ),
        )

    def test_an_expired_signed_fallback_drops_what_a_validation_granted(
        self, cache_dir, httpx_mock
    ):
        valid, expired, pub = self._publisher()
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )
        self._online(httpx_mock, valid)
        assert c.validate().source == "online"
        assert c.has_feature("pro")

        # Offline, and the cached entitlement has expired since.
        self._cache_envelope(c, expired)
        self._unreachable(httpx_mock)
        with pytest.raises(RuntimeError, match="License validation failed"):
            c.validate()
        assert not c.has_feature("pro"), "a refused cache left its features granted"
        assert c.features() == []
        assert not c._cache._cache_file(KEY).exists()

        # A valid entry appearing afterwards — another process, a restored
        # backup — does not bring the licence back to THIS client offline.
        self._cache_envelope(c, valid)
        self._unreachable(httpx_mock)
        with pytest.raises(RuntimeError, match="License validation failed"):
            c.validate()
        assert not c.has_feature("pro")
        assert not c.check_quota("api_call")

        # Only the server lifts the refusal; after that the cache serves again.
        self._online(httpx_mock, valid)
        assert c.validate().source == "online"
        self._unreachable(httpx_mock)
        assert c.validate().source == "cache_fallback"
        assert c.has_feature("pro")
        assert c.check_quota("api_call")
        c.close()

    def test_a_cache_that_cannot_be_removed_still_loses_the_licence(
        self, cache_dir, httpx_mock
    ):
        valid, _, pub = self._publisher()
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )
        self._online(httpx_mock, valid)
        c.validate()
        assert c.has_feature("pro")

        # A non-empty directory where the usage spool belongs: unlink refuses
        # it, which is a real removal failure, not a simulated one.
        blocker = c._cache._spool_file(KEY)
        blocker.mkdir()
        (blocker / "keep").write_text("x")

        # invalidate_cache(): raises the removal failure, licence gone anyway,
        # and the token file beside it was still removed.
        with pytest.raises(OSError):
            c.invalidate_cache()
        assert not c.has_feature("pro")
        assert c.features() == []
        assert not c._cache._cache_file(KEY).exists()

        # An online validation brings it back...
        self._online(httpx_mock, valid)
        c.validate()
        assert c.has_feature("pro")

        # ...and a server denial with the same failing cleanup raises the
        # DENIAL, carrying the cleanup failure beside it.
        self._denied(httpx_mock)
        with pytest.raises(LicenseInvalidError) as info:
            c.validate()
        assert info.value.reason == "license_revoked"
        assert isinstance(info.value.cache_cleanup_error, OSError)
        assert not c.has_feature("pro")
        assert not c.check_quota("api_call")
        c.close()

    def test_a_cached_token_that_cannot_be_removed_is_not_served(
        self, cache_dir, httpx_mock
    ):
        """The token file itself survives the refusal: this client must not
        serve it, and the refusal says the cleanup failed."""
        valid, expired, pub = self._publisher()
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )
        self._online(httpx_mock, valid)
        c.validate()
        self._cache_envelope(c, expired)
        blocker = c._cache._spool_file(KEY)
        blocker.mkdir()
        (blocker / "keep").write_text("x")

        self._unreachable(httpx_mock)
        with pytest.raises(SawabonaError) as info:
            c.validate()
        assert isinstance(info.value.cache_cleanup_error, OSError)
        assert not c.has_feature("pro")
        c.close()


# --------------------------------------------------------------------------
# An outage with nothing to fall back on ends the licence in memory too.
#
# A validation that failed because the server was unreachable AND no cache
# could be served raised — and left has_feature() answering with what the
# previous success had granted, and the old token in use for usage calls.
# Three ways to have nothing to serve: the entry is gone, it cannot be read,
# or it is older than offline_grace_hours. None of them is a refusal, so usage
# buffered on disk survives for the next replay.
# --------------------------------------------------------------------------

_Refusal = TestRefusalDropsTheLicence


def _usage_requests(httpx_mock):
    return [
        r for r in httpx_mock.get_requests()
        if r.url.path.endswith("/licenses/usage")
    ]


def _spooled_units(client, event_type):
    doc = client._cache._read_entry_locked(client._cache._spool_file(KEY)) or {}
    total = 0
    for section in ("usage_deltas", "in_flight"):
        for bucket in (doc.get(section) or {}).get(event_type, []):
            total += int(bucket["units"])
    return total


def _usage_ok(httpx_mock, times):
    for _ in range(times):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/usage", json={"status": "ok"}
        )


class TestOutageWithNoCacheDropsTheLicence:
    @staticmethod
    def _client(cache_dir, pub, grace_hours=1):
        return dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            offline_grace_hours=grace_hours,
            trusted_keys={"ed25519-test-1": pub},
        )

    @pytest.mark.parametrize("state", ["missing", "unreadable", "over_age"])
    def test_features_and_token_are_dropped_and_usage_survives(
        self, state, cache_dir, httpx_mock
    ):
        valid, _, pub = _Refusal._publisher()
        c = self._client(cache_dir, pub)
        _Refusal._online(httpx_mock, valid)
        assert c.validate().source == "online"
        assert c.has_feature("pro")

        # Usage recorded during the outage must survive the failed validation.
        _Refusal._unreachable(httpx_mock)
        assert c.track_usage("api_call", 3).status == "offline"

        entry = c._cache._cache_file(KEY)
        if state == "over_age":
            c._cache.save_token(
                KEY,
                CachedToken(
                    token=_TEST_JWT, features=["pro"], expires_at="2099-01-01",
                    cached_at=time.time() - 2 * 3600,  # older than the grace
                    signed_entitlement=valid, license_id=LICENSE_ID,
                ),
            )
        else:
            entry.unlink()
            if state == "unreadable":
                # A directory where the entry belongs: reading it fails for
                # root as for anyone, which a chmod would not guarantee.
                entry.mkdir()

        _Refusal._unreachable(httpx_mock)
        with pytest.raises(SawabonaError, match="License validation failed"):
            c.validate()
        assert not c.has_feature("pro"), f"cache {state}: features stayed granted"
        assert c.features() == []
        assert c._token is None, f"cache {state}: the stale bearer was kept"
        # Not a refusal: the cache is still readable once it is usable again.
        assert c._cache_rejected is False

        # The server is back but this client has not revalidated: usage is
        # kept locally, never sent without a token.
        before = len(_usage_requests(httpx_mock))
        assert c.track_usage("api_call", 2).status == "offline"
        assert len(_usage_requests(httpx_mock)) == before, "usage sent with no token"
        assert _spooled_units(c, "api_call") == 5, "an outage lost buffered usage"

        # Recovery: the server answers, the licence and the usage come back.
        if state == "unreadable":
            entry.rmdir()
        _Refusal._online(httpx_mock, valid)
        assert c.validate().source == "online"
        assert c.has_feature("pro")

        _usage_ok(httpx_mock, 3)  # two buffered events replayed + the live one
        before = len(_usage_requests(httpx_mock))
        assert c.track_usage("api_call", 1).status == "ok"
        sent = _usage_requests(httpx_mock)[before:]
        assert sorted(json.loads(r.content)["units"] for r in sent) == [1, 2, 3]
        assert all(
            r.headers.get("Authorization", "").startswith("Bearer ") for r in sent
        ), "a usage request carried no token"
        assert _spooled_units(c, "api_call") == 0
        c.close()

    def test_a_cache_fallback_that_restores_the_token_sends_usage_again(
        self, cache_dir, httpx_mock
    ):
        valid, _, pub = _Refusal._publisher()
        c = self._client(cache_dir, pub)
        _Refusal._online(httpx_mock, valid)
        assert c.validate().source == "online"

        # Outage, and the cache is briefly out of reach: nothing to serve.
        entry = c._cache._cache_file(KEY)
        aside = entry.with_name(entry.name + ".aside")
        entry.rename(aside)
        _Refusal._unreachable(httpx_mock)
        with pytest.raises(SawabonaError):
            c.validate()
        assert c.track_usage("api_call", 5).status == "offline"
        assert _usage_requests(httpx_mock) == []

        # Still offline, the signed cache is back: the fallback serves it and
        # ends the no-token buffering.
        aside.rename(entry)
        _Refusal._unreachable(httpx_mock)
        assert c.validate().source == "cache_fallback"
        assert c.has_feature("pro")

        _usage_ok(httpx_mock, 2)
        assert c.track_usage("api_call", 2).status == "ok", "usage was still buffered"
        sent = _usage_requests(httpx_mock)
        assert [json.loads(r.content)["units"] for r in sent] == [5, 2]
        assert all(r.headers.get("Authorization", "").startswith("Bearer ") for r in sent)
        c.close()

    def test_a_server_refusal_ends_the_wait(
        self, cache_dir, httpx_mock
    ):
        valid, _, pub = _Refusal._publisher()
        c = self._client(cache_dir, pub)
        _Refusal._online(httpx_mock, valid)
        c.validate()
        c._cache._cache_file(KEY).unlink()
        _Refusal._unreachable(httpx_mock)
        with pytest.raises(SawabonaError):
            c.validate()
        assert c._awaiting_revalidation

        _Refusal._denied(httpx_mock)
        with pytest.raises(LicenseInvalidError):
            c.validate()
        # A refusal is definitive: no longer "awaiting", the licence is gone.
        assert not c._awaiting_revalidation
        assert not c.has_feature("pro")
        c.close()


# --------------------------------------------------------------------------
# A cached grant is never served past its signed expiry.
#
# The cache entry itself is accepted for offline_grace_hours (24 h here). The
# signed entitlement inside it carries its own ``exp``, and that is the earlier
# of the two bounds: from ``exp`` on, the offline fallback refuses it — there is
# no clock-skew leeway on ``exp`` in this SDK.
# --------------------------------------------------------------------------


class TestCachedGrantStopsAtSignedExpiry:
    def test_served_until_exp_and_refused_from_exp(
        self, cache_dir, httpx_mock, monkeypatch
    ):
        import types

        from sawabona_sdk import _entitlement

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        now = int(time.time())
        exp = now + 600  # far earlier than the 24 h the cache entry would last
        envelope, pub = _ephemeral_signed_envelope(
            "tenant-abc", signing_key=Ed25519PrivateKey.generate(),
            valid_from=now - 60, valid_until=exp,
            limits={"api_calls_month": None},
        )
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            offline_grace_hours=24, trusted_keys={"ed25519-test-1": pub},
        )
        _Refusal._cache_envelope(c, envelope)

        def at(t):
            monkeypatch.setattr(_entitlement, "time", types.SimpleNamespace(time=lambda: t))

        # One second before exp: served from the cache.
        at(exp - 1)
        _Refusal._unreachable(httpx_mock)
        assert c.validate().source == "cache_fallback"
        assert c.has_feature("pro")
        assert c.check_quota("api_call")

        # At exp — the cache entry is minutes old, well inside its 24 h — the
        # grant is no longer served, by validate() or by check_quota().
        at(exp)
        assert not c.check_quota("api_call")
        _Refusal._unreachable(httpx_mock)
        with pytest.raises(SawabonaError, match="License validation failed"):
            c.validate()
        assert not c.has_feature("pro")
        assert c.features() == []
        assert c._token is None
        c.close()


# --------------------------------------------------------------------------
# Downgrade protection: pinning a key fails closed on a missing entitlement
# --------------------------------------------------------------------------

_KAT_PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE="


class TestEntitlementDowngradeProtection:
    def _mock(self, httpx_mock):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate", json=VALIDATION_RESPONSE
        )  # NB: VALIDATION_RESPONSE carries NO signed_entitlement

    def test_pinned_key_denies_unsigned_response(self, cache_dir, httpx_mock):
        self._mock(httpx_mock)
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-catalog-1": _KAT_PUBKEY},
        )
        with pytest.raises(LicenseInvalidError):
            c.validate()
        c.close()

    def test_allow_unsigned_fallback_opts_back_in(self, cache_dir, httpx_mock):
        self._mock(httpx_mock)
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-catalog-1": _KAT_PUBKEY},
            allow_unsigned_fallback=True,
        )
        result = c.validate()
        assert result.is_valid()
        assert result.features == ["pro", "export"]  # JWT claims
        c.close()

    def test_no_anchor_with_the_dev_opt_in_falls_back_to_tls_trust(self, cache_dir, httpx_mock):
        self._mock(httpx_mock)
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        result = c.validate()
        assert result.is_valid()
        assert result.features == ["pro", "export"]
        c.close()


# --------------------------------------------------------------------------
# Attested tenant identity (auto-bind): tenant_id ONLY from the VERIFIED
# signed entitlement — never from the JWT/body.
# --------------------------------------------------------------------------


#: The device hash a client built with SLUG computes for this machine.
DEVICE_HASH = sha256_hex(f"{SLUG}:{platform.node()}".encode())
#: The challenge id CHALLENGE_RESPONSE hands out; the engine signs it as
#: ``challenge_nonce``, and the client compares the two.
CHALLENGE_ID = CHALLENGE_RESPONSE["challenge_id"]
LICENSE_ID = "22222222-2222-2222-2222-222222222222"


def _ephemeral_signed_envelope(
    tenant_id: str,
    *,
    product_slug: str = SLUG,
    device_hash: str | None = DEVICE_HASH,
    challenge_nonce: str | None = CHALLENGE_ID,
    license_id: str = LICENSE_ID,
    license_key: str | None = KEY,
    limits: dict | None = None,
    signing_key=None,
    valid_from: int | None = None,
    valid_until: int | None = None,
) -> tuple[dict, str]:
    """Sign a fresh entitlement with an ephemeral Ed25519 key.

    Returns ``(envelope, pinned_pubkey_b64)``. Every identity claim the client
    compares is signed by default — the product, this machine, the challenge in
    flight and the licence key — and each can be varied to stage an envelope
    that is validly signed but belongs somewhere else. ``license_key=None``
    stages the pre-upgrade envelope that carries no key binding at all.

    ``signing_key`` signs with a given Ed25519 private key instead of a fresh
    one, so two envelopes verify against the same pin. ``valid_from`` and
    ``valid_until`` set ``nbf`` and ``exp`` (default: now, and an hour on).
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat,
    )

    now = int(time.time())
    payload = {
        "schema_version": 1,
        "token_type": "entitlement_v1",
        "kid": "ed25519-test-1",
        "license_id": license_id,
        "tenant_id": tenant_id,
        "product_slug": product_slug,
        "plan": "pro",
        "plan_name": "Pro Plan",
        "features": ["pro", "export"],
        "jti": "jti-test-1",
        "iat": now if valid_from is None else valid_from,
        "nbf": now if valid_from is None else valid_from,
        "exp": now + 3600 if valid_until is None else valid_until,
    }
    if device_hash is not None:
        payload["device_hash"] = device_hash
    if challenge_nonce is not None:
        payload["challenge_nonce"] = challenge_nonce
    if license_key is not None:
        payload["license_key_digest"] = license_key_digest(license_key)
    if limits is not None:
        payload["entitlements"] = {"features": ["pro"], "limits": limits}
    payload_bytes = json.dumps(payload).encode()
    sk = signing_key if signing_key is not None else Ed25519PrivateKey.generate()
    envelope = {
        "schema_version": 1,
        "kid": "ed25519-test-1",
        "payload_b64": base64.b64encode(payload_bytes).decode(),
        "signature": base64.b64encode(sk.sign(payload_bytes)).decode(),
    }
    pub_b64 = base64.b64encode(
        sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode()
    return envelope, pub_b64


class TestAttestedTenantIdentity:
    def test_tenant_id_from_verified_entitlement(self, cache_dir, httpx_mock):
        envelope, pub_b64 = _ephemeral_signed_envelope("4fa1c3de-9d2b-47f5-8e0a-1b2c3d4e5f60")
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        c = dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub_b64},
        )
        result = c.validate()
        assert result.is_valid()
        # The attested identity is surfaced from the VERIFIED claims.
        assert result.tenant_id == "4fa1c3de-9d2b-47f5-8e0a-1b2c3d4e5f60"
        c.close()

    def test_no_tenant_id_on_unsigned_jwt_path(self, cache_dir, httpx_mock):
        # No pinned key → JWT/body path: tenant identity MUST be absent (it is
        # not attestable), even though plan/features are served.
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate", json=VALIDATION_RESPONSE
        )
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        result = c.validate()
        assert result.is_valid()
        assert result.plan == "pro"
        assert result.tenant_id is None
        c.close()


# --------------------------------------------------------------------------
# gateway_headers(): a device proves itself once, and shows it all day
# --------------------------------------------------------------------------


class TestGatewayHeaders:
    DAY = 24 * 3600

    @staticmethod
    def _client(cache_dir, pub):
        return dev_client(
            SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )

    @staticmethod
    def _engine(httpx_mock, envelope):
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )

    @staticmethod
    def _shown(headers):
        value = headers["X-Sawabona-Entitlement"]
        return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))

    def test_one_proof_serves_every_call_and_the_next_run(self, cache_dir, httpx_mock):
        envelope, pub = _ephemeral_signed_envelope("t", valid_until=int(time.time()) + self.DAY)
        self._engine(httpx_mock, envelope)
        with self._client(cache_dir, pub) as c:
            assert [self._shown(c.gateway_headers()) for _ in range(3)] == [envelope] * 3
        with self._client(cache_dir, pub) as later:
            assert self._shown(later.gateway_headers()) == envelope
        assert len(httpx_mock.get_requests()) == 2  # one challenge, one answer

    def test_an_entitlement_about_to_end_is_replaced(self, cache_dir, httpx_mock):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key, now = Ed25519PrivateKey.generate(), int(time.time())
        ending, pub = _ephemeral_signed_envelope("t", signing_key=key, valid_until=now + 600)  # gitleaks:allow (a key made here)
        fresh, _ = _ephemeral_signed_envelope("t", signing_key=key, valid_until=now + self.DAY)  # gitleaks:allow (a key made here)
        with self._client(cache_dir, pub) as c:
            self._engine(httpx_mock, ending)
            c.validate()
            self._engine(httpx_mock, fresh)
            assert self._shown(c.gateway_headers()) == fresh

    def test_an_engine_that_is_away_is_no_matter_while_it_holds(self, cache_dir, httpx_mock):
        import httpx

        ending, pub = _ephemeral_signed_envelope("t", valid_until=int(time.time()) + 600)
        self._engine(httpx_mock, ending)
        with self._client(cache_dir, pub) as c:
            c.validate()
            httpx_mock.add_exception(httpx.ConnectError("away"))
            assert self._shown(c.gateway_headers()) == ending

    def test_a_refused_licence_shows_nothing(self, cache_dir, httpx_mock):
        envelope, pub = _ephemeral_signed_envelope("t", valid_until=int(time.time()) + 600)
        self._engine(httpx_mock, envelope)
        with self._client(cache_dir, pub) as c:
            c.validate()
            httpx_mock.add_response(
                url=f"{SERVER}/api/v1/geometric-proof/challenge",
                status_code=403, json={"message": "revoked"}, is_reusable=True,
            )
            for _ in range(2):
                with pytest.raises(LicenseInvalidError):
                    c.gateway_headers()


# --------------------------------------------------------------------------
# validate_license() transient-client cleanup
# --------------------------------------------------------------------------


class _SpyClient:
    """Stand-in LicenseClient that records whether close() ran."""

    def __init__(self, *, result=None, exc=None):
        self._result = result
        self._exc = exc
        self.closed = False

    def validate(self):
        if self._exc is not None:
            raise self._exc
        return self._result

    def close(self):
        self.closed = True


class _SpyBuilder:
    def __init__(self, client):
        self._client = client

    def timeout_seconds(self, _n):
        return self

    def build(self):
        return self._client


def _valid_result():
    from sawabona_sdk import ValidationResult

    return ValidationResult(
        status="valid",
        token=_TEST_JWT,
        features=["pro"],
        source="online",
        device_count=1,
        device_limit=5,
        error=None,
    )


def _invalid_result():
    from sawabona_sdk import ValidationResult

    return ValidationResult(
        status="revoked",
        token="",
        features=[],
        source="online",
        device_count=None,
        device_limit=None,
        error="license revoked",
    )


class TestValidateLicenseClosesTransientClient:
    """The one-call ``validate_license`` helper must release its client pool
    on every exit path — success, denial, and network error."""

    def _patch(self, monkeypatch, spy):
        import sawabona_sdk

        monkeypatch.setattr(
            sawabona_sdk,
            "LicenseClientBuilder",
            lambda *a, **k: _SpyBuilder(spy),
        )

    def test_close_on_success(self, monkeypatch):
        from sawabona_sdk import validate_license

        spy = _SpyClient(result=_valid_result())
        self._patch(monkeypatch, spy)
        result = validate_license(SLUG, KEY, SERVER)
        assert result.is_valid()
        assert spy.closed is True

    def test_close_on_license_invalid(self, monkeypatch):
        from sawabona_sdk import validate_license

        spy = _SpyClient(exc=LicenseInvalidError("license invalid: revoked"))
        self._patch(monkeypatch, spy)
        with pytest.raises(LicenseInvalidError):
            validate_license(SLUG, KEY, SERVER)
        assert spy.closed is True

    def test_close_on_invalid_result(self, monkeypatch):
        from sawabona_sdk import validate_license

        spy = _SpyClient(result=_invalid_result())
        self._patch(monkeypatch, spy)
        with pytest.raises(LicenseInvalidError):
            validate_license(SLUG, KEY, SERVER)
        assert spy.closed is True

    def test_close_on_network_error(self, monkeypatch):
        from sawabona_sdk import validate_license

        spy = _SpyClient(exc=SawabonaError("connection refused"))
        self._patch(monkeypatch, spy)
        with pytest.raises(SawabonaError):
            validate_license(SLUG, KEY, SERVER)
        assert spy.closed is True

    def test_close_on_runtime_network_error(self, monkeypatch):
        from sawabona_sdk import validate_license

        spy = _SpyClient(exc=RuntimeError("timed out talking to server"))
        self._patch(monkeypatch, spy)
        with pytest.raises(RuntimeError):
            validate_license(SLUG, KEY, SERVER)
        assert spy.closed is True


class TestRefusalIsActionable:
    """A refusal has to say WHICH refusal it is.

    "License is not active" would cover an expired licence, a revoked one, a
    suspended one and a rotated one awaiting acknowledgement. Those call for
    four different actions — renew, call your
    supplier, call your supplier for another reason, activate the new key — and
    the holder could not tell which was theirs.
    """

    def test_the_stable_code_reaches_the_caller(self, client, httpx_mock):
        # `reason` is what a caller branches on. `detail` is prose and is
        # allowed to be reworded; branching on it is how a client breaks on a
        # copy edit.
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=400,
            json={
                "error": "bad_request",
                "message": "This licence expired on 4 March 2026. Renew it to continue.",
                "status": 400,
                "reason": "license_expired",
            },
        )
        with pytest.raises(LicenseInvalidError) as exc:
            client.validate()
        assert exc.value.reason == "license_expired"
        assert "4 March 2026" in exc.value.detail

    def test_an_engine_that_sends_no_reason_still_works(self, client, httpx_mock):
        # Older engines, and every refusal that is not a licence refusal, send
        # no `reason` at all. Absent must read as absent, not as a crash.
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            status_code=400,
            json={"error": "bad_request", "message": "License is not active", "status": 400},
        )
        with pytest.raises(LicenseInvalidError) as exc:
            client.validate()
        assert exc.value.reason is None
        assert exc.value.detail == "License is not active"

    def test_a_test_key_in_production_is_visible(self, client, httpx_mock):
        # It validates perfectly — the key carries its own environment and finds
        # its own licence — so nothing looks wrong until somebody wonders, weeks
        # later, why the entitlements are odd.
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge",
            json=CHALLENGE_RESPONSE,
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "environment": "test"},
        )
        assert client.validate().environment == "test"


class TestMockValidationNeedsALocalEnvironment:
    """The shortcut returned a VALID licence on the strength of one env var.

    A variable that leaks into a production image — copied from a CI config,
    inherited by a base image — disabled licensing entirely, and nothing said
    so. It is an allowlist now: a denylist would grant the shortcut to every
    value nobody thought to forbid, including a typo and the empty string.
    """

    @pytest.mark.parametrize("env", ["development", "dev", "local", "test", "testing", "ci", "CI", " Test "])
    def test_a_local_environment_allows_the_mock(self, monkeypatch, env):
        from sawabona_sdk import validate_license

        monkeypatch.setenv("SAWABONA_ENVIRONMENT", env)
        monkeypatch.setenv("SAWABONA_MOCK", "1")
        result = validate_license("p", "k", "http://unused", mock_env_var="SAWABONA_MOCK")
        assert result.status == "valid" and result.source == "mock"

    @pytest.mark.parametrize("env", ["production", "prod", "staging", "producton", "", "   "])
    def test_anything_else_refuses_the_mock(self, monkeypatch, env):
        from sawabona_sdk import SawabonaError, validate_license

        monkeypatch.setenv("SAWABONA_ENVIRONMENT", env)
        monkeypatch.setenv("SAWABONA_MOCK", "1")
        with pytest.raises(SawabonaError, match="not a local one"):
            validate_license("p", "k", "http://unused", mock_env_var="SAWABONA_MOCK")

    @pytest.mark.parametrize("var", ["ENVIRONMENT", "NODE_ENV"])
    def test_another_variable_does_not_make_it_local(self, monkeypatch, var):
        from sawabona_sdk import SawabonaError, validate_license

        monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
        monkeypatch.setenv(var, "development")
        monkeypatch.setenv("SAWABONA_MOCK", "1")
        with pytest.raises(SawabonaError, match="not a local one"):
            validate_license("p", "k", "http://unused", mock_env_var="SAWABONA_MOCK")

    def test_an_unset_environment_refuses_the_mock(self, monkeypatch):
        from sawabona_sdk import SawabonaError, validate_license

        monkeypatch.delenv("ENVIRONMENT", raising=False)
        monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
        monkeypatch.setenv("SAWABONA_MOCK", "1")
        with pytest.raises(SawabonaError, match="not a local one"):
            validate_license("p", "k", "http://unused", mock_env_var="SAWABONA_MOCK")


# --------------------------------------------------------------------------
# The entitlement names the licence KEY it was issued for
# --------------------------------------------------------------------------


class TestCrossLicenceTransplant:
    """An envelope taken from another customer's cache and dropped in here.

    Everything it carries is genuine: a real signature, this product, this
    machine, a licence id copied straight out of the same cache file. The only
    thing it cannot carry is a digest of the key THIS client is configured with,
    which is why that digest is what refuses it.
    """

    OTHER_KEY = "saw_test_key_of_somebody_else"

    def _pin(self, cache_dir, pub, *, key=KEY):
        return dev_client(
            SERVER, key, SLUG, cache_dir=cache_dir, retry_attempts=1,
            trusted_keys={"ed25519-test-1": pub},
        )

    def test_offline_refuses_an_envelope_issued_for_another_key(self, cache_dir):
        envelope, pub = _ephemeral_signed_envelope(
            "t", license_key=self.OTHER_KEY, limits={"api_calls_month": 100},
        )
        c = self._pin(cache_dir, pub)
        c._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=["pro"], expires_at="2099-01-01",
                cached_at=time.time(), signed_entitlement=envelope,
                # Transplanted WITH its licence id, which is what the cache
                # document used to be believed on.
                license_id=LICENSE_ID,
            ),
        )
        with pytest.raises(LicenseInvalidError, match="another licence key"):
            c._verify_signed(envelope, require_key_binding=True)
        assert not c.check_quota("api_call")
        c.close()

    def test_online_refuses_an_envelope_issued_for_another_key(
        self, cache_dir, httpx_mock
    ):
        envelope, pub = _ephemeral_signed_envelope("t", license_key=self.OTHER_KEY)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        c = self._pin(cache_dir, pub)
        with pytest.raises(LicenseInvalidError, match="another licence key"):
            c.validate()
        c.close()

    def test_offline_refuses_an_envelope_with_no_key_binding(self, cache_dir):
        """The producer that does not sign the field yet: offline is refused."""
        envelope, pub = _ephemeral_signed_envelope(
            "t", license_key=None, limits={"api_calls_month": 100},
        )
        c = self._pin(cache_dir, pub)
        c._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=["pro"], expires_at="2099-01-01",
                cached_at=time.time(), signed_entitlement=envelope,
                license_id=LICENSE_ID,
            ),
        )
        with pytest.raises(LicenseInvalidError, match="no licence-key binding"):
            c._verify_signed(envelope, require_key_binding=True)
        assert not c.check_quota("api_call")
        c.close()

    def test_online_still_accepts_an_envelope_with_no_key_binding(
        self, cache_dir, httpx_mock
    ):
        """Transitional: online the engine answered the key we just sent it."""
        envelope, pub = _ephemeral_signed_envelope("t", license_key=None)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        c = self._pin(cache_dir, pub)
        assert c.validate().is_valid()
        c.close()

    def test_the_matching_key_is_accepted(self, cache_dir):
        envelope, pub = _ephemeral_signed_envelope(
            "t", limits={"api_calls_month": 100}
        )
        c = self._pin(cache_dir, pub)
        c._cache.save_token(
            KEY,
            CachedToken(
                token="t", features=["pro"], expires_at="2099-01-01",
                cached_at=time.time(), signed_entitlement=envelope,
                license_id=LICENSE_ID,
            ),
        )
        assert c.check_quota("api_call", quantity=1)
        c.close()

    def test_the_digest_is_domain_separated_from_the_stored_hash(self):
        """Not `sha256(key)` — that value is the engine's stored credential."""
        assert license_key_digest(KEY) != sha256_hex(KEY.encode())
        assert license_key_digest(KEY) != license_key_digest(self.OTHER_KEY)


# --------------------------------------------------------------------------
# The licence key is not handed to a transport that does not protect it
# --------------------------------------------------------------------------


class TestServerUrlMustBeHttps:
    def test_http_is_refused(self, cache_dir):
        with pytest.raises(ValueError, match="must use https"):
            dev_client("http://license.example.com", KEY, SLUG, cache_dir=cache_dir)

    def test_https_is_accepted(self, cache_dir):
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir)
        assert c._server_url == SERVER
        c.close()

    def test_loopback_http_needs_the_development_opt_in(self, cache_dir):
        c = dev_client(
            "http://127.0.0.1:8080/", KEY, SLUG,
            cache_dir=cache_dir, allow_insecure_http=True,
        )
        assert c._server_url == "http://127.0.0.1:8080"
        c.close()
        c = dev_client(
            "http://localhost:8080", KEY, SLUG,
            cache_dir=cache_dir, allow_insecure_http=True,
        )
        c.close()

    def test_the_opt_in_does_not_reach_off_the_machine(self, cache_dir):
        with pytest.raises(ValueError, match="loopback"):
            dev_client(
                "http://192.168.1.10:8080", KEY, SLUG,
                cache_dir=cache_dir, allow_insecure_http=True,
            )

    def test_the_opt_in_is_refused_in_production(self, cache_dir, monkeypatch):
        for value in ("production", "prod", "staging"):
            monkeypatch.setenv("SAWABONA_ENVIRONMENT", value)
            with pytest.raises(ValueError, match="development-only"):
                dev_client(
                    "http://127.0.0.1:8080", KEY, SLUG,
                    cache_dir=cache_dir, allow_insecure_http=True,
                    allow_unsigned_fallback=True,
                )

    def test_another_scheme_is_refused(self, cache_dir):
        with pytest.raises(ValueError, match="scheme must be https"):
            dev_client("ftp://license.example.com", KEY, SLUG, cache_dir=cache_dir)

    def test_a_url_with_no_host_is_refused(self, cache_dir):
        with pytest.raises(ValueError, match="absolute URL"):
            dev_client("license.example.com", KEY, SLUG, cache_dir=cache_dir)

    def test_the_builder_carries_the_opt_in(self, cache_dir, tmp_path):
        b = dev_builder("http://127.0.0.1:9/", KEY, SLUG)
        b.cache_dir(str(tmp_path))
        with pytest.raises(ValueError, match="must use https"):
            b.build()
        b.allow_insecure_http()
        c = b.build()
        assert c._server_url == "http://127.0.0.1:9"
        c.close()


class TestAPrivateNetworkHost:
    """`http://` to a host the caller declares private, as in production."""

    INTERNAL = "http://engine.internal:8000"

    def test_a_declared_host_is_accepted_in_production(self, cache_dir, monkeypatch):
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", "production")
        c = LicenseClient(
            self.INTERNAL + "/", KEY, SLUG, cache_dir=cache_dir,
            trusted_keys={"ed25519-catalog-1": _KAT_PUBKEY},
            private_network_hosts=["Engine.Internal"],
        )
        assert c._server_url == self.INTERNAL
        c.close()

    def test_another_host_is_still_refused(self, cache_dir):
        with pytest.raises(ValueError, match="must use https"):
            dev_client(
                "http://engine.internal.evil.example:8000", KEY, SLUG,
                cache_dir=cache_dir, private_network_hosts=["engine.internal"],
            )

    def test_https_to_the_host_is_unaffected(self, cache_dir):
        dev_client(
            "https://engine.internal", KEY, SLUG,
            cache_dir=cache_dir, private_network_hosts=["engine.internal"],
        ).close()

    @pytest.mark.parametrize(
        "host",
        ["", "http://engine.internal", "engine.internal:8000", "*.internal",
         "user@engine.internal", "engine internal"],
    )
    def test_a_declaration_is_one_bare_name(self, host, cache_dir):
        with pytest.raises(ValueError, match="bare host names"):
            dev_client(
                self.INTERNAL, KEY, SLUG,
                cache_dir=cache_dir, private_network_hosts=[host],
            )

    def test_user_information_is_refused_even_so(self, cache_dir):
        with pytest.raises(ValueError, match="user information"):
            dev_client(
                "http://a@engine.internal", KEY, SLUG,
                cache_dir=cache_dir, private_network_hosts=["engine.internal"],
            )

    def test_the_builder_carries_it(self, tmp_path):
        b = dev_builder(self.INTERNAL, KEY, SLUG)
        b.cache_dir(str(tmp_path))
        with pytest.raises(ValueError, match="must use https"):
            b.build()
        c = b.private_network_host("engine.internal").build()
        assert c._server_url == self.INTERNAL
        c.close()


class TestTheUrlIsReadTheWayTheClientReadsIt:
    """`a@b` is host `b` with user `a`, which is the opposite of how it reads.

    A URL carrying user information is refused whatever its scheme: it is that
    shape, and credentials in a URL reach logs, proxies and `Referer` headers
    besides. Nothing here needs them — the licence key is the credential and it
    travels in the body.
    """

    @pytest.mark.parametrize(
        "url",
        [
            "https://127.0.0.1@evil.example/",
            "https://evil.example@127.0.0.1/",
            "http://127.0.0.1@evil.example/",
            "http://evil.example@127.0.0.1/",
            "https://user:password@license.example.com/",
            "https://user@license.example.com/",
        ],
    )
    def test_user_information_is_refused(self, url, cache_dir):
        with pytest.raises(ValueError, match="user information"):
            dev_client(
                url, KEY, SLUG, cache_dir=cache_dir, allow_insecure_http=True,
            )

    @pytest.mark.parametrize(
        "url",
        [
            "http://localtest.me:8080",        # a real zone answering 127.0.0.1
            "http://127.0.0.1.nip.io:8080",
            "http://loopback.example:8080",
            "http://localhost.evil.example:8080",
            "http://notlocalhost:8080",
        ],
    )
    def test_a_dns_name_pointing_at_loopback_is_still_refused(self, url, cache_dir):
        """Accepting one makes the policy depend on a resolver's answer.

        That answer is chosen by whoever owns the zone, and it can change
        between this check and the connection.
        """
        with pytest.raises(ValueError, match="loopback"):
            dev_client(
                url, KEY, SLUG, cache_dir=cache_dir, allow_insecure_http=True,
            )

    @pytest.mark.parametrize(
        "url",
        ["http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1",
         "http://localhost:1", "http://LOCALHOST:1"],
    )
    def test_every_loopback_address_is_accepted(self, url, cache_dir):
        dev_client(
            url, KEY, SLUG, cache_dir=cache_dir, allow_insecure_http=True,
        ).close()

    @pytest.mark.parametrize(
        "url",
        ["http://192.168.1.10:1", "http://10.0.0.1:1", "http://[::2]:1", "http://0.0.0.0:1"],
    )
    def test_nothing_off_this_machine_is(self, url, cache_dir):
        with pytest.raises(ValueError):
            dev_client(
                url, KEY, SLUG, cache_dir=cache_dir, allow_insecure_http=True,
            )

    def test_redirects_are_not_followed(self, cache_dir):
        """A 307 re-sends the body, which is where the licence key is."""
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir)
        assert c._http.follow_redirects is False
        c.close()


# --------------------------------------------------------------------------
# validate_license() in production: trust anchors, and the explicit way out
# --------------------------------------------------------------------------


class TestValidateLicenseHelperTrust:
    """The boot-time helper could not take the publisher's key, and the client
    refuses to start in production without one — so every production boot
    through it failed, with no way to configure the trust it required."""

    def _production(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ENVIRONMENT", "production")
        # The helper picks the default cache location; keep it out of $HOME.
        monkeypatch.setattr("sawabona_sdk._client._DEFAULT_CACHE_DIR", tmp_path / "cache")

    def test_pinned_key_validates_in_production(self, monkeypatch, tmp_path, httpx_mock):
        from sawabona_sdk import validate_license

        self._production(monkeypatch, tmp_path)
        envelope, pub = _ephemeral_signed_envelope("tenant-helper")
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        result = validate_license(
            SLUG, KEY, SERVER, trusted_keys={"ed25519-test-1": pub}
        )
        assert result.is_valid()
        assert result.source == "online"

    def test_missing_key_is_refused_in_production(self, monkeypatch, tmp_path):
        from sawabona_sdk import validate_license

        self._production(monkeypatch, tmp_path)
        with pytest.raises(SawabonaError, match="trusted_keys"):
            validate_license(SLUG, KEY, SERVER)

    def test_online_only_is_an_explicit_opt_in(self, monkeypatch, tmp_path, httpx_mock):
        from sawabona_sdk import validate_license

        self._production(monkeypatch, tmp_path)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/licenses/validate", json=VALIDATION_RESPONSE
        )
        result = validate_license(SLUG, KEY, SERVER, online_only=True)
        assert result.is_valid()
        assert result.source == "online"


# --------------------------------------------------------------------------
# A malformed answer is a failed validation, and a failed validation drops
# the previous grant
# --------------------------------------------------------------------------


def _granted_client_without_a_cache(cache_dir, httpx_mock) -> LicenseClient:
    """A client that holds ``pro`` from an online validation, with the cache
    entry that validation wrote removed — so the next answer decides alone."""
    c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
    httpx_mock.add_response(
        url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
    )
    httpx_mock.add_response(
        url=f"{SERVER}/api/v1/licenses/validate", json=VALIDATION_RESPONSE
    )
    assert c.validate().is_valid()
    assert c.has_feature("pro")
    for f in cache_dir.rglob("*"):
        if f.is_file():
            f.unlink()
    return c


class TestMalformedResponsesDropTheGrant:
    """A body that is not JSON, JSON ``null``, an array, or a token of the
    wrong type used to escape as a TypeError or AttributeError — not the
    protocol error the retry-and-fallback path handles — and the features a
    previous validation granted stayed in memory behind it."""

    def _grant(self, cache_dir, httpx_mock):
        return _granted_client_without_a_cache(cache_dir, httpx_mock)

    @pytest.mark.parametrize(
        "malformed",
        [
            {"text": "this is not json"},
            {"text": "null", "headers": {"content-type": "application/json"}},
            {"text": "[]", "headers": {"content-type": "application/json"}},
            {"json": {"token": 5}},
            {"json": {"token": ""}},
            {"json": {"token": _make_jwt(["not", "an", "object"])}},
            {"json": {"token": _make_jwt({"features": "pro"})}},
            {"json": {"token": _make_jwt({"features": ["pro"], "plan": 7})}},
        ],
        ids=[
            "not-json", "null", "array", "token-number", "token-empty",
            "payload-array", "features-string", "plan-number",
        ],
    )
    def test_malformed_answer_fails_and_drops_the_grant(self, cache_dir, httpx_mock, malformed):
        c = self._grant(cache_dir, httpx_mock)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(url=f"{SERVER}/api/v1/licenses/validate", **malformed)
        with pytest.raises(SawabonaError):
            c.validate()
        assert not c.has_feature("pro")
        c.close()


class TestMalformedChallengesDropTheGrant:
    """The challenge was indexed before its shape was checked: ``null`` or a
    list raised a TypeError at ``challenge["challenge_id"]``, a seed that was
    a string reached the proof kernel. Neither was a SawabonaError, so the
    validation did not fail the way the state machine handles, and the
    features a previous validation granted stayed. The optional fields of a
    validation response had the same gap: ``expires_at: 5`` was cached as is.
    """

    @pytest.mark.parametrize(
        "challenge",
        [
            {"text": "null", "headers": {"content-type": "application/json"}},
            {"text": "[]", "headers": {"content-type": "application/json"}},
            {"json": {"challenge_id": 5, "seed": 42, "ops": []}},
            {"json": {"challenge_id": "", "seed": 42, "ops": []}},
            {"json": {"challenge_id": "ch-001", "seed": "42", "ops": []}},
            {"json": {"challenge_id": "ch-001", "seed": True, "ops": []}},
            {"json": {"challenge_id": "ch-001", "ops": []}},
            {"json": {"challenge_id": "ch-001", "seed": 42, "ops": "translate"}},
            {"json": {"challenge_id": "ch-001", "seed": 42, "ops": [1]}},
            {"json": {**CHALLENGE_RESPONSE, "proof_version": "1"}},
            {"json": {**CHALLENGE_RESPONSE, "require_gpv": "yes"}},
            # Operations the kernel cannot read, caught before it is called.
            {"json": {**CHALLENGE_RESPONSE, "ops": [{}]}},
            {"json": {**CHALLENGE_RESPONSE, "ops": [{"op_type": 5, "params": {}}]}},
            {"json": {**CHALLENGE_RESPONSE, "ops": [{"op_type": "", "params": {}}]}},
            {"json": {**CHALLENGE_RESPONSE, "ops": [{"op_type": "translate"}]}},
            {"json": {**CHALLENGE_RESPONSE, "ops": [{"op_type": "translate", "params": "x"}]}},
            {"json": {**CHALLENGE_RESPONSE, "ops": [{"op_type": "translate", "params": []}]}},
            # Versions outside the protocol, and beyond this build.
            {"json": {**CHALLENGE_RESPONSE, "proof_version": -1}},
            {"json": {**CHALLENGE_RESPONSE, "proof_version": 0}},
            {"json": {**CHALLENGE_RESPONSE, "proof_version": 2}},
            {"json": {**CHALLENGE_RESPONSE, "proof_version": 256}},
            {"json": {**CHALLENGE_RESPONSE, "proof_version": 10**30}},
        ],
        ids=[
            "null", "array", "id-number", "id-empty", "seed-string", "seed-bool",
            "seed-missing", "ops-string", "ops-not-objects", "proof-version-string",
            "require-gpv-string",
            "op-empty", "op-type-number", "op-type-empty", "op-params-missing",
            "op-params-string", "op-params-list",
            "proof-version-negative", "proof-version-zero", "proof-version-newer",
            "proof-version-over-u8", "proof-version-huge",
        ],
    )
    def test_a_malformed_challenge_fails_and_drops_the_grant(
        self, cache_dir, httpx_mock, challenge
    ):
        c = _granted_client_without_a_cache(cache_dir, httpx_mock)
        httpx_mock.add_response(url=f"{SERVER}/api/v1/geometric-proof/challenge", **challenge)
        with pytest.raises(SawabonaError):
            c.validate()
        assert not c.has_feature("pro")
        assert c._token is None, "the retained token is dropped with the features"
        c.close()

    @pytest.mark.parametrize(
        "body",
        [
            {"token": _TEST_JWT, "expires_at": 5},
            {"token": _TEST_JWT, "permit": 7},
            {"token": _TEST_JWT, "quota": "lots"},
            {"token": _TEST_JWT, "device_count": "1"},
            {"token": _TEST_JWT, "device_limit": True},
            {"token": _TEST_JWT, "environment": 3},
        ],
        ids=[
            "expires-at-number", "permit-number", "quota-string",
            "device-count-string", "device-limit-bool", "environment-number",
        ],
    )
    def test_an_invalid_optional_field_fails_and_drops_the_grant(
        self, cache_dir, httpx_mock, body
    ):
        c = _granted_client_without_a_cache(cache_dir, httpx_mock)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(url=f"{SERVER}/api/v1/licenses/validate", json=body)
        with pytest.raises(SawabonaError):
            c.validate()
        assert not c.has_feature("pro")
        assert c._token is None, "the retained token is dropped with the features"
        c.close()


class TestTheChallengeStepRefusalCarriesTheCode:
    """The engine resolves the key at the challenge step, before any proof:
    an expired, revoked, suspended or rotated licence is refused THERE and
    never reaches validate. That refusal used to lose its ``reason`` on the
    way to the public error, so the one code a caller branches on was absent
    exactly where an SDK meets it."""

    @pytest.mark.parametrize(
        ("status", "body", "reason"),
        [
            (400, {"error": "bad_request", "message": "This licence has been revoked.",
                   "status": 400, "reason": "license_revoked"}, "license_revoked"),
            (404, {"error": "not_found", "message": "No licence here carries this key.",
                   "status": 404, "reason": "license_not_found"}, "license_not_found"),
            # Absent stays absent: no code is invented.
            (400, {"error": "bad_request", "message": "Refused.", "status": 400}, None),
        ],
        ids=["revoked", "not-found", "no-code"],
    )
    def test_the_code_reaches_the_public_error(self, cache_dir, httpx_mock, status, body, reason):
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        httpx_mock.add_response(
            url=f"{SERVER}/api/v1/geometric-proof/challenge", status_code=status, json=body
        )
        with pytest.raises(LicenseInvalidError) as raised:
            c.validate()
        assert raised.value.reason == reason
        assert raised.value.status_code == status
        assert raised.value.detail == body["message"]
        c.close()


class TestBothRefusalEnvelopesReadTheSameWay:
    """The engine moves from ``{error: sentence, reason}`` to ``{error: code,
    message: sentence, status, reason}``. Either way the sentence reaches
    ``detail`` and the code reaches ``reason``; ``"bad_request"`` reaches
    neither."""

    SENTENCE = "This licence has been revoked."

    @pytest.mark.parametrize(
        "body",
        [
            {"error": SENTENCE, "reason": "license_revoked"},
            {"error": "bad_request", "message": SENTENCE, "status": 400,
             "reason": "license_revoked"},
        ],
        ids=["legacy", "current"],
    )
    @pytest.mark.parametrize("step", ["challenge", "validate"])
    def test_sentence_and_code(self, cache_dir, httpx_mock, body, step):
        c = dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        if step == "challenge":
            httpx_mock.add_response(
                url=f"{SERVER}/api/v1/geometric-proof/challenge", status_code=400, json=body
            )
        else:
            httpx_mock.add_response(
                url=f"{SERVER}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
            )
            httpx_mock.add_response(
                url=f"{SERVER}/api/v1/licenses/validate", status_code=400, json=body
            )
        with pytest.raises(LicenseInvalidError) as raised:
            c.validate()
        assert raised.value.detail == self.SENTENCE
        assert raised.value.reason == "license_revoked"
        assert raised.value.detail != "bad_request"
        c.close()


class TestTheKernelsRefusalIsTheSdksError:
    """The native kernel refuses a protocol version it does not compute with a
    ValueError, and an argument outside its range with an OverflowError.
    Both used to escape ``compute_proof`` as the bare Python exception — past
    the validation loop, past the fallback, past the step that drops a
    previous grant. They are the SDK's error now. Against the real binding."""

    def test_an_unsupported_version_is_the_sdks_error(self):
        from sawabona_sdk._crypto import compute_proof

        with pytest.raises(SawabonaError, match="upgrade the Sawabona SDK"):
            compute_proof("k", "d", "ch-001", 42, CHALLENGE_RESPONSE["ops"], proof_version=2)

    def test_a_version_beyond_the_kernels_range_is_the_sdks_error(self):
        from sawabona_sdk._crypto import compute_proof

        with pytest.raises(SawabonaError, match="proof kernel refused"):
            compute_proof("k", "d", "ch-001", 42, CHALLENGE_RESPONSE["ops"], proof_version=10**30)

    def test_a_supported_version_computes(self):
        from sawabona_sdk._crypto import compute_proof

        out = compute_proof("k", "d", "ch-001", 42, CHALLENGE_RESPONSE["ops"], proof_version=1)
        assert out["challenge_id"] == "ch-001" and out["proof"]


class TestIgnoredOptionsAreDeprecated:
    """``tenant_id`` and ``enable_telemetry`` were accepted and read by nothing.
    They stay accepted, so a caller passing them keeps running, and each one
    given says it is ignored."""

    def test_constructor_options_warn(self, cache_dir):
        with pytest.warns(DeprecationWarning, match="tenant_id"):
            dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, tenant_id="acme").close()
        with pytest.warns(DeprecationWarning, match="enable_telemetry"):
            dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir, enable_telemetry=False).close()

    def test_builder_methods_warn_and_still_build(self, cache_dir):
        builder = dev_builder(SERVER, KEY, SLUG).cache_dir(str(cache_dir))
        with pytest.warns(DeprecationWarning):
            builder.tenant_id("acme").telemetry(True)
        builder.build().close()

    def test_not_passing_them_says_nothing(self, cache_dir):
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            dev_client(SERVER, KEY, SLUG, cache_dir=cache_dir).close()


# --------------------------------------------------------------------------
# The embedded hosted trust anchor, strict by default, dev opt-ins
# refused in production, and SAWABONA_ENVIRONMENT as the only variable.
# --------------------------------------------------------------------------


HOSTED = "https://api.sawabona.dev"


class TestHostedTrustAnchor:
    def test_the_embedded_key_is_the_canonical_one(self):
        from sawabona_sdk._client import HOSTED_ENGINE_HOSTS, HOSTED_TRUST_ANCHORS

        # sawabona/docs/hosted-trust-anchors.json
        assert HOSTED_ENGINE_HOSTS == frozenset({"api.sawabona.dev"})
        assert HOSTED_TRUST_ANCHORS == {
            "ed25519-catalog-1": "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo="
        }

    @pytest.mark.parametrize("url", [HOSTED, "https://API.Sawabona.DEV/", HOSTED + ":443"])
    def test_a_hosted_engine_needs_no_pin(self, cache_dir, url):
        c = LicenseClient(url, KEY, SLUG, cache_dir=cache_dir)
        assert c._trusted_keys.get("ed25519-catalog-1") is not None
        c.close()

    @pytest.mark.parametrize(
        "url",
        [SERVER, "https://api.sawabona.dev.evil.example", "https://evil.api.sawabona.dev",
         "https://sawabona.dev"],
    )
    def test_another_host_gets_no_embedded_key(self, cache_dir, url):
        with pytest.raises(ValueError, match="no trust anchor") as refused:
            LicenseClient(url, KEY, SLUG, cache_dir=cache_dir)
        # The refusal says how to fix it.
        assert "trusted_keys" in str(refused.value)
        assert "allow_unsigned_fallback" in str(refused.value)

    def test_an_explicit_pin_merges_with_the_embedded_key(self, cache_dir):
        c = LicenseClient(
            HOSTED, KEY, SLUG, cache_dir=cache_dir,
            trusted_keys={"ed25519-test-1": _KAT_PUBKEY},
        )
        assert c._trusted_keys.get("ed25519-catalog-1") is not None
        assert c._trusted_keys.get("ed25519-test-1") is not None
        c.close()

    def test_a_pin_on_another_host_is_the_only_anchor(self, cache_dir):
        c = LicenseClient(
            SERVER, KEY, SLUG, cache_dir=cache_dir,
            trusted_keys={"ed25519-test-1": _KAT_PUBKEY},
        )
        assert c._trusted_keys.get("ed25519-test-1") is not None
        assert c._trusted_keys.get("ed25519-catalog-1") is None
        c.close()

    def test_the_hosted_engine_refuses_an_unsigned_answer(self, cache_dir, httpx_mock):
        httpx_mock.add_response(
            url=f"{HOSTED}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(url=f"{HOSTED}/api/v1/licenses/validate", json=VALIDATION_RESPONSE)
        c = LicenseClient(HOSTED, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        with pytest.raises(LicenseInvalidError, match="no signed entitlement"):
            c.validate()
        c.close()

    def test_the_hosted_key_refuses_an_envelope_another_key_signed(self, cache_dir, httpx_mock):
        envelope, _pub = _ephemeral_signed_envelope("t")
        envelope = {**envelope, "kid": "ed25519-catalog-1"}
        httpx_mock.add_response(
            url=f"{HOSTED}/api/v1/geometric-proof/challenge", json=CHALLENGE_RESPONSE
        )
        httpx_mock.add_response(
            url=f"{HOSTED}/api/v1/licenses/validate",
            json={**VALIDATION_RESPONSE, "signed_entitlement": envelope},
        )
        c = LicenseClient(HOSTED, KEY, SLUG, cache_dir=cache_dir, retry_attempts=1)
        with pytest.raises(LicenseInvalidError):
            c.validate()
        c.close()


_OPT_INS = {
    "allow_unsigned_fallback": {"allow_unsigned_fallback": True},
    "allow_insecure_offline_cache": {"allow_insecure_offline_cache": True},
    "allow_insecure_http": {"allow_insecure_http": True},
}


def _with_opt_in(name, cache_dir):
    url = "http://127.0.0.1:8080" if name == "allow_insecure_http" else HOSTED
    return LicenseClient(url, KEY, SLUG, cache_dir=cache_dir,
                         trusted_keys={"ed25519-test-1": _KAT_PUBKEY}, **_OPT_INS[name])


class TestDevelopmentOptIns:
    @pytest.mark.parametrize("name", sorted(_OPT_INS))
    def test_accepted_outside_production(self, cache_dir, monkeypatch, name):
        monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
        _with_opt_in(name, cache_dir).close()

    @pytest.mark.parametrize("env", ["production", "prod", "staging", " Production "])
    @pytest.mark.parametrize("name", sorted(_OPT_INS))
    def test_refused_in_production(self, cache_dir, monkeypatch, env, name):
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", env)
        with pytest.raises(ValueError, match=f"{name} is a development-only option"):
            _with_opt_in(name, cache_dir)

    def test_the_builder_carries_every_opt_in(self, cache_dir, monkeypatch):
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", "production")
        b = LicenseClientBuilder(HOSTED, KEY, SLUG).cache_dir(str(cache_dir))
        b.build().close()
        with pytest.raises(ValueError, match="allow_insecure_offline_cache"):
            LicenseClientBuilder(HOSTED, KEY, SLUG).allow_insecure_offline_cache().build()
        with pytest.raises(ValueError, match="allow_unsigned_fallback"):
            LicenseClientBuilder(HOSTED, KEY, SLUG).allow_unsigned_fallback().build()

    def test_no_anchor_and_the_opt_in_runs_outside_production(self, cache_dir, monkeypatch):
        monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
        LicenseClient(SERVER, KEY, SLUG, cache_dir=cache_dir,
                      allow_unsigned_fallback=True).close()


class TestOneEnvironmentVariable:
    @pytest.mark.parametrize("var", ["ENVIRONMENT", "NODE_ENV"])
    def test_other_variables_mean_nothing(self, cache_dir, monkeypatch, var):
        monkeypatch.delenv("SAWABONA_ENVIRONMENT", raising=False)
        monkeypatch.setenv(var, "production")
        for name in _OPT_INS:
            _with_opt_in(name, cache_dir).close()

    @pytest.mark.parametrize("value", ["", "   "])
    def test_an_empty_value_is_unset(self, cache_dir, monkeypatch, value):
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", value)
        _with_opt_in("allow_unsigned_fallback", cache_dir).close()

    def test_strict_does_not_depend_on_production(self, cache_dir, monkeypatch):
        monkeypatch.setenv("SAWABONA_ENVIRONMENT", "development")
        with pytest.raises(ValueError, match="no trust anchor"):
            LicenseClient(SERVER, KEY, SLUG, cache_dir=cache_dir)
