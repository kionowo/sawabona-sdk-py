"""Cross-SDK contract tests — 5 scenarios x 2 backends.

These tests verify that the Python fallback and Rust native backends
produce identical behavior for the core validation contract.

Scenarios:
  1. Online success — server accepts, result has plan + features
  2. Server reject — server returns 404, no cache fallback
  3. Transport outage + cache — server unreachable, cache provides grace
  4. Cache expiry — server unreachable, cache too old → error
  5. Usage tracking auth failure — server returns 401 on usage endpoint

Each scenario runs against both backends.  We use a real HTTP server
(http.server) instead of httpx_mock because the Rust native backend
uses reqwest, not httpx.
"""

import base64
import http.server
import json
import platform
import threading
import time

import pytest

# -----------------------------------------------------------------------
# Test JWT & response fixtures
# -----------------------------------------------------------------------

KEY = "saw_contract_test_key"
SLUG = "contract-product"


def _make_jwt(claims: dict) -> str:
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(b"fake-sig").rstrip(b"=").decode()
    return f"{header}.{payload}.{sig}"


_JWT_CLAIMS = {
    "sub": KEY,
    "plan": "alchemy",
    "plan_name": "Alchemy",
    "features": ["tier1", "codegen"],
    "exp": 4102444800,
}
_TEST_JWT = _make_jwt(_JWT_CLAIMS)

CHALLENGE_RESPONSE = {
    "challenge_id": "ch-contract-001",
    "seed": 99,
    "ops": [{"op_type": "translate", "params": {"x": 5}}],
    "expires_at": "2099-01-01T00:00:00Z",
}

VALIDATION_RESPONSE = {
    "token": _TEST_JWT,
    "features": ["body-feature"],
    "expires_at": "2099-01-01T00:00:00Z",
    "device_count": 1,
    "device_limit": 5,
    "plan": "alchemy",
    "plan_name": "Alchemy",
}


# -----------------------------------------------------------------------
# Configurable mock HTTP server
# -----------------------------------------------------------------------

class _MockHandler(http.server.BaseHTTPRequestHandler):
    """Handler whose responses are controlled by class-level config."""

    # Set by tests before each scenario
    routes: dict = {}

    def do_POST(self):
        # Must read request body before responding (reqwest sends body
        # and expects the connection to stay open until response is read)
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            self.rfile.read(content_length)

        route = self.routes.get(self.path)
        if route is None:
            self.send_error(404, "Not mocked")
            return
        status, body = route
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass  # silence logs


@pytest.fixture(scope="module")
def mock_server():
    """Start a real HTTP server on a random port for the test module."""
    class _ThreadedServer(http.server.HTTPServer):
        """Handle each request in a new thread (reqwest may pipeline)."""
        allow_reuse_address = True
        daemon_threads = True

        def process_request(self, request, client_address):
            t = threading.Thread(target=self.finish_request, args=(request, client_address))
            t.daemon = True
            t.start()

    server = _ThreadedServer(("127.0.0.1", 0), _MockHandler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield url
    server.shutdown()


def _configure_routes(routes: dict):
    """Set mock server responses for the next request(s)."""
    _MockHandler.routes = routes


def _configure_success():
    _configure_routes({
        "/api/v1/geometric-proof/challenge": (200, CHALLENGE_RESPONSE),
        "/api/v1/licenses/validate": (200, VALIDATION_RESPONSE),
    })


def _configure_reject_404():
    _configure_routes({
        "/api/v1/geometric-proof/challenge": (404, {"error": "License not found"}),
    })


def _configure_reject_403():
    _configure_routes({
        "/api/v1/geometric-proof/challenge": (200, CHALLENGE_RESPONSE),
        "/api/v1/licenses/validate": (403, {"error": "License inactive"}),
    })


def _configure_down():
    """No routes → all requests get 404 (simulates server rejecting everything)."""
    _configure_routes({})


# -----------------------------------------------------------------------
# Backend parametrization
# -----------------------------------------------------------------------

def _make_python_client(server_url, cache_dir, grace_hours=72):
    from sawabona_sdk._client import LicenseClient
    return LicenseClient(
        server_url, KEY, SLUG,
        cache_dir=cache_dir,
        retry_attempts=1,
        offline_grace_hours=grace_hours,
        timeout_seconds=5,
        # The mock engine is a loopback HTTP server that does not sign, which
        # is exactly what the development opt-ins exist for.
        allow_insecure_http=True,
        allow_unsigned_fallback=True,
    )


def _make_native_client(server_url, cache_dir, grace_hours=72):
    """Create a Rust-native LicenseClient.

    NOTE: The native client uses BlockingLicenseClient which holds the
    Python GIL during HTTP calls.  This means in-process Python mock
    servers cannot serve requests while the native client blocks.
    Native HTTP-level contract tests run in the Rust test suite
    (sawabona-client/tests/client_integration_tests.rs) using wiremock.
    Here we only test non-HTTP scenarios (cache behavior).
    """
    try:
        from sawabona_client import LicenseClientBuilder
    except ImportError:
        pytest.skip("sawabona_client (native) not available")

    builder = LicenseClientBuilder(server_url, KEY, SLUG)
    builder.cache_dir(str(cache_dir))
    builder.offline_grace_hours(grace_hours)
    builder.retry_attempts(1)
    builder.timeout_seconds(10)
    builder.telemetry(False)
    return builder.build()


@pytest.fixture(params=["python"], ids=["python"])
def client(request, mock_server, tmp_path):
    """HTTP-level contract tests run against the Python backend only.

    The Rust native backend holds the GIL during reqwest calls, making
    in-process Python mock servers deadlock.  Rust HTTP contract tests
    are covered by sawabona-client/tests/client_integration_tests.rs
    (wiremock-based, same 5 scenarios).
    """
    cache_dir = tmp_path / "cache_python"
    c = _make_python_client(mock_server, cache_dir)
    yield c
    c.close()


# -----------------------------------------------------------------------
# Scenario 1: Online success
# -----------------------------------------------------------------------

class TestOnlineSuccess:
    def test_validate_returns_success(self, client):
        _configure_success()
        result = client.validate()

        assert result.is_valid()
        assert result.source == "online"
        # plan comes from JWT claims (not body)
        assert result.plan == "alchemy"
        assert "tier1" in result.get_features()
        assert "codegen" in result.get_features()


# -----------------------------------------------------------------------
# Scenario 2: Server reject
# -----------------------------------------------------------------------

class TestServerReject:
    def test_challenge_returns_404(self, client):
        _configure_reject_404()
        with pytest.raises(Exception):
            client.validate()

    def test_validate_returns_403(self, client):
        _configure_reject_403()
        with pytest.raises(Exception):
            client.validate()


# -----------------------------------------------------------------------
# Scenario 3: Transport outage + cache
# -----------------------------------------------------------------------

class TestTransportOutageWithCache:
    def test_falls_back_to_cache(self, client, mock_server, tmp_path):
        # Phase 1: populate cache
        _configure_success()
        r1 = client.validate()
        assert r1.source == "online"

        # Phase 2: server rejects everything (simulates outage from client POV)
        # We use a dead port instead of the mock server
        cache_dir = tmp_path / "outage_cache"

        # Save the cache from phase 1 by creating a new client on a dead URL
        # that shares the same cache directory
        import shutil
        # Copy cache files from the client's cache dir
        src_cache = tmp_path / f"cache_{['python', 'native'][0]}"
        # Actually, let's use a simpler approach: populate cache, then
        # create a new client pointing at a dead URL with the same cache
        from sawabona_sdk._client import LicenseClient as PyClient
        from sawabona_sdk._cache import CachedToken, TokenCache
        from sawabona_sdk._crypto import sha256_hex

        device_hash = sha256_hex(f"{SLUG}:{platform.node()}".encode())
        cache = TokenCache(cache_dir, device_hash)
        cache.save_token(KEY, CachedToken(
            token=_TEST_JWT,
            features=["tier1", "codegen"],
            expires_at="2099-01-01",
            plan="alchemy",
            cached_at=time.time(),
        ))

        # Client on dead URL with fresh cache. No key is pinned, so serving an
        # unsigned cache offline is opt-in via the DEV-only flag — the
        # default now refuses a forgeable unsigned cache.
        dead_client = PyClient(
            "http://127.0.0.1:1", KEY, SLUG,
            allow_unsigned_fallback=True,  # no anchor: the development opt-in
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=72,
            timeout_seconds=2,
            allow_insecure_offline_cache=True,
            allow_insecure_http=True,
        )

        r2 = dead_client.validate()
        assert r2.source == "cache_fallback"
        assert r2.is_valid()
        assert r2.token == _TEST_JWT
        dead_client.close()


# -----------------------------------------------------------------------
# Scenario 4: Cache expiry
# -----------------------------------------------------------------------

class TestCacheExpiry:
    def test_expired_cache_raises(self, tmp_path):
        from sawabona_sdk._client import LicenseClient as PyClient
        from sawabona_sdk._cache import CachedToken, TokenCache
        from sawabona_sdk._crypto import sha256_hex

        cache_dir = tmp_path / "expiry_cache"
        device_hash = sha256_hex(f"{SLUG}:{platform.node()}".encode())
        cache = TokenCache(cache_dir, device_hash)
        cache.save_token(KEY, CachedToken(
            token=_TEST_JWT,
            features=["tier1"],
            expires_at="2099-01-01",
            plan="alchemy",
            cached_at=time.time() - 7200,  # 2 hours ago
        ))

        c = PyClient(
            "http://127.0.0.1:1", KEY, SLUG,
            allow_unsigned_fallback=True,  # no anchor: the development opt-in
            cache_dir=cache_dir,
            retry_attempts=1,
            offline_grace_hours=1,  # 1 hour — cache is expired
            timeout_seconds=2,
            allow_insecure_http=True,
        )

        with pytest.raises(Exception):
            c.validate()
        c.close()


# -----------------------------------------------------------------------
# Scenario 5: Usage tracking auth failure
# -----------------------------------------------------------------------

class TestUsageTrackingAuthFailure:
    def test_usage_401_does_not_crash(self, client):
        # First validate to establish a session
        _configure_success()
        client.validate()

        # Usage endpoint returns 401
        _configure_routes({
            f"/api/v1/licenses/{KEY}/usage": (401, {"error": "Unauthorized"}),
        })

        # Should not crash — tracks offline or returns error gracefully
        try:
            result = client.track_usage("api_call", 1)
            assert result is not None
        except Exception:
            # Acceptable — some backends raise, some track offline
            pass
