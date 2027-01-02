# sawabona-sdk (Python)

Python client for the [Sawabona](https://sawabona.dev) licensing engine:
validate a licence over HTTPS, gate features on what it grants, track usage,
and read the offline licence token a machine with no network holds.

The package carries a small native extension that binds `sawabona-proof`, the
same geometric-proof kernel the engine uses, so the proof is byte-identical
rather than a reimplementation kept in step by hand.

## Installation

```sh
pip install sawabona-sdk
```

**Python:** 3.12, 3.13 and 3.14. Wheels are published for x86_64 Linux
(manylinux), x86_64 Windows and macOS (Apple Silicon and Intel); one wheel per
platform serves all three versions (it is built against Python's stable ABI).

**From source** (another platform, or a checkout): a Rust toolchain; `pip`
fetches `maturin`, the build backend, by itself. A checkout builds beside the
engine, whose proof kernel the native extension compiles in:

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-py.git
cd sawabona-sdk-py && pip install .
```

**Dependencies:** `httpx` (the HTTP client) and `cryptography` (Ed25519
verification).

**To work on the SDK itself**, install it editable with its test tools:

```sh
cd sawabona-sdk-py && pip install -e ".[dev]" && pytest
```

**Licence:** Apache-2.0. The SDK ships inside your product, and the licence
grants you the rights to do that.

## Quick start

```python
from sawabona_sdk import LicenseClient

with LicenseClient(
    "https://api.sawabona.dev",
    "saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
    "my-product",
) as client:
    result = client.validate()
    print(result.is_valid())      # True
    print(result.features)        # ["pro", "export"]

    if client.has_feature("pro"):
        print("Pro features enabled")
```

The licence key and the product slug are yours. `https://api.sawabona.dev` is
the engine Sawabona hosts, and its signing key is built into the SDK, so there
is nothing to configure. A self-hosted engine signs with its own key, which you
pin (see "Trust and production" below).

### Using the builder

```python
from sawabona_sdk import LicenseClientBuilder

# A self-hosted engine's public key, from its GET /api/v1/catalog/public-key
# (see below). The hosted engine needs none.
PUBKEY_B64 = "<public_key_b64>"

client = (
    LicenseClientBuilder(
        "https://licence.example.com",
        "saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
        "my-product",
    )
    .cache_dir("/tmp/my-cache")
    .offline_grace_hours(24)
    .retry_attempts(5)
    .timeout_seconds(15)
    .trusted_key("ed25519-catalog-1", PUBKEY_B64)   # verify entitlements (see below)
    .build()
)

result = client.validate()
client.close()
```

### Trust and production

`validate()` also returns a **signed entitlement**: an Ed25519 envelope the SDK
verifies against a **trust anchor**, a public key compiled into your program.
This is the real client-side integrity check (the `token` JWT is HS256 and
cannot be verified without the server secret), and it is **verified again when
the cache is read**, so a forged offline cache entry is rejected too. Signed
entitlements are required **everywhere by default**, not only in production.

- **The hosted engine needs no pinning.** For a URL whose host is
  `api.sawabona.dev`, the SDK trusts the hosted engine's key, which it carries
  as `HOSTED_TRUST_ANCHORS` in `sawabona_sdk/_client.py`. It is built in rather
  than fetched because a licence's adversary is the machine's own user, who can
  install a certificate authority and answer in the engine's place: a key the
  program obtains at run time anchors nothing.
- **A self-hosted engine: pin its key.** For any other host nothing is built
  in, and a client with no key is refused when it is built, with a
  `ValueError` that says how to fix it. Read the key once from
  `GET https://<engine>/api/v1/catalog/public-key`
  (`{"public_key_b64": "...", "kid": "..."}`) and embed it as a constant, as
  below. A key you pin for the hosted engine is added to the built-in one.

```python
from sawabona_sdk import LicenseClientBuilder

client = (
    LicenseClientBuilder(url, key, "my-product")
    .trusted_key("ed25519-catalog-1", PUBKEY_B64)   # pin current + next for rotation
    .build()
)
# or directly: LicenseClient(url, key, "my-product", trusted_keys={"ed25519-catalog-1": PUBKEY_B64})
```

- **Verification is fail-closed.** A bad signature, an unknown `kid`, an
  expired entitlement, another product, machine, challenge or licence key, **or
  a response with no signed entitlement at all** (a downgrade attempt) is a
  `LicenseInvalidError`. The SDK never falls back to the unsigned body or to a
  cache it cannot verify, and `features`, `plan`, `tier` and `tenant_id` come
  from the **verified** entitlement.
- **Development opt-ins**, set in code, for a local engine that does not sign:
  `allow_unsigned_fallback` accepts an unsigned online answer (TLS trust, and
  it lets a client with no trust anchor be built), `allow_insecure_offline_cache`
  serves an unsigned offline cache, `allow_insecure_http` accepts `http://` to
  a loopback address. **Each is refused when the client is built in
  production.**
- **`SAWABONA_ENVIRONMENT` is the only variable the SDK reads** to learn where
  it runs: `production`, `prod` or `staging` (trimmed, any case) is production;
  unset or empty is not. `ENVIRONMENT` and `NODE_ENV` belong to your
  application and mean nothing to the SDK.

## API reference

### `LicenseClient(server_url, license_key, product_slug, **kwargs)`

| Parameter | Default | Description |
|---|---|---|
| `cache_dir` | `~/.sawabona_license_cache` | Local cache directory (a `Path`) |
| `offline_grace_hours` | `72` | Hours a cached validation may stand in for the server |
| `retry_attempts` | `3` | Validation attempts before giving up |
| `timeout_seconds` | `10` | HTTP timeout per request |
| `trusted_keys` | none | Pinned Ed25519 keys, `{kid: public_key_b64}`, added to the built-in key of the hosted engine (`api.sawabona.dev`). Required for any other host. An entitlement that does not verify is refused |
| `require_signed` | — | Deprecated. Signed entitlements are always required; `False` is ignored with a `DeprecationWarning` |
| `allow_unsigned_fallback` | `False` | Development only, refused in production. Accept an unsigned online answer, and build a client with no trust anchor. Never serves an unsigned offline cache |
| `allow_insecure_http` | `False` | Development only, refused in production. Accept an `http://` URL, to a loopback address only. Needed for a local engine |
| `private_network_hosts` | none | Host names reachable only over a private network that encrypts its own traffic, such as a hosting platform's internal network. `http://` to one of them is accepted, production included; the URL's host must match a name exactly. The builder's `.private_network_host(host)` adds one |
| `allow_insecure_offline_cache` | `False` | Development only, refused in production. Serve an unsigned offline cache |
| `tenant_id`, `enable_telemetry` | — | Deprecated. Accepted so existing callers keep running, ignored, and each raises a `DeprecationWarning`. The same goes for the builder's `.tenant_id()` and `.telemetry()` |

Any URL other than `https://` is refused with `ValueError` when the client is
built, as is a URL carrying user information (`user@host`). Redirects are not
followed.

`LicenseClientBuilder(server_url, license_key, product_slug)` takes the same
settings through `.cache_dir()`, `.offline_grace_hours()`, `.retry_attempts()`,
`.timeout_seconds()`, `.trusted_key(kid, public_key_b64)`,
`.allow_unsigned_fallback()`, `.allow_insecure_offline_cache()`,
`.allow_insecure_http()` and `.private_network_host(host)`, then `.build()`.

#### Methods

| Method | Returns | Description |
|---|---|---|
| `validate()` | `ValidationResult` | Validate the licence with the engine, retrying on failure. Only when the engine cannot be reached does it fall back to the cache (see "Offline support"). Raises `LicenseInvalidError` on a refusal, `SawabonaError` when neither the engine nor a usable cache answered |
| `has_feature(name)` | `bool` | Whether the last validation granted this feature |
| `gateway_headers()` | `dict[str, str]` | What to send a gateway with the key, when its product asks for a proof from the device ([below](#a-gateway-that-asks-for-the-device)) |
| `features()` | `list[str]` | The features the last validation granted |
| `track_usage(event_type, quantity=1, metadata=None)` | `UsageTrackingResult` | Send a usage event. When the engine cannot be reached, the event is kept locally and replayed later (`status` `"offline"`). `metadata` is accepted and not sent |
| `check_quota(event_type, quantity=1)` | `bool` | Optimistic local pre-check against the **signed** limit, minus usage buffered offline. Needs a pinned key and a cached entitlement, else `False`. It does not see what the engine already counted this period; the engine's `quota_exhausted` refusal on `track_usage` is the decision |
| `take_dropped_usage()` | `list[DroppedUsage]` | Buffered events the engine refused for good (`quota_exhausted`) and the SDK removed from the buffer. Each is returned once |
| `invalidate_cache()` | `None` | Drop the licence and delete its cache files. Raises `OSError` if a file could not be removed; the licence is dropped either way |
| `close()` | `None` | Close the HTTP connection pool. `with LicenseClient(...) as client:` calls it for you |

### `ValidationResult`

| Attribute | Type | Description |
|---|---|---|
| `status` | `str` | `"success"` on a valid licence |
| `token` | `str` | The engine's JWT, sent as the bearer of usage calls |
| `features` | `list[str]` | Enabled feature flags |
| `plan` | `str \| None` | The plan's slug |
| `tier` | `str \| None` | The plan's commercial level (`tier0` to `tier3`). Several products' plans can share one tier, so read `plan` to know which plan it is |
| `plan_name` | `str \| None` | The plan's display name |
| `tenant_id` | `str \| None` | The licence's tenant, only from a verified signed entitlement; `None` otherwise |
| `environment` | `str \| None` | `"live"` or `"test"`, as the engine reports the key. A test key in a production build validates; read this to catch it |
| `source` | `str` | `"online"` or `"cache_fallback"` |
| `device_count` | `int \| None` | Current device count |
| `device_limit` | `int \| None` | Maximum devices allowed |

`is_valid()` and `has_feature(name)` are helpers on the result.

### `UsageTrackingResult`

| Attribute | Type | Description |
|---|---|---|
| `status` | `str` | The engine's status, or `"offline"` when the event was kept locally |
| `message` | `str` | Status message |
| `current_usage` | `int \| None` | Current usage count |
| `usage_limit` | `int \| None` | Usage limit |

## Offline support

The SDK caches its last successful validation locally (JSON files in
`cache_dir`, written `0600` in a `0700` directory). When the engine cannot be
reached after every retry:

1. `validate()` serves the cached result, with `source` `"cache_fallback"`,
   only if it is younger than `offline_grace_hours` **and** its signed
   entitlement verifies again against a trust anchor (signature, expiry,
   product, machine and licence key). An unsigned cache is never served.
2. Usage events are kept locally and **replayed to the engine on the next
   successful `track_usage`**, each under the idempotency key it was first sent
   with, so the engine neither undercounts nor counts twice. The buffer is
   bounded by `SAWABONA_OFFLINE_USAGE_MAX_EVENTS` (default 256), both in
   distinct event types and in buffered events per type; beyond it
   `track_usage` raises `SawabonaError` rather than drop an event silently.
3. `check_quota()` reads the limit from the verified entitlement, never from
   the cache file's own numbers.

**When the allowance is used up.** The engine answers `429` with
`reason: "quota_exhausted"` and a `resets_at` date. That event can never be
counted: sent again it is refused again, and sent after the reset it would be
charged to the wrong period. So the SDK does not keep it:

- a live `track_usage()` raises `UsageQuotaExhaustedError` (a `SawabonaError`)
  with `.reason` and `.resets_at`, and does not buffer the event;
- a buffered event refused this way during replay is removed from the buffer
  and never sent again. `take_dropped_usage()` returns it as a `DroppedUsage`
  (`event_type`, `units`, `idempotency_key`, `reason`, `resets_at`).

A `429` without a `reason` is the engine's request throttle. A buffered event
it refuses stays in the buffer and is retried later with the same key, as after
a network error.

A refused licence stays refused. When the engine denies the licence, or the
SDK rejects a cached entitlement, the client clears its token and features
first, so `has_feature()` answers `False` at once. It then deletes the cache
files. Until an online validation succeeds, this client does not read the cache
again: `validate()` gets no offline fallback and `check_quota()` returns
`False`. If the files could not be deleted, the refusal you catch carries the
`OSError` in `cache_cleanup_error`; it does not replace the refusal.

When neither the engine nor a cache this client would serve answers,
`validate()` raises `SawabonaError` and the features of an earlier success are
dropped too; usage tracked meanwhile is kept locally and sent after the next
successful validation.

`allow_insecure_offline_cache=True` (development only, refused in production)
serves a cached token without a signature check. It still refuses a token past
its `exp`, and a token whose payload it cannot read.

## A gateway that asks for the device

A product can require the geometric proof from its holder's device, and its
gateway then refuses a key that comes alone. The device proves itself to the
engine once; the engine's signed answer, good for a day, says so, and the
gateway checks the signature by itself:

```python
response = httpx.get(url, headers={"X-API-Key": key, **client.gateway_headers()})
```

Call it for every request. It costs nothing until the answer is about to end,
and then proves the device again. What it returns opens the gateway together
with the key: keep both out of logs.

## A machine with no network: the offline token

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where the
plan allows). `verify_offline_token` reads it with the bytes, the pinned keys
and the clock, and opens no connection.

```python
from pathlib import Path
from sawabona_sdk import OfflineTokenRefused, TrustedKeys, verify_offline_token

# Pinned in the build: the vendor's registered key, or the engine's catalogue
# key (GET /api/v1/catalog/public-key). Pin the next one beside the current one
# before a rotation.
KEYS = TrustedKeys.from_pins({"ed25519-catalog-1": PUBKEY_B64})

try:
    licence = verify_offline_token(Path("licence.json").read_bytes(), KEYS, "my-product")
except OfflineTokenRefused as refused:
    if refused.reason == "offline_token_expired":
        ...  # ask for a new file
    raise
print(licence.plan_slug, licence.expires_at, licence.scope)
```

The keys are passed in code. Never read them from a file or the environment the
holder controls, and never fetch them: a key the program obtains at run time is
no anchor on a machine its holder owns.

The checks run in this order, and the first failure is raised as
`OfflineTokenRefused` (a `SawabonaError`) with a stable `.reason`, never
reworded, and a `.message` to show:

| Check | `reason` when it fails |
|---|---|
| At most 64 KiB, UTF-8 JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, canonical base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| The payload strict JSON the same way, every field present with its type (`metadata` an object of strings, `quantity` and `max_activations` whole numbers of at least 1), `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ` | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `OfflineLicence` carries `kid`, `license_id`, `license_key_hash`,
`tenant_id`, `product_slug`, `plan_slug`, `tier`, `issued_at` and `expires_at`
(aware UTC datetimes), `scope`: `None` means the whole product, a tuple names
what of it the licence covers, in the vendor's words, `metadata`: facts in the
vendor's words such as the application's name (empty when there are none),
`quantity`: how many units were bought, such as committers (`None` when the
licence sells none), and `max_activations`: how many machines the licence may
run on, the engine's "Max activations" (`None` when the token states no
ceiling, as tokens issued before the field do). The SDK counts nothing against
either. `now=` takes unix seconds, for a test.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `max_activations` keeps its own count.

`import sawabona_sdk` loads no HTTP client: `httpx` is imported the first time
`LicenseClient` or `LicenseClientBuilder` is reached, never by the verifiers.

Every Sawabona SDK checks itself against the same Known-Answer Test, which the
engine signs:
[`offline_token_kat.json`](https://docs.sawabona.dev/security/offline_token_kat.json).

## Billing management (server-side)

**Never in the browser, never in a shipped app.** `sawabona_sdk.billing.BillingClient`
authenticates with an engine **API key**, which can manage the subscription of
every customer on your account. It belongs on your own backend only. Everything
else in this package runs inside your application on your customers' machines
and holds only a licence key; this client is the exception, which is why
`import sawabona_sdk` does not load it.

Your customer portal calls your backend, and your backend calls this:

```python
import os

from sawabona_sdk.billing import BillingClient

with BillingClient("https://api.sawabona.dev", os.environ["SAWABONA_API_KEY"]) as billing:
    caps = billing.payment_capabilities(provider="paddle")
    sub = billing.subscription("tenant-42", provider="paddle")
    if sub.can_cancel and caps.cancels_at_period_end:
        change = billing.cancel_subscription("tenant-42", provider="paddle")
        # change.status == "canceling": access continues until change.current_period_end
    portal = billing.billing_portal_url(
        "tenant-42", return_url="https://app.example.com/account", provider="paddle"
    )
    # None: the tenant has no subscription to manage at this provider
```

| Method | Engine endpoint | Returns |
|---|---|---|
| `payment_capabilities(provider=, tenant=None)` | `GET /api/v1/payment-capabilities` | `PaymentCapabilities` |
| `subscription(tenant, provider=)` | `GET /api/v1/subscription` | `Subscription` |
| `cancel_subscription(tenant, provider=)` | `POST /api/v1/subscription/cancel` | `RenewalChange` (`status="canceling"`) |
| `resume_subscription(tenant, provider=)` | `POST /api/v1/subscription/resume` | `RenewalChange` (`status="active"`) |
| `change_plan(tenant, plan_slug, billing_interval=, provider=)` | `POST /api/v1/subscription/plan` | `PlanChange` (`effective` is `immediately` or `at_renewal`) |
| `billing_portal_url(tenant, return_url=, provider=)` | `POST /api/v1/billing-portal` | the portal URL, or `None` |

- `provider` is required on every call and has no default: an account can sell
  through more than one provider.
- Cancelling stops renewals; the customer keeps access until the end of the
  period already paid for, and `resume_subscription` undoes it until then.
- A refusal raises `BillingRefusedError`, with `status`, `reason` (the engine's
  stable code, or `None`) and `message`. A call that got no answer raises a
  plain `SawabonaError`, so "you cannot do that" and "try again" stay apart.
- Dates (`current_period_end`, `effective_at`) are RFC 3339 strings, as the
  engine sent them.
- The constructor refuses an empty key, a URL carrying user information
  (`user@host`), and any URL other than `https://` except plain `http://` to a
  loopback address. Even that is refused when `SAWABONA_ENVIRONMENT` is
  `production`, `prod` or `staging`. Redirects are not followed.

## One-call check at start-up

`validate_license(product_id, license_key, server_url, *, trusted_keys=None,
timeout=10.0, online_only=False, mock_env_var=None)` builds a client, validates
once, closes it and returns the `ValidationResult`. It raises
`LicenseInvalidError` when the licence is refused and `SawabonaError` when the
engine could not be reached or no client could be built. `trusted_keys` takes
`{kid: public_key_b64}` as the builder does; `online_only=True` is the
development opt-in `allow_unsigned_fallback`, refused in production.

`mock_env_var` names a variable of your own: when it is set to `1`, `true` or
`yes`, no request is made and a valid result with `source="mock"` is returned,
for test harnesses. That shortcut is honoured only when `SAWABONA_ENVIRONMENT`
is `development`, `dev`, `local`, `test`, `testing` or `ci`; anywhere else it
raises `SawabonaError`. A program that needs features or usage afterwards keeps
its own `LicenseClient` instead.

## Error handling

```python
from sawabona_sdk import LicenseInvalidError, SawabonaError

try:
    result = client.validate()
except LicenseInvalidError as exc:
    print("License is invalid, expired, or revoked:", exc.reason, exc.detail)
    if exc.cache_cleanup_error is not None:
        print("Cache files could not be deleted:", exc.cache_cleanup_error)
except SawabonaError:
    print("Server unreachable after all retries and no usable cache")
```

`LicenseInvalidError` carries `status_code`, `detail` (the engine's sentence,
such as "Activation limit reached (3/3). Deactivate a device first.") and
`reason` (the engine's stable code); each is `None` when the engine did not
send it. Every refusal is a `SawabonaError`, which subclasses `RuntimeError`,
so code that catches `RuntimeError` keeps working. A configuration the client
must refuse (a non-HTTPS URL, no trust anchor, a development opt-in in
production) raises `ValueError` when it is built.

For the offline grace period and the cache's integrity seal, see the
[License Service Guide — Offline Mode](https://docs.sawabona.dev/guides/LICENSE-SERVICE-GUIDE/#offline-mode-client-side).

## Environment variables

| Variable | Effect |
|---|---|
| `SAWABONA_ENVIRONMENT` | `production`, `prod` or `staging` (trimmed, any case) is production: every development opt-in (`allow_unsigned_fallback`, `allow_insecure_offline_cache`, `allow_insecure_http`, and the billing client's loopback `http://`) is refused. The only variable read for this; `ENVIRONMENT` and `NODE_ENV` are not. `validate_license`'s `mock_env_var` shortcut also needs it to name a local environment (see above) |
| `SAWABONA_OFFLINE_USAGE_MAX_EVENTS` | Bound of the offline usage buffer: distinct event types, and events per type (default 256) |
| `SAWABONA_SDK_BACKEND` | Unset, or `python`: the client in this package. `native` asks for the separate `sawabona_client` module (not published, and the name is not reserved on PyPI — so it is imported only when asked for by name, and if it is absent the default client is used and the log says so). `sawabona_sdk.BACKEND` and `BACKEND_REASON` say which client is in use |

## Security

- Cache files use atomic writes (`tempfile` + `os.replace`) to prevent corruption from concurrent access
- Cache files are written `0600` and the cache directory `0700` (best-effort on Windows); this filesystem restriction is the *effective* local control
- Server JSON responses are validated before they are read (a `SawabonaError` instead of a `KeyError`)
- Challenge seed values are validated within u64 range before cryptographic operations
- Cache integrity failures are logged and the corrupted cache is cleared

### Integrity model (read this)

- **Entitlements are verified with Ed25519** against the built-in hosted key
  or the key you pin (see "Trust and production"). This is the real
  client-side integrity anchor, online **and on cache load**: a forged offline
  cache does not pass. A bad signature is a denial.
- **The `token` JWT is HS256 (symmetric)** and is *not* verified client-side
  (the SDK holds no secret, and must not). Only under the development opt-in
  `allow_unsigned_fallback` do `features` and `plan` come from the JWT payload
  over **TLS** (defence in depth, not a signature check).
- **The cache HMAC seal is tamper-EVIDENCE, not tamper-PROOF** (its key can be
  rebuilt on the machine). It catches accidental corruption and copies between
  machines; the **Ed25519 re-verification on cache load is the real anti-tamper
  control**.

## License

Apache-2.0. The `LICENSE` and `NOTICE` files are included in every wheel and in
the source distribution.
