# sawabona-sdk 0.2.0

The first release of the Sawabona Python SDK.

It is not on PyPI: build it from a checkout, cloned beside the engine, whose
`sawabona-proof` kernel the native extension compiles in.

```bash
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-py.git
cd sawabona-sdk-py && pip install .
```

## What it does

- **Validate a licence** against a Sawabona engine over HTTPS
  (`LicenseClient`, `LicenseClientBuilder`): the challenge, the geometric
  proof, then `validate()`, retried with backoff. The proof is computed by the
  native `sawabona-proof` kernel, the same one the engine uses.
- **Verify the signed entitlement** (Ed25519), everywhere and by default.
  The hosted engine's key (`api.sawabona.dev`, `ed25519-catalog-1`) is built
  in; a self-hosted engine's key is pinned in your build, and a client with no
  trust anchor is refused when it is built. An entitlement that does not
  verify, or one issued for another product, machine, challenge or licence
  key, is refused, and a response with no entitlement at all is refused too.
  The development opt-ins (`allow_unsigned_fallback`,
  `allow_insecure_offline_cache`, `allow_insecure_http`) are refused when
  `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging`, the only
  variable the SDK reads for this.
- **Work through an outage**: the last validation is cached, and served only
  while it is younger than `offline_grace_hours` and its entitlement verifies
  again. Usage tracked offline is kept on disk and replayed under its original
  idempotency key.
- **Track usage** (`track_usage`) and pre-check a signed limit
  (`check_quota`). An allowance used up (`429` `quota_exhausted`) raises
  `UsageQuotaExhaustedError` and the event is not kept; buffered events refused
  that way are returned by `take_dropped_usage()`.
- **Read an offline licence token with no network** (`verify_offline_token`):
  eight checks in a fixed order, each refusal a stable `reason` code, the
  payload returned as `OfflineLicence`, including `scope`, `metadata`,
  `quantity` and `max_activations` (the machine ceiling the engine signs).
  `import sawabona_sdk` loads no HTTP client.
- **Verify an entitlement without a client** (`verify_entitlement`,
  `TrustedKeys`, `license_key_digest`).
- **Manage subscriptions from your server** (`sawabona_sdk.billing.BillingClient`):
  read, change plan, cancel at period end, resume, payment capabilities and
  the provider's billing portal; a refusal is `BillingRefusedError`.

## Platforms

CPython 3.12, 3.13 and 3.14. The native extension is built against Python's
stable ABI, so one build serves all three. Building from a checkout needs a
Rust toolchain; `pip` fetches `maturin`, the build backend, by itself.

## Requirements

`httpx>=0.27.0` and `cryptography>=42.0`.

## Deprecated

`tenant_id` and `enable_telemetry` (and the builder's `.tenant_id()` and
`.telemetry()`) are accepted, ignored, and raise a `DeprecationWarning`.

## Licence

Apache-2.0.
