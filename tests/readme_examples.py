"""Run every ```python block of the Python SDK README, in order, against a fake
engine served through httpx.MockTransport. Nothing leaves the machine.

Usage: python -I tests/readme_examples.py README.md

The README's own text runs, with four substitutions a reader makes too:
- `"<public_key_b64>"` becomes the fake engine's public key;
- the hosted engine's built-in key becomes the fake engine's key too, since the
  fake engine answers for `api.sawabona.dev`;
- `url` / `key` (used in the entitlement block) are defined beforehand;
- `licence.json` is an offline token the fake engine signed for "my-product".
Before the error-handling block, `client` is a fresh client and the fake engine
refuses the key, so the LicenseInvalidError branch is the one exercised.
"""
import base64
import json
import os
import re
import sys
import tempfile
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import sawabona_sdk
import sawabona_sdk._client
from sawabona_sdk import license_key_digest

SK = Ed25519PrivateKey.generate()
PUB = base64.b64encode(SK.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
KID = "ed25519-catalog-1"
STATE = {"deny": False, "calls": []}


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(claims):
    return f"{b64u(json.dumps({'alg':'HS256','typ':'JWT'}).encode())}.{b64u(json.dumps(claims).encode())}.{b64u(b'x')}"


def sign(payload):
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return {"schema_version": 1, "kid": KID, "payload_b64": base64.b64encode(raw).decode(),
            "signature": base64.b64encode(SK.sign(raw)).decode()}


def engine(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    STATE["calls"].append(f"{request.method} {request.url.host}{path}")
    body = json.loads(request.content or b"{}")
    if path == "/api/v1/geometric-proof/challenge":
        if STATE["deny"]:
            return httpx.Response(403, json={"status": 403, "message": "Licence revoked", "reason": "license_revoked"})
        return httpx.Response(200, json={"challenge_id": "ch-readme-1", "seed": 42,
                                         "ops": [{"op_type": "translate", "params": {"x": 10}}],
                                         "expires_at": "2099-01-01T00:00:00Z"})
    if path == "/api/v1/licenses/validate":
        now = int(time.time())
        claims = {"schema_version": 1, "token_type": "entitlement_v1", "kid": KID,
                  "license_id": "11111111-1111-1111-1111-111111111111", "tenant_id": "default-tenant",
                  "product_slug": body["product_slug"], "plan": "pro", "plan_name": "Pro", "tier": "tier2",
                  "features": ["pro", "export"], "jti": "j1", "iat": now, "nbf": now, "exp": now + 3600,
                  "device_hash": body["device_fingerprint"], "challenge_nonce": "ch-readme-1",
                  "license_key_digest": license_key_digest(body["license_key"])}
        token = jwt({"sub": "x", "plan": "pro", "features": ["pro", "export"], "exp": now + 3600})
        return httpx.Response(200, json={"token": token, "expires_at": "2099-01-01T00:00:00Z",
                                         "device_count": 1, "device_limit": 3, "environment": "live",
                                         "signed_entitlement": sign(claims)})
    if path == "/api/v1/licenses/usage":
        return httpx.Response(200, json={"status": "ok", "message": "recorded", "current_usage": 1, "usage_limit": 100})
    # The billing endpoints, for the server-side block. Only an engine API key
    # reaches them.
    if path.startswith("/api/v1/") and request.headers.get("Authorization", "").startswith("ApiKey "):
        end = "2099-01-01T00:00:00Z"
        if path == "/api/v1/payment-capabilities":
            flags = ("hosted_checkout", "one_off_checkout", "billing_portal", "states_period_end",
                     "mobile_money", "owns_prices", "emails_receipt", "changes_plan_in_place",
                     "meters_usage", "bills_plan_change_now", "cancels_at_period_end",
                     "resumes_cancellation")
            return httpx.Response(200, json={**{f: True for f in flags}, "price_id_example": "pri_01"})
        if path == "/api/v1/subscription":
            return httpx.Response(200, json={
                "provider": request.url.params["provider"], "plan_slug": "pro", "plan_name": "Pro",
                "status": "active", "renews": True, "current_period_end": end, "can_cancel": True,
                "can_resume": False, "can_change_plan": True, "plan_change_billed_now": True,
                "billing_portal": True})
        if path == "/api/v1/subscription/cancel":
            return httpx.Response(200, json={"status": "canceling", "renews": False, "current_period_end": end})
        if path == "/api/v1/billing-portal":
            return httpx.Response(404, json={"error": "No subscription to manage", "reason": "no_subscription"})
    return httpx.Response(404, json={"message": "not found"})


_Real = httpx.Client


class FakeEngineClient(_Real):
    def __init__(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(engine)
        super().__init__(*a, **kw)


httpx.Client = FakeEngineClient


def offline_token(path):
    now = int(time.time())
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    payload = {"schema_version": 1, "token_type": "offline_license_token_v1",
               "license_id": "22222222-2222-2222-2222-222222222222", "license_key_hash": "ab" * 32,
               "tenant_id": "default-tenant", "product_slug": "my-product", "plan_slug": "pro",
               "tier": "tier2", "issued_at": iso(now - 60), "expires_at": iso(now + 86400),
               "scope": None, "metadata": {}, "quantity": None, "max_activations": 3}
    open(path, "w").write(json.dumps(sign(payload)))


def main(readme):
    text = open(readme, encoding="utf-8").read()
    blocks = re.findall(r"```python\n(.*?)```", text, re.S)
    work = tempfile.mkdtemp(prefix="sawreadme-")
    os.chdir(work)
    offline_token("licence.json")
    # The billing block reads its engine API key from the environment, as a
    # server would.
    os.environ.setdefault("SAWABONA_API_KEY", "sk_readme_billing")
    sawabona_sdk._client.HOSTED_TRUST_ANCHORS = {KID: PUB}
    ns = {"url": "https://api.sawabona.dev",
          "key": "saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1"}
    print(f"sawabona_sdk {sawabona_sdk.__version__} from {sawabona_sdk.__file__}; {len(blocks)} blocks")
    failures = 0
    for i, src in enumerate(blocks, 1):
        src = src.replace('"<public_key_b64>"', repr(PUB))
        if "except LicenseInvalidError" in src:
            STATE["deny"] = True
            ns["client"] = sawabona_sdk.LicenseClient(ns["url"], ns["key"], "my-product", retry_attempts=1)
        if "PUBKEY_B64" in src and "PUBKEY_B64" not in ns:
            ns["PUBKEY_B64"] = PUB
        STATE["calls"].clear()
        print(f"--- block {i}: {src.strip().splitlines()[0][:70]}")
        try:
            exec(compile(src, f"README block {i}", "exec"), ns)
            print(f"    ok; engine calls: {STATE['calls']}")
        except Exception as exc:
            failures += 1
            print(f"    FAILED: {type(exc).__name__}: {exc}")
    sys.exit(1 if failures else 0)


main(sys.argv[1])
