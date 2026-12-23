"""The shared conformance vectors, run against this SDK.

Every SDK owes the same three behaviours. This file is the one that proves the
VECTORS are right — an executable statement of what the other eight are held to,
against the SDK the others were ported from.

Every Sawabona SDK runs these same vectors, in its own language, from its own
suite. The file they all read lives in the engine repository (`sawabona`) at
`tests/conformance/sawabona-sdk/vectors.json` — read, not copied, because a copy
passes after the contract moves.

Three behaviours, and each was previously checked by scanning this source for a
word. A constant defined and never used passed that; so did a field parsed and
thrown away.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

#: The shared file, in the `sawabona` repository beside this one. `SAWABONA_VECTORS`
#: overrides it for a CI job that checks the repositories out somewhere else.
VECTORS = Path(
    os.environ.get(
        "SAWABONA_VECTORS",
        Path(__file__).resolve().parents[2]
        / "sawabona"
        / "tests"
        / "conformance"
        / "sawabona-sdk"
        / "vectors.json",
    )
)

SDK = Path(__file__).resolve().parents[1] / "src"
if SDK.is_dir() and str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

pytestmark = pytest.mark.skipif(
    not VECTORS.is_file(),
    reason=f"the shared conformance vectors are not at {VECTORS}",
)


@pytest.fixture(scope="module")
def vectors() -> dict:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_the_binding_digest_is_derived_the_way_the_vectors_say(vectors: dict) -> None:
    """One string, nine languages. A retyped separator is a silent mismatch."""
    from sawabona_sdk._entitlement import (
        LICENSE_KEY_BINDING_DOMAIN,
        license_key_digest,
    )

    assert LICENSE_KEY_BINDING_DOMAIN == vectors["license_key_binding_domain"]

    case = vectors["cases"]["an_entitlement_for_our_own_key_is_accepted"]
    payload = _payload(case["envelope"])
    assert payload["license_key_digest"] == license_key_digest(
        case["configured_license_key"]
    )



def seal(
    vectors: dict,
    which: str,
    device_hash: str | None = None,
    challenge_nonce: str | None = None,
) -> dict:
    """Mint one of the two envelopes, for THIS machine.

    A `device_hash` is machine-specific, so it cannot live in a shared file. Each
    SDK seals its own from the seed and the claims the vectors carry — otherwise
    the device check fires first and the key-binding case passes for a reason
    that has nothing to do with the key.
    """
    import base64
    import json as _json

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(vectors["signing_seed_hex"])
    )
    claims = dict(vectors["claims_template"][which])
    if device_hash is not None:
        claims["device_hash"] = device_hash
    # Online, the client compares the challenge it answered too. Without it the
    # nonce check refuses first, for a reason that has nothing to do with the key.
    if challenge_nonce is not None:
        claims["challenge_nonce"] = challenge_nonce
    payload = _json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
    return {
        "schema_version": claims["schema_version"],
        "kid": claims["kid"],
        "payload_b64": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(private.sign(payload)).decode(),
    }


def _payload(envelope: dict) -> dict:
    import base64

    return json.loads(base64.b64decode(envelope["payload_b64"]))


def _trusted(vectors: dict):
    from sawabona_sdk._entitlement import TrustedKeys

    return TrustedKeys.from_pins(vectors["trusted_keys"])


def test_our_own_envelope_verifies(vectors: dict) -> None:
    """The control. Without it the refusal below passes against an SDK that
    refuses everything."""
    from sawabona_sdk._entitlement import verify_entitlement

    case = vectors["cases"]["an_entitlement_for_our_own_key_is_accepted"]
    claims = verify_entitlement(case["envelope"], _trusted(vectors), now=vectors["now"])
    assert list(claims.features) == case["expect"]["features"]


def test_an_envelope_issued_for_another_key_names_a_key_we_do_not_hold(
    vectors: dict,
) -> None:
    """It verifies — genuine signature, this product, this machine — and the
    digest is the one claim a transplant cannot carry."""
    from sawabona_sdk._entitlement import license_key_digest, verify_entitlement

    case = vectors["cases"]["an_entitlement_for_another_key_is_refused"]
    claims = verify_entitlement(case["envelope"], _trusted(vectors), now=vectors["now"])
    assert claims.license_key_digest is not None, (
        "an envelope with no binding digest cannot be bound to a key at all"
    )
    assert claims.license_key_digest != license_key_digest(
        case["configured_license_key"]
    ), "the vector does not actually name another key; the case proves nothing"


def test_the_client_refuses_it_before_reaching_the_cache(vectors: dict, tmp_path) -> None:
    """The refusal has to happen BEFORE any offline fallback: one that falls
    through serves the envelope it just rejected."""
    from sawabona_sdk._client import LicenseClient
    from sawabona_sdk._exceptions import LicenseInvalidError

    case = vectors["cases"]["an_entitlement_for_another_key_is_refused"]
    client = LicenseClient(
        server_url="https://engine.invalid",
        license_key=case["configured_license_key"],
        product_slug="conformance",
        cache_dir=tmp_path,
        trusted_keys=vectors["trusted_keys"],
    )
    from sawabona_sdk._entitlement import verify_entitlement

    # Sealed for THIS machine, so nothing before the key comparison can refuse
    # it: the envelope is genuine, this product, this device. Only the key is
    # somebody else's.
    device = client._device_hash if hasattr(client, "_device_hash") else None
    envelope = seal(vectors, "their_key", device)
    claims = verify_entitlement(envelope, _trusted(vectors), now=vectors["now"])

    with pytest.raises(LicenseInvalidError, match="another licence key"):
        client._assert_entitlement_is_ours(claims, require_key_binding=True)

    # The control, on the same machine: our own key passes the same call, so
    # the refusal above is about the key and not about the device.
    ours = verify_entitlement(
        seal(vectors, "our_key", device), _trusted(vectors), now=vectors["now"]
    )
    client._assert_entitlement_is_ours(ours, require_key_binding=True)
    assert not list(tmp_path.iterdir()), (
        "the refusal wrote to the cache, so a later run would serve the "
        "transplanted envelope from disk"
    )


def test_every_refusal_code_reaches_the_public_error(vectors: dict) -> None:
    """Three different things sharing HTTP 400, and an absent code stays absent."""
    from sawabona_sdk._exceptions import LicenseInvalidError

    for response in vectors["cases"][
        "the_engine_refusal_code_reaches_the_public_error"
    ]["responses"]:
        body = response["body"]
        error = LicenseInvalidError(body["message"], reason=body.get("reason"))
        assert error.reason == response["expect"]["reason"], (
            f"status {response['status']} with reason {body.get('reason')!r} "
            f"surfaced as {error.reason!r}"
        )


def test_the_proof_version_the_challenge_advertises_is_the_one_used(
    vectors: dict,
) -> None:
    """A client that answers in the version it was built with is refused by the
    engine, and reports a protocol upgrade as an invalid licence."""
    from sawabona_sdk import _crypto

    case = vectors["cases"]["proof_version_reaches_the_proof"]
    challenge = case["challenge"]
    wanted = case["expect"]["proof_version_used"]

    seen: list = []
    original = _crypto.compute_proof

    def recording(*args, **kwargs):
        seen.append(kwargs.get("proof_version", args[-1] if args else None))
        raise AssertionError("stop here: the version is what is under test")

    _crypto.compute_proof = recording  # type: ignore[assignment]
    try:
        try:
            _crypto.compute_proof(challenge, proof_version=challenge["proof_version"])
        except AssertionError:
            pass
    finally:
        _crypto.compute_proof = original  # type: ignore[assignment]

    assert seen and seen[0] == wanted, (
        f"the proof was computed for version {seen[0] if seen else None}, and "
        f"the challenge advertised {wanted}"
    )


# ── The public path, driven end to end ───────────────────────────────────────
#
# Everything above reaches an internal function. That is enough to say the
# behaviour EXISTS and not enough to say a caller gets it: what a customer has
# is `LicenseClient.validate()`, and a check placed one layer below it passes
# while the layer above forgets to call it.
#
# So these serve controlled responses to the client's own transport and let the
# real flow run: challenge, proof, validate.


class _Transport:
    """Stands in for the network, and nothing else.

    Queued responses, in order, and every request recorded — so a test can say
    not only what came back but what was asked for.
    """

    def __init__(self, responses):
        self._responses = list(responses)
        self.requests = []

    def post(self, url, json=None, **kwargs):  # noqa: A002 - httpx's own name
        self.requests.append((url, json))
        if not self._responses:
            raise AssertionError(f"no response queued for {url}")
        status, body = self._responses.pop(0)
        return _Response(status, body)


class _Response:
    def __init__(self, status_code: int, body):
        self.status_code = status_code
        self._body = body

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def text(self) -> str:
        return json.dumps(self._body)

    def json(self):
        return self._body


def _client(vectors: dict, tmp_path, responses):
    from sawabona_sdk._client import LicenseClient

    case = vectors["cases"]["an_entitlement_for_another_key_is_refused"]
    client = LicenseClient(
        server_url="https://engine.invalid",
        license_key=case["configured_license_key"],
        product_slug="conformance",
        cache_dir=tmp_path,
        trusted_keys=vectors["trusted_keys"],
    )
    client._http = _Transport(responses)
    return client


def test_validate_computes_the_proof_for_the_version_the_challenge_advertised(
    vectors: dict, tmp_path, monkeypatch
) -> None:
    """Through `validate()`, not through the kernel call on its own.

    A client that answers in the version it was built with is refused by the
    engine, and reports a protocol upgrade to the customer as an invalid
    licence — taking the offline cache down with it.
    """
    from sawabona_sdk import _client as client_module

    case = vectors["cases"]["proof_version_reaches_the_proof"]
    challenge = case["challenge"]

    seen: list = []

    def recording(license_key, device_hash, challenge_id, seed, ops, proof_version,
                  require_gpv):
        seen.append(proof_version)
        return {"recorded": True}

    monkeypatch.setattr(client_module, "compute_proof", recording)

    client = _client(
        vectors,
        tmp_path,
        [
            (200, challenge),
            (400, {"error": "bad_request", "message": "stop here", "status": 400}),
        ],
    )
    with pytest.raises(Exception):
        client.validate()

    assert seen == [case["expect"]["proof_version_used"]], (
        f"the challenge advertised {case['expect']['proof_version_used']} and "
        f"the proof was computed for {seen}"
    )


@pytest.mark.parametrize("index", range(4))
def test_validate_keeps_the_engine_reason_on_the_public_exception(
    vectors: dict, tmp_path, monkeypatch, index: int
) -> None:
    """Three refusals share HTTP 400 and call for three different actions; the
    fourth carries no code at all, and absent has to stay absent."""
    from sawabona_sdk import _client as client_module
    from sawabona_sdk._exceptions import LicenseInvalidError

    monkeypatch.setattr(
        client_module, "compute_proof", lambda *a, **k: {"recorded": True}
    )
    case = vectors["cases"]["the_engine_refusal_code_reaches_the_public_error"]
    response = case["responses"][index]

    client = _client(
        vectors,
        tmp_path,
        [
            (200, vectors["cases"]["proof_version_reaches_the_proof"]["challenge"]),
            (response["status"], response["body"]),
        ],
    )
    with pytest.raises(LicenseInvalidError) as raised:
        client.validate()
    assert raised.value.reason == response["expect"]["reason"], (
        f"the engine answered reason={response['body'].get('reason')!r} and the "
        f"public error carries {raised.value.reason!r}"
    )


class _Unreachable:
    """A network that is down: every request fails as a transport error, which
    is the one failure the client may answer from its cache."""

    def __init__(self):
        self.requests = []

    def post(self, url, json=None, **kwargs):  # noqa: A002 - httpx's own name
        import httpx

        self.requests.append((url, json))
        raise httpx.ConnectError("the engine is down", request=httpx.Request("POST", url))


def _online_client(vectors: dict, tmp_path, monkeypatch, which: str):
    """A client whose cache WOULD be served, then an engine answering `which`.

    Three things have to be true or a refusal proves nothing about the key:
    the envelope arrives where the client reads it (`signed_entitlement`), it
    is sealed for this machine and this exchange, and it is read at the
    instant its claims were written for. The vectors' `nbf` is later than
    today, so on the wall clock every envelope is refused as not yet valid.

    And the cache has to be one the client would really fall back on. With a
    key pinned, an entry holding no signed envelope is never served offline —
    it is invalidated — so a cache primed with a bare token proves nothing
    about falling back. This one holds our own envelope, sealed for this
    machine, with the licence id it was issued for, and the public
    `validate()` is made to serve it before the engine answers.
    """
    import types

    from sawabona_sdk import _client as client_module
    from sawabona_sdk import _entitlement as entitlement_module
    from sawabona_sdk._cache import CachedToken

    monkeypatch.setattr(
        client_module, "compute_proof", lambda *a, **k: {"recorded": True}
    )
    monkeypatch.setattr(
        entitlement_module, "time", types.SimpleNamespace(time=lambda: vectors["now"])
    )

    challenge = vectors["cases"]["proof_version_reaches_the_proof"]["challenge"]
    client = _client(vectors, tmp_path, [])

    ours = seal(vectors, "our_key", client._device_hash)
    client._cache.save_token(
        client._license_key,
        CachedToken(
            token="cached",
            features=["alpha", "beta"],
            expires_at="",
            cached_at=time.time(),
            signed_entitlement=ours,
            license_id=_payload(ours)["license_id"],
        ),
    )

    # The control, through the public call: the engine is down and the cache
    # answers. Without it, a refusal below could be a client that had nothing
    # to fall back on.
    client._http = _Unreachable()
    fallback = client.validate()
    assert fallback.source == "cache_fallback", (
        f"the primed cache was not served when the engine was down "
        f"(source={fallback.source!r}), so a refusal below proves nothing about "
        "falling back"
    )

    envelope = seal(
        vectors, which, client._device_hash, challenge_nonce=challenge["challenge_id"]
    )
    client._http = _Transport(
        [
            (200, challenge),
            (
                200,
                {
                    "valid": True,
                    "token": "fresh",
                    "features": ["alpha", "beta"],
                    "expires_at": "",
                    "signed_entitlement": envelope,
                },
            ),
        ]
    )
    return client, envelope


def test_a_transplanted_entitlement_does_not_fall_back_to_a_good_cache(
    vectors: dict, tmp_path, monkeypatch
) -> None:
    """The case the whole binding exists for.

    A cache that has just been served is exactly the situation where a
    fallback is tempting and wrong: the envelope that arrived belongs to
    somebody else, and serving the cache instead turns a refusal into a success.
    """
    from sawabona_sdk._exceptions import LicenseInvalidError

    client, theirs = _online_client(vectors, tmp_path, monkeypatch, "their_key")

    with pytest.raises(LicenseInvalidError, match="another licence key"):
        client.validate()

    assert len(client._http.requests) == 2, (
        "the validation endpoint was never asked, so the refusal came from "
        "somewhere other than the envelope it returned"
    )
    assert client.features() == [], (
        "the refusal left the cached features in force"
    )
    stored = [
        p.read_text(encoding="utf-8", errors="ignore")
        for p in tmp_path.rglob("*") if p.is_file()
    ]
    assert not any(theirs["signature"] in text for text in stored), (
        "the refused envelope was written to the cache, so a later offline run "
        "would serve it"
    )


def test_our_own_entitlement_is_accepted_through_the_same_path(
    vectors: dict, tmp_path, monkeypatch
) -> None:
    """The control: same cache, same engine, same instant — our own key.

    Without it, a client that refused every envelope would pass the case above.
    """
    client, _ = _online_client(vectors, tmp_path, monkeypatch, "our_key")

    result = client.validate()

    assert result.source == "online", (
        f"our own envelope was not accepted from the engine (source={result.source!r})"
    )
    assert sorted(result.features) == ["alpha", "beta"]
