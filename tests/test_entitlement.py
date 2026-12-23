"""Verification tests for the Ed25519 signed entitlement envelope.

The KAT (Known-Answer Test) vector is the cross-impl parity anchor — the
exact same envelope + public key the engine and every other SDK verify
(see ../../sawabona/docs/security/entitlement_kat.json).
"""

from __future__ import annotations

import copy

import pytest

from sawabona_sdk._entitlement import (
    TrustedKeys,
    verify_entitlement,
)
from sawabona_sdk._exceptions import LicenseInvalidError

KAT_PUBKEY_B64 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE="
KAT_KID = "ed25519-catalog-1"
KAT_PAYLOAD_B64 = (
    "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoi"
    "ZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEt"
    "MTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6Indp"
    "ZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpb"
    "Imhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9u"
    "Y2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5i"
    "ZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ=="
)
KAT_SIGNATURE = (
    "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPE"
    "Qc8wAxfFBQ=="
)
KAT_IAT = 1781258400
KAT_EXP = 1781431200  # iat + 48h
KAT_NOW = KAT_IAT + 3600  # inside [nbf, exp)


def kat_envelope() -> dict:
    return {
        "schema_version": 1,
        "kid": KAT_KID,
        "payload_b64": KAT_PAYLOAD_B64,
        "signature": KAT_SIGNATURE,
    }


def kat_keys() -> TrustedKeys:
    return TrustedKeys.from_pins({KAT_KID: KAT_PUBKEY_B64})


def test_kat_verifies_and_recovers_claims():
    claims = verify_entitlement(kat_envelope(), kat_keys(), now=KAT_NOW)
    assert claims.license_id == "11111111-1111-1111-1111-111111111111"
    assert claims.tenant_id == "tenant-abc"
    assert claims.product_slug == "widget"
    assert claims.plan == "harmony"
    assert claims.plan_name == "Harmony"
    assert claims.features == ["harmony"]
    assert claims.device_hash == "device-hash-xyz"
    assert claims.challenge_nonce == "challenge-123"


def test_tampered_payload_is_denied():
    env = kat_envelope()
    p = bytearray(env["payload_b64"].encode())
    p[10] = ord("B") if p[10] != ord("B") else ord("A")
    env["payload_b64"] = p.decode()
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(env, kat_keys(), now=KAT_NOW)


def test_wrong_key_is_denied():
    keys = TrustedKeys.from_pins({KAT_KID: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(kat_envelope(), keys, now=KAT_NOW)


def test_unknown_kid_is_denied():
    keys = TrustedKeys.from_pins({"other-kid": KAT_PUBKEY_B64})
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(kat_envelope(), keys, now=KAT_NOW)


def test_empty_keyset_denies():
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(kat_envelope(), TrustedKeys(), now=KAT_NOW)


def test_envelope_kid_swap_is_denied():
    env = kat_envelope()
    env["kid"] = "attacker-kid"
    # pin under the swapped kid so key selection succeeds; signature is over
    # the original kid bytes, so verification still fails.
    keys = TrustedKeys.from_pins({"attacker-kid": KAT_PUBKEY_B64})
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(env, keys, now=KAT_NOW)


def test_expired_is_denied():
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(kat_envelope(), kat_keys(), now=KAT_EXP + 1)


def test_not_yet_valid_is_denied():
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(kat_envelope(), kat_keys(), now=KAT_IAT - 1)


def test_schema_version_mismatch_is_denied():
    env = kat_envelope()
    env["schema_version"] = 2
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(env, kat_keys(), now=KAT_NOW)


def test_non_mapping_envelope_is_denied():
    with pytest.raises(LicenseInvalidError):
        verify_entitlement("not-an-object", kat_keys(), now=KAT_NOW)
    with pytest.raises(LicenseInvalidError):
        verify_entitlement(None, kat_keys(), now=KAT_NOW)


def test_deepcopy_envelope_still_verifies():
    # Guards against accidental in-place mutation during verification.
    env = copy.deepcopy(kat_envelope())
    verify_entitlement(env, kat_keys(), now=KAT_NOW)
    verify_entitlement(env, kat_keys(), now=KAT_NOW)


def _signed(payload: dict) -> tuple[dict, TrustedKeys]:
    import base64
    import json

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.generate()
    body = json.dumps(payload).encode()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    envelope = {
        "schema_version": 1,
        "kid": payload["kid"],
        "payload_b64": base64.b64encode(body).decode(),
        "signature": base64.b64encode(key.sign(body)).decode(),
    }
    return envelope, TrustedKeys.from_pins({payload["kid"]: base64.b64encode(pub).decode()})


def _lookup_payload(**extra) -> dict:
    return {
        "schema_version": 1, "token_type": "entitlement_v1", "kid": "k1",
        "license_id": "l1", "tenant_id": "t1", "product_slug": "p",
        "jti": "j", "iat": KAT_IAT, "nbf": KAT_IAT, "exp": KAT_EXP, **extra,
    }


def test_a_lookup_envelope_says_whether_a_device_proof_is_owed():
    envelope, keys = _signed(_lookup_payload(require_gpv=True))
    assert verify_entitlement(envelope, keys, now=KAT_NOW).require_gpv is True


def test_an_envelope_without_the_policy_owes_no_proof():
    envelope, keys = _signed(_lookup_payload())
    assert verify_entitlement(envelope, keys, now=KAT_NOW).require_gpv is False
    assert verify_entitlement(kat_envelope(), kat_keys(), now=KAT_NOW).require_gpv is False


def test_a_policy_that_is_not_a_boolean_is_refused():
    envelope, keys = _signed(_lookup_payload(require_gpv="no"))
    with pytest.raises(LicenseInvalidError, match="malformed"):
        verify_entitlement(envelope, keys, now=KAT_NOW)
