"""The offline-token Known-Answer Test, shared with every SDK and checked
against the engine's signer: ``sawabona/docs/security/offline_token_kat.json``.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sawabona_sdk import (
    OFFLINE_REFUSALS,
    OfflineTokenRefused,
    TrustedKeys,
    verify_offline_token,
)
from sawabona_sdk._offline import OFFLINE_TOKEN_MAX_BYTES

REPO = Path(__file__).resolve().parent.parent
KAT_PATH = REPO.parent / "sawabona" / "docs" / "security" / "offline_token_kat.json"


def _kat() -> dict:
    # Not a skip: a KAT test that passes because it found no KAT tests nothing.
    if not KAT_PATH.is_file():
        pytest.fail(
            f"the offline-token KAT is not at {KAT_PATH}. It is the engine's; "
            "check out kionowo/sawabona beside this repository."
        )
    return json.loads(KAT_PATH.read_text(encoding="utf-8"))


KAT = _kat()
KEYS = TrustedKeys.from_pins({KAT["kid"]: KAT["pubkey_b64"]})


def _envelope(case: dict) -> "str | bytes":
    if "envelope_b64" in case:
        import base64

        return base64.b64decode(case["envelope_b64"])
    return case["envelope_text"] if "envelope_text" in case else json.dumps(case["envelope"])


def _utc(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@pytest.mark.parametrize("case", KAT["accepted"], ids=lambda c: c["name"])
def test_an_accepted_case_recovers_its_payload(case: dict) -> None:
    licence = verify_offline_token(_envelope(case), KEYS, case["product_slug"], now=case["now"])
    p = case["payload"]
    assert licence.kid == KAT["kid"]
    for field in ("license_id", "license_key_hash", "tenant_id", "product_slug", "plan_slug", "tier"):
        assert getattr(licence, field) == p[field], field
    assert licence.issued_at == _utc(p["issued_at"])
    assert licence.expires_at == _utc(p["expires_at"])
    assert licence.scope == (tuple(p["scope"]) if "scope" in p else None)
    assert dict(licence.metadata) == p.get("metadata", {})
    assert licence.quantity == p.get("quantity")
    assert licence.max_activations == p.get("max_activations")


@pytest.mark.parametrize("case", KAT["refused"], ids=lambda c: c["name"])
def test_a_refused_case_is_refused_with_its_code(case: dict) -> None:
    with pytest.raises(OfflineTokenRefused) as refused:
        verify_offline_token(_envelope(case), KEYS, case["product_slug"], now=case["now"])
    assert refused.value.reason == case["reason"]


def test_the_kat_exercises_every_code() -> None:
    used = {case["reason"] for case in KAT["refused"]}
    assert set(OFFLINE_REFUSALS) <= used


def test_bytes_are_read_as_the_file_is() -> None:
    case = KAT["accepted"][0]
    raw = json.dumps(case["envelope"]).encode("utf-8")
    assert verify_offline_token(raw, KEYS, case["product_slug"], now=case["now"]).license_id


def test_an_envelope_over_64_kib_is_unreadable() -> None:
    with pytest.raises(OfflineTokenRefused) as refused:
        verify_offline_token(b" " * (OFFLINE_TOKEN_MAX_BYTES + 1), KEYS, "kat-product", now=0)
    assert refused.value.reason == "offline_token_unreadable"


def test_a_boolean_is_not_a_schema_version() -> None:
    case = KAT["accepted"][0]
    envelope = dict(case["envelope"], schema_version=True)
    with pytest.raises(OfflineTokenRefused) as refused:
        verify_offline_token(json.dumps(envelope), KEYS, case["product_slug"], now=case["now"])
    assert refused.value.reason == "offline_token_unreadable"


def test_with_no_key_pinned_every_token_is_refused() -> None:
    case = KAT["accepted"][0]
    with pytest.raises(OfflineTokenRefused) as refused:
        verify_offline_token(_envelope(case), TrustedKeys(), case["product_slug"], now=case["now"])
    assert refused.value.reason == "offline_token_unknown_key"


def test_the_readme_publishes_every_code() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for code in OFFLINE_REFUSALS:
        assert f"`{code}`" in readme, code


def test_an_offline_program_imports_no_http_client() -> None:
    """With httpx and the native client unimportable, the package still
    imports and verifies a token, and loads neither."""
    import subprocess
    import sys

    case = KAT["accepted"][0]
    script = f"""
import json, sys
sys.modules["httpx"] = None
sys.modules["sawabona_client"] = None
from sawabona_sdk import TrustedKeys, verify_offline_token
keys = TrustedKeys.from_pins({{{KAT["kid"]!r}: {KAT["pubkey_b64"]!r}}})
licence = verify_offline_token({json.dumps(case["envelope"])!r}, keys, {case["product_slug"]!r}, now={case["now"]})
assert licence.license_id == {case["payload"]["license_id"]!r}
assert "sawabona_sdk._client" not in sys.modules
"""
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_an_escaped_surrogate_pair_is_still_text() -> None:
    from sawabona_sdk._offline import _strict_json

    assert _strict_json('{"a": "\\ud83d\\ude00"}') == {"a": "\U0001F600"}
