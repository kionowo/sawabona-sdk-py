"""`plan` and `tier` are two different facts, on every path.

Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
(`widget_harmony`), `tier` is the commercial level (`tier2`) that every product
shares at that rank — `widget_harmony`, `litatoli_harmony` and
`pimatika_harmony` are all `tier2`. The wire used to carry only the tier, in a
field named `plan`, so a consumer could not tell which product's plan a licence
held. One gateway, whose plan table is keyed by slug, therefore failed to
recognise `tier2`, fell back to its free plan, and served a paying Harmony
tenant as Prism — with a WARNING in the logs and no error to the caller.

This SDK resolves a licence on FOUR paths, and the level must appear on all of
them; wiring one would produce a client where the tier appears or vanishes
depending on connectivity, which is far harder to diagnose than the bug it
replaces:

  online  + signed entitlement (preferred)
  online  + JWT fallback (no pinned key / server not signing yet)
  offline + cache
  offline + cached signed entitlement
"""
from __future__ import annotations

from sawabona_sdk._cache import CachedToken
from sawabona_sdk._entitlement import _claims_from_payload
from sawabona_sdk._types import ValidationResult


class TestValidationResultCarriesBoth:
    def test_fields_are_independent(self):
        r = ValidationResult(
            status="success", token="t", plan="widget_harmony", tier="tier2"
        )
        assert r.plan == "widget_harmony"
        assert r.tier == "tier2"
        assert r.plan != r.tier, "collapsing the two loses the product dimension"

    def test_tier_defaults_to_none_not_a_guess(self):
        """Unknown level must read as unknown — never inferred from the slug."""
        r = ValidationResult(status="success", token="t", plan="widget_harmony")
        assert r.tier is None


class TestSignedClaims:
    def test_tier_is_parsed_from_the_envelope(self):
        claims = _claims_from_payload(
            {
                "schema_version": 1,
                "token_type": "entitlement",
                "kid": "k",
                "license_id": "lid",
                "tenant_id": "tid",
                "product_slug": "widget",
                "plan": "widget_harmony",
                "tier": "tier2",
                "plan_name": "Widget HARMONY",
                "features": ["tier2"],
                "jti": "jti-1",
                "iat": 0,
                "nbf": 0,
                "exp": 4102444800,
            }
        )
        assert claims.plan == "widget_harmony"
        assert claims.tier == "tier2"

    def test_envelope_signed_before_the_field_existed_still_parses(self):
        """Old envelopes carry no `tier`; they must load with tier=None."""
        claims = _claims_from_payload(
            {
                "schema_version": 1,
                "token_type": "entitlement",
                "kid": "k",
                "license_id": "lid",
                "tenant_id": "tid",
                "product_slug": "widget",
                "plan": "tier2",
                "plan_name": "Widget HARMONY",
                "features": ["tier2"],
                "jti": "jti-1",
                "iat": 0,
                "nbf": 0,
                "exp": 4102444800,
            }
        )
        assert claims.tier is None
        assert claims.plan == "tier2"


class TestOfflineCache:
    def test_cache_round_trips_the_tier(self):
        c = CachedToken(
            token="t",
            features=["tier2"],
            expires_at="2030-01-01T00:00:00Z",
            plan="widget_harmony",
            tier="tier2",
        )
        assert c.plan == "widget_harmony"
        assert c.tier == "tier2"

    def test_a_cache_written_before_this_change_still_loads(self):
        """An offline client must not crash on a pre-existing cache file."""
        legacy = {
            "token": "t",
            "features": ["tier2"],
            "expires_at": "2030-01-01T00:00:00Z",
            "plan": "widget_harmony",
            "plan_name": "Widget HARMONY",
        }
        c = CachedToken(**legacy)
        assert c.tier is None, "absent means unknown, not a guessed level"
        assert c.plan == "widget_harmony"


class TestEveryPathIsWired:
    """Guard against wiring some paths and forgetting others."""

    def test_client_reads_tier_on_all_four_paths(self):
        import inspect

        from sawabona_sdk import _client

        src = inspect.getsource(_client)
        # signed envelope (online + offline) and JWT fallback and plain cache
        assert src.count("tier = ") >= 3, (
            "the tier must be read on the signed, JWT and cache paths — a client "
            "whose tier depends on connectivity is worse than one without it"
        )
        assert "tier=tier" in src, "and it must reach ValidationResult"
