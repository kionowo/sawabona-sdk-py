"""Data types returned by the Sawabona SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class ValidationResult:
    """Result of a license validation call.

    ``features``, ``plan``, ``tier`` and ``tenant_id`` come from the verified
    signed entitlement.
    """

    status: str
    token: str
    features: list[str] = field(default_factory=list)
    source: str = "online"
    device_count: Optional[int] = None
    device_limit: Optional[int] = None
    plan: Optional[str] = None
    #: The plan's commercial LEVEL (``tier0``..``tier3``), read from the plan
    #: row server-side. Distinct from :attr:`plan` on purpose: one tier is
    #: shared by every product's plan at that rank (``app_a_pro`` and
    #: ``app_b_pro`` can both be ``tier2``), so the
    #: tier alone never says WHICH product's plan a licence carries — and the
    #: slug's spelling must never be parsed to guess the level: read this,
    #: never a level derived from :attr:`plan`, which is the plan's slug.
    tier: Optional[str] = None
    plan_name: Optional[str] = None
    error: Optional[str] = None
    # The licence's bound tenant identity, taken EXCLUSIVELY from the
    # Ed25519-SIGNED entitlement after signature verification (pinned key).
    # It is never read from the HS256 JWT or the unsigned response body —
    # tenant identity drives cross-service binding (auto-bind), so it must be
    # cryptographically attested or absent. ``None`` when no key is pinned,
    # the server isn't signing yet, or the envelope was absent.
    tenant_id: Optional[str] = None
    #: ``"live"`` or ``"test"``, as the engine reports it.
    #:
    #: A test key shipped in a production build validates perfectly — the key
    #: carries its own environment and finds its own licence — so nothing looks
    #: wrong until somebody wonders, weeks later, why the entitlements are odd.
    #: Reading this on the first call is how that is caught. ``None`` against an
    #: engine that does not send it yet.
    environment: Optional[str] = None

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    def is_valid(self) -> bool:
        """Return ``True`` when the license passed validation."""
        return self.status in ("valid", "success")

    def has_feature(self, feature: str) -> bool:
        return feature in self.features

    def get_features(self) -> list[str]:
        return list(self.features)

    def __repr__(self) -> str:
        return (
            f"ValidationResult(status={self.status!r}, source={self.source!r}, "
            f"features={len(self.features)}, device_count={self.device_count}, "
            f"device_limit={self.device_limit})"
        )


@dataclass(frozen=True)
class UsageTrackingResult:
    """Result of a usage-tracking call."""

    status: str
    message: str = ""
    current_usage: Optional[int] = None
    usage_limit: Optional[int] = None


@dataclass(frozen=True)
class DroppedUsage:
    """A buffered usage event the engine refused for good, and the SDK retired.

    It was taken out of the offline buffer and will never be sent again.
    Read them with :meth:`LicenseClient.take_dropped_usage`.
    """

    event_type: str
    units: int
    idempotency_key: str
    #: The engine's stable refusal code — today always ``"quota_exhausted"``.
    reason: str
    #: RFC 3339 start of the next billing period, when the engine sent one.
    resets_at: Optional[str] = None
