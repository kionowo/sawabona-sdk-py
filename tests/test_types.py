"""Tests for data types."""

from sawabona_sdk._types import UsageTrackingResult, ValidationResult


class TestValidationResult:
    def test_is_valid_success(self):
        r = ValidationResult(status="success", token="t")
        assert r.is_valid()

    def test_is_valid_valid(self):
        r = ValidationResult(status="valid", token="t")
        assert r.is_valid()

    def test_is_valid_failed(self):
        r = ValidationResult(status="failed", token="")
        assert not r.is_valid()

    def test_has_feature(self):
        r = ValidationResult(status="success", token="t", features=["pro", "export"])
        assert r.has_feature("pro")
        assert not r.has_feature("admin")

    def test_get_features_returns_copy(self):
        r = ValidationResult(status="success", token="t", features=["pro"])
        feats = r.get_features()
        assert feats == ["pro"]
        # Modifying the copy should not affect the original
        feats.append("extra")
        assert r.get_features() == ["pro"]

    def test_frozen(self):
        import pytest

        r = ValidationResult(status="success", token="t")
        with pytest.raises(AttributeError):
            r.status = "changed"

    def test_repr(self):
        r = ValidationResult(
            status="success", token="t", features=["a"], source="online",
            device_count=1, device_limit=5,
        )
        s = repr(r)
        assert "success" in s
        assert "online" in s

    def test_defaults(self):
        r = ValidationResult(status="success", token="t")
        assert r.features == []
        assert r.source == "online"
        assert r.device_count is None
        assert r.device_limit is None
        assert r.error is None


class TestUsageTrackingResult:
    def test_defaults(self):
        r = UsageTrackingResult(status="ok")
        assert r.message == ""
        assert r.current_usage is None
        assert r.usage_limit is None

    def test_all_fields(self):
        r = UsageTrackingResult(
            status="ok", message="tracked",
            current_usage=42, usage_limit=100,
        )
        assert r.current_usage == 42
        assert r.usage_limit == 100
