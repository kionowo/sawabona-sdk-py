"""Tests for the token cache module."""

import json
import time
from dataclasses import asdict

import pytest

from sawabona_sdk._cache import CachedToken, TokenCache


@pytest.fixture
def cache_dir(tmp_path):
    return tmp_path / "cache"


@pytest.fixture
def cache(cache_dir):
    return TokenCache(cache_dir, device_hash="test-device")


def _make_token(**overrides):
    defaults = {
        "token": "tok_abc",
        "features": ["pro"],
        "expires_at": "2099-01-01T00:00:00Z",
        "cached_at": time.time(),
    }
    defaults.update(overrides)
    return CachedToken(**defaults)


class TestTokenCache:
    def test_save_and_load(self, cache):
        token = _make_token()
        cache.save_token("key1", token)

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is not None
        assert loaded.token == "tok_abc"
        assert loaded.features == ["pro"]

    def test_creates_cache_dir(self, cache, cache_dir):
        assert not cache_dir.exists()
        cache.save_token("key1", _make_token())
        assert cache_dir.exists()

    def test_load_nonexistent_returns_none(self, cache):
        assert cache.load_token("missing", max_age_hours=1) is None

    def test_expired_cache_returns_none(self, cache):
        token = _make_token(cached_at=time.time() - 7200)  # 2 hours ago
        cache.save_token("key1", token)

        assert cache.load_token("key1", max_age_hours=1) is None

    def test_not_expired_within_grace(self, cache):
        token = _make_token(cached_at=time.time() - 3600)  # 1 hour ago
        cache.save_token("key1", token)

        loaded = cache.load_token("key1", max_age_hours=2)
        assert loaded is not None

    def test_invalidate(self, cache):
        cache.save_token("key1", _make_token())
        assert cache.load_token("key1", max_age_hours=1) is not None

        cache.invalidate("key1")
        assert cache.load_token("key1", max_age_hours=1) is None

    def test_invalidate_nonexistent_is_noop(self, cache):
        cache.invalidate("missing")  # should not raise

    def test_invalidate_reports_a_file_it_could_not_remove(self, cache):
        """A failure used to be swallowed, so nobody learned the refused
        licence was still on disk. Both removals are still attempted."""
        cache.save_token("key1", _make_token())
        blocker = cache._spool_file("key1")
        blocker.mkdir()
        (blocker / "keep").write_text("x")

        with pytest.raises(OSError):
            cache.invalidate("key1")
        assert not cache._cache_file("key1").exists()

    def test_different_keys_are_isolated(self, cache):
        cache.save_token("key1", _make_token(token="tok1"))
        cache.save_token("key2", _make_token(token="tok2"))

        loaded1 = cache.load_token("key1", max_age_hours=1)
        loaded2 = cache.load_token("key2", max_age_hours=1)
        assert loaded1.token == "tok1"
        assert loaded2.token == "tok2"


def _units(buckets) -> int:
    """Total units in ``take_usage_deltas`` buckets or cached bucket dicts."""
    return sum(b[0] if isinstance(b, tuple) else b["units"] for b in buckets)


class TestUsageDeltas:
    def test_the_same_key_accumulates_in_one_bucket(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 1, idem_key="K")
        cache.update_usage_delta("key1", "api_call", 2, idem_key="K")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded.usage_deltas["api_call"] == [{"units": 3, "idempotency_key": "K"}]

    def test_updates_without_a_key_are_separate_buckets(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 1)
        cache.update_usage_delta("key1", "api_call", 2)

        buckets = cache.load_token("key1", max_age_hours=1).usage_deltas["api_call"]
        assert [b["units"] for b in buckets] == [1, 2]
        assert buckets[0]["idempotency_key"] != buckets[1]["idempotency_key"]

    def test_multiple_event_types(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 5)
        cache.update_usage_delta("key1", "export", 1)

        loaded = cache.load_token("key1", max_age_hours=1)
        assert _units(loaded.usage_deltas["api_call"]) == 5
        assert _units(loaded.usage_deltas["export"]) == 1

    def test_an_event_is_recorded_before_any_token_exists(self, cache):
        """The case that used to be dropped in silence.

        A usage event happens before anything has been validated — that is the
        normal order — and the spool used to live inside the token entry, so
        there was nowhere to put it. The write was skipped and the caller was
        told it had been recorded.
        """
        assert cache.update_usage_delta("never-validated", "api_call", 3) is True

        taken = cache.take_usage_deltas("never-validated")
        assert _units(taken["api_call"]) == 3

    def test_a_stale_entry_does_not_stop_an_event_being_recorded(self, cache):
        """Staleness governs whether a TOKEN may be served, not whether usage
        may be written down."""
        cache.save_token("key1", _make_token(cached_at=time.time() - 7200))
        assert cache.load_token("key1", max_age_hours=1) is None  # stale

        assert cache.update_usage_delta("key1", "api_call", 2) is True
        assert _units(cache.take_usage_deltas("key1")["api_call"]) == 2

    def test_an_unwritable_cache_directory_is_reported(self, tmp_path):
        """A failure the SDK cannot repair for itself.

        Closing the cache directory proves nothing: the cache recreates it and
        re-applies 0700 on every lock, and it owns it — so the chmod succeeds
        and the write goes through. The PARENT is what is closed here, before
        the cache directory exists, so it cannot be created at all.
        """
        parent = tmp_path / "closed"
        parent.mkdir(mode=0o500)
        try:
            walled = TokenCache(parent / "cache", device_hash="test-device")
            assert walled.update_usage_delta("key1", "api_call", 1) is False
        finally:
            parent.chmod(0o700)

    def test_a_full_buffer_is_reported_not_silently_dropped(self, cache, monkeypatch):
        monkeypatch.setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "2")
        assert cache.update_usage_delta("key1", "a", 1) is True
        assert cache.update_usage_delta("key1", "b", 1) is True
        # A third event type does not fit, and the caller is told so.
        assert cache.update_usage_delta("key1", "c", 1) is False

    def test_a_failed_atomic_write_is_reported(self, cache, monkeypatch):
        def _boom(*_a, **_k):
            raise OSError("disk full")

        monkeypatch.setattr(TokenCache, "_atomic_write_sealed", _boom)
        assert cache.update_usage_delta("key1", "api_call", 1) is False

    def test_invalidating_a_licence_drops_its_buffered_usage(self, cache):
        """A refused licence owes nobody its buffered units."""
        cache.update_usage_delta("key1", "api_call", 4)
        cache.invalidate("key1")
        assert cache.take_usage_deltas("key1") == {}

    def test_take_usage_deltas_replay_and_clear(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 3)
        cache.update_usage_delta("key1", "export", 1)

        taken = cache.take_usage_deltas("key1")
        # {event_type: [(quantity, idempotency_key), ...]}
        assert {k: _units(v) for k, v in taken.items()} == {"api_call": 3, "export": 1}
        # Every bucket carries a non-empty idempotency key.
        assert all(isinstance(key, str) and key for v in taken.values() for _, key in v)

        # Buffer is cleared after take; token itself survives.
        assert cache.take_usage_deltas("key1") == {}
        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is not None
        assert loaded.usage_deltas == {}

    def test_take_usage_deltas_empty_and_missing(self, cache):
        assert cache.take_usage_deltas("missing") == {}
        cache.save_token("key1", _make_token())
        assert cache.take_usage_deltas("key1") == {}

    def test_offline_usage_buffer_is_bounded(self, cache, monkeypatch):
        monkeypatch.setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "3")
        cache.save_token("key1", _make_token())
        for i in range(10):
            cache.update_usage_delta("key1", f"evt_{i}", 1)
        loaded = cache.load_token("key1", max_age_hours=1)
        assert len(loaded.usage_deltas) == 3
        # Known event types still accumulate past the cap.
        first = sorted(loaded.usage_deltas)[0]
        cache.update_usage_delta("key1", first, 5)
        loaded = cache.load_token("key1", max_age_hours=1)
        assert _units(loaded.usage_deltas[first]) == 6
        # One event type's bucket list is bounded by the same cap.
        for _ in range(10):
            cache.update_usage_delta("key1", first, 1)
        loaded = cache.load_token("key1", max_age_hours=1)
        assert len(loaded.usage_deltas[first]) == 3

    def test_two_deltas_get_distinct_idem_keys(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 1)
        cache.update_usage_delta("key1", "export", 1)
        taken = cache.take_usage_deltas("key1")
        [(_, k_api)] = taken["api_call"]
        [(_, k_exp)] = taken["export"]
        assert k_api and k_exp
        assert k_api != k_exp

    def test_rebuffer_preserves_passed_idem_key(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 4)
        [(qty, key)] = cache.take_usage_deltas("key1")["api_call"]
        # Failed replay → re-buffer under the SAME key.
        cache.update_usage_delta("key1", "api_call", qty, idem_key=key)
        assert cache.take_usage_deltas("key1")["api_call"] == [(4, key)]

    def test_token_refresh_preserves_buffered_idem_key(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 4)
        [original] = cache.load_token("key1", max_age_hours=1).usage_deltas["api_call"]
        # A token refresh carries no deltas of its own — the buffered bucket's
        # key must survive the merge verbatim.
        cache.save_token("key1", _make_token(token="tok2"))
        assert cache.take_usage_deltas("key1")["api_call"] == [(4, original["idempotency_key"])]

    def test_new_bucket_after_take_gets_new_key(self, cache):
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 1)
        [(_, first)] = cache.take_usage_deltas("key1")["api_call"]
        # A brand-new bucket created AFTER the take must get a fresh key.
        cache.update_usage_delta("key1", "api_call", 1)
        [(_, second)] = cache.take_usage_deltas("key1")["api_call"]
        assert first and second
        assert first != second


class TestBucketsWithDifferentKeysNeverMerge:
    """Ported from sawabona-sdk-ts/test/concurrent_replay.test.ts.

    One bucket per event type meant a lost replay of key A, re-buffered after
    new usage of the same event arrived under key B, merged into B's bucket: A
    was dropped or charged twice. Each event type now holds a list of buckets.
    """

    def test_a_rebuffer_after_take_never_merges_into_another_keys_bucket(self, cache):
        cache.save_token("k", _make_token())
        cache.update_usage_delta("k", "api", 5, idem_key="A")
        assert cache.take_usage_deltas("k")["api"] == [(5, "A")]

        # New usage of the same event arrives (key B) while A's replay is in flight.
        cache.update_usage_delta("k", "api", 3, idem_key="B")
        # A's answer was lost: re-buffered verbatim.
        cache.update_usage_delta("k", "api", 5, idem_key="A")

        after = {key: units for units, key in cache.take_usage_deltas("k")["api"]}
        assert after == {"A": 5, "B": 3}  # A is 5, not 8

    def test_an_entry_in_the_old_shape_loads_as_one_bucket_per_event(self, cache):
        """Written by an earlier version: one quantity per event, keys beside."""
        data = asdict(_make_token())
        data["usage_deltas"] = {"api_call": 7, "export": 2}
        data["usage_idem_keys"] = {"api_call": "legacy-key"}
        cache._mkdir_private()
        cache._atomic_write_sealed(cache._cache_file("k"), cache._seal(data))

        loaded = cache.load_token("k", max_age_hours=1)
        assert loaded.usage_deltas["api_call"] == [{"units": 7, "idempotency_key": "legacy-key"}]
        [export] = loaded.usage_deltas["export"]
        assert export["units"] == 2 and export["idempotency_key"]

        # New usage under another key stays apart from the converted bucket.
        cache.update_usage_delta("k", "api_call", 1, idem_key="new-key")
        taken = cache.take_usage_deltas("k")
        assert sorted(taken["api_call"]) == [(1, "new-key"), (7, "legacy-key")]


class TestCacheFilePermissions:
    def test_cache_file_and_dir_are_private(self, cache, cache_dir):
        import os
        import stat
        import sys

        cache.save_token("key1", _make_token())
        if sys.platform.startswith("win"):
            pytest.skip("POSIX permission bits not meaningful on Windows")
        dir_mode = stat.S_IMODE(os.stat(cache_dir).st_mode)
        assert dir_mode == 0o700
        file_mode = stat.S_IMODE(os.stat(cache._cache_file("key1")).st_mode)
        assert file_mode == 0o600


class TestCachedTokenFields:
    def test_optional_fields_default(self):
        t = CachedToken(token="t", features=[], expires_at="")
        assert t.permit is None
        assert t.quota is None
        assert t.usage_deltas == {}
        assert t.cached_at == 0.0

    def test_all_fields(self):
        t = CachedToken(
            token="t",
            features=["a", "b"],
            expires_at="2099-01-01",
            permit="p1",
            quota=100,
            usage_deltas={"x": 5},
            cached_at=1000.0,
        )
        assert t.quota == 100
        assert t.usage_deltas == {"x": 5}


class TestCacheTamperDetection:
    """Tests that tampered cache files are rejected."""

    def test_tampered_token_rejected(self, cache):
        """Modifying the token field in the sealed payload should be detected."""
        cache.save_token("key1", _make_token(token="original"))

        # Tamper with the sealed file
        path = cache._cache_file("key1")
        sealed = json.loads(path.read_text(encoding="utf-8"))
        # Modify the inner data directly (change token value)
        inner = json.loads(sealed["data"])
        inner["token"] = "forged-token"
        sealed["data"] = json.dumps(inner, separators=(",", ":"), sort_keys=True)
        path.write_text(json.dumps(sealed), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_tampered_features_rejected(self, cache):
        """Injecting extra features into the sealed payload should be detected."""
        cache.save_token("key1", _make_token(features=["basic"]))

        path = cache._cache_file("key1")
        sealed = json.loads(path.read_text(encoding="utf-8"))
        inner = json.loads(sealed["data"])
        inner["features"] = ["basic", "enterprise", "admin"]
        sealed["data"] = json.dumps(inner, separators=(",", ":"), sort_keys=True)
        path.write_text(json.dumps(sealed), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_tampered_mac_rejected(self, cache):
        """A corrupted MAC should be detected."""
        cache.save_token("key1", _make_token())

        path = cache._cache_file("key1")
        sealed = json.loads(path.read_text(encoding="utf-8"))
        sealed["mac"] = "00" * 32  # bogus MAC
        path.write_text(json.dumps(sealed), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_missing_mac_rejected(self, cache):
        """A sealed entry without a MAC should be rejected."""
        cache.save_token("key1", _make_token())

        path = cache._cache_file("key1")
        sealed = json.loads(path.read_text(encoding="utf-8"))
        del sealed["mac"]
        path.write_text(json.dumps(sealed), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_raw_unsigned_json_rejected(self, cache, cache_dir):
        """A plain JSON file (no sealing envelope) should be rejected."""
        from sawabona_sdk._crypto import sha256_hex

        cache_dir.mkdir(parents=True, exist_ok=True)
        key_hash = sha256_hex("key1".encode())[:16]
        path = cache_dir / f"license_{key_hash}.json"
        # Write raw unsigned JSON (the old pre-sealing format)
        raw = {
            "token": "forged",
            "features": ["admin"],
            "expires_at": "2099-01-01T00:00:00Z",
            "cached_at": time.time(),
            "usage_deltas": {},
        }
        path.write_text(json.dumps(raw), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_different_device_hash_rejects_cache(self, cache_dir):
        """Cache created with one device hash should not load with another."""
        cache_a = TokenCache(cache_dir, device_hash="device-A")
        cache_b = TokenCache(cache_dir, device_hash="device-B")

        cache_a.save_token("key1", _make_token(token="device-a-token"))

        # Loading with a different device hash should fail integrity check
        loaded = cache_b.load_token("key1", max_age_hours=1)
        assert loaded is None

    def test_tampered_usage_delta_rejected(self, cache):
        """Tampering with usage deltas after update should be detected."""
        cache.save_token("key1", _make_token())
        cache.update_usage_delta("key1", "api_call", 5)

        # Tamper with usage deltas
        path = cache._cache_file("key1")
        sealed = json.loads(path.read_text(encoding="utf-8"))
        inner = json.loads(sealed["data"])
        inner["usage_deltas"]["api_call"] = 0  # reset usage to bypass quota
        sealed["data"] = json.dumps(inner, separators=(",", ":"), sort_keys=True)
        path.write_text(json.dumps(sealed), encoding="utf-8")

        loaded = cache.load_token("key1", max_age_hours=1)
        assert loaded is None


# --------------------------------------------------------------------------
# Inter-process locking of usage-delta read-modify-write
# --------------------------------------------------------------------------

import multiprocessing
from pathlib import Path

_MP = multiprocessing.get_context("fork")

# Same device hash the parent seals with — workers must reproduce the seal key.
_C9_DEVICE = "test-device"
_C9_KEY = "concurrent-key"
_C9_EVENT = "api_call"


def _refresh_worker(cache_dir_str: str, iterations: int) -> None:
    """Repeatedly refresh (replace) the cached token — must NOT erase deltas."""
    import time as _t

    from sawabona_sdk._cache import CachedToken, TokenCache

    cache = TokenCache(Path(cache_dir_str), device_hash=_C9_DEVICE)
    for i in range(iterations):
        cache.save_token(
            _C9_KEY,
            CachedToken(
                token=f"refreshed-{i}",
                features=["pro"],
                expires_at="2099-01-01T00:00:00Z",
                cached_at=_t.time(),
            ),
        )


def _increment_worker(cache_dir_str: str, iterations: int) -> None:
    """Add ``iterations`` single units to the buffered delta, one at a time."""
    from sawabona_sdk._cache import TokenCache

    cache = TokenCache(Path(cache_dir_str), device_hash=_C9_DEVICE)
    for _ in range(iterations):
        cache.update_usage_delta(_C9_KEY, _C9_EVENT, 1)


def _drain_worker(cache_dir_str: str, rounds: int, out_q) -> None:
    """Repeatedly take-and-clear, returning the total this drainer claimed."""
    from sawabona_sdk._cache import TokenCache

    cache = TokenCache(Path(cache_dir_str), device_hash=_C9_DEVICE)
    claimed = 0
    for _ in range(rounds):
        buckets = cache.take_usage_deltas(_C9_KEY).get(_C9_EVENT)
        if buckets:
            claimed += _units(buckets)
    out_q.put(claimed)


class TestUsageDeltaInterProcessLocking:
    """Concurrent processes must not lose or duplicate buffered usage deltas."""

    def test_concurrent_increments_lose_nothing(self, cache, monkeypatch):
        """N processes × M increments → exactly N*M buffered (no lost updates)."""
        # Each keyless increment is its own bucket; lift the per-event bucket
        # cap so every one of them is kept (inherited by the worker processes).
        monkeypatch.setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "100000")
        cache.save_token(_C9_KEY, _make_token())
        n_procs, iterations = 4, 250
        procs = [
            _MP.Process(target=_increment_worker, args=(str(cache._cache_dir), iterations))
            for _ in range(n_procs)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=60)
            assert p.exitcode == 0

        drained = cache.take_usage_deltas(_C9_KEY)
        assert _units(drained.get(_C9_EVENT, [])) == n_procs * iterations

    def test_concurrent_drain_and_update_no_duplication(self, cache, monkeypatch):
        """Every buffered unit is claimed by exactly one take (no duplication).

        Updaters add a known total while drainers concurrently take-and-clear.
        Because take-and-clear is atomic under the entry lock, the sum of all
        drained units plus whatever remains equals the total added — never more.
        """
        # Each keyless increment is its own bucket; lift the per-event bucket
        # cap so every one of them is kept (inherited by the worker processes).
        monkeypatch.setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "100000")
        cache.save_token(_C9_KEY, _make_token())
        n_updaters, iterations = 3, 300
        total_added = n_updaters * iterations

        out_q = _MP.Queue()
        updaters = [
            _MP.Process(target=_increment_worker, args=(str(cache._cache_dir), iterations))
            for _ in range(n_updaters)
        ]
        drainers = [
            _MP.Process(target=_drain_worker, args=(str(cache._cache_dir), 200, out_q))
            for _ in range(2)
        ]
        for p in updaters + drainers:
            p.start()
        for p in updaters + drainers:
            p.join(timeout=60)
            assert p.exitcode == 0

        drained_concurrently = out_q.get() + out_q.get()
        remaining = _units(cache.take_usage_deltas(_C9_KEY).get(_C9_EVENT, []))
        # Exactly-once: no unit lost, no unit double-counted.
        assert drained_concurrently + remaining == total_added

    def test_token_refresh_preserves_concurrent_deltas(self, cache, monkeypatch):
        """A token refresh (save_token) concurrent with delta writes must not
        erase buffered offline usage — the complete total survives."""
        # Each keyless increment is its own bucket; lift the per-event bucket
        # cap so every one of them is kept (inherited by the worker processes).
        monkeypatch.setenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", "100000")
        cache.save_token(_C9_KEY, _make_token())
        n_updaters, iterations = 3, 200
        total_added = n_updaters * iterations

        updaters = [
            _MP.Process(target=_increment_worker, args=(str(cache._cache_dir), iterations))
            for _ in range(n_updaters)
        ]
        # One process hammers save_token (token refresh) throughout.
        refresher = _MP.Process(target=_refresh_worker, args=(str(cache._cache_dir), 60))

        for p in [*updaters, refresher]:
            p.start()
        for p in [*updaters, refresher]:
            p.join(timeout=60)
            assert p.exitcode == 0

        drained = cache.take_usage_deltas(_C9_KEY)
        assert _units(drained.get(_C9_EVENT, [])) == total_added, "token refresh erased buffered deltas"
