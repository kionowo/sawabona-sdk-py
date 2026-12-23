"""Simple file-based license cache with HMAC sealing for corruption detection.

Each cached entry is serialized to JSON, then sealed with an HMAC-SHA256
tag derived from a stable device/license context key.

⚠️ The seal is tamper-EVIDENCE only — it is NOT tamper-PROOF against a local
attacker.  The seal key is derived from ``sha256("cache:" + device_hash)``
where ``device_hash = sha256(product_slug + ":" + hostname)`` — all inputs
are locally reconstructable, so a local attacker can recompute the key and
forge a valid MAC.  The seal's real, honest value is catching (a) accidental
file corruption and (b) a cache file copied from a different machine.  The
effective local control is filesystem permissions (cache files 0600, dir
0700), applied below.

Tamper-PROOFING is layered on top of this seal: the cached
``signed_entitlement`` (an Ed25519 envelope, public key pinned in the client)
is re-verified on cache load by ``LicenseClient`` via
``sawabona_sdk._entitlement.verify_entitlement``. A forged cache entry no
longer carries a valid server signature, so it is rejected regardless of the
(forgeable) HMAC seal. The seal remains as cheap corruption/cross-machine
evidence; the signature is the real anti-tamper control.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator, Optional

logger = logging.getLogger(__name__)

# Restrictive perms — the effective local control (see module docstring).
_CACHE_FILE_MODE = 0o600
_CACHE_DIR_MODE = 0o700

# ---------------------------------------------------------------------------
# Inter-process locking
#
# Every read-modify-write on a cache entry (save/replace, usage-delta update,
# take-and-clear, invalidate) serializes on an exclusive lock held on a
# ``.lock`` file ADJACENT to the entry — never on the entry itself, because
# the entry is atomically ``os.replace``d, which would swap the locked inode
# out from under a waiting process. POSIX uses ``fcntl.flock``; Windows falls
# back to ``msvcrt.locking``.
# ---------------------------------------------------------------------------

if os.name == "nt":  # pragma: no cover — exercised only on Windows
    import msvcrt

    def _lock_fd(fd: int) -> None:
        # msvcrt LK_LOCK retries for ~10 s then raises — loop to emulate a
        # blocking acquire. Locks byte 0 (fd position is 0: never written).
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                return
            except OSError:
                continue

    def _unlock_fd(fd: int) -> None:
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX)

    def _unlock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@dataclass
class CachedToken:
    token: str
    features: list[str]
    expires_at: str
    permit: Optional[str] = None
    quota: Optional[int] = None
    plan: Optional[str] = None
    #: Commercial level, cached alongside the plan so an offline validation
    #: reports the same level as an online one. ``None`` for entries cached
    #: before the field existed.
    tier: Optional[str] = None
    plan_name: Optional[str] = None
    #: Buffered offline usage: ``{event_type: [{"units": n, "idempotency_key": k}, ...]}``.
    #:
    #: **A list of buckets per event type, one per idempotency key.** It was one
    #: quantity per event type with one key beside it. A replay of key A whose
    #: answer was lost is re-buffered under A; if new usage of the same event
    #: (key B) had arrived meanwhile, A's units merged into B's bucket — so A was
    #: dropped (undercharged) or, replayed under B, charged twice. Buckets with
    #: different keys now never merge, and each is replayed under its own key.
    #: Entries written in the old shape are converted when read.
    usage_deltas: dict[str, list[dict]] = field(default_factory=dict)
    cached_at: float = 0.0
    # The Ed25519-signed entitlement envelope (a plain dict), persisted so it
    # can be re-verified on cache load — re-verification is what closes the
    # forgeable-cache-seal gap. ``None`` for pre-signing servers.
    signed_entitlement: Optional[dict] = None
    #: The ``license_id`` of the VERIFIED envelope this entry was written from.
    #: A cached envelope is only served back for the licence it was issued to:
    #: without this, an envelope lifted from another licence's cache file
    #: verified perfectly — the signature is real — and was served here.
    license_id: Optional[str] = None


class TokenCache:
    """JSON-file token cache with HMAC sealing for corruption/cross-machine
    detection (NOT tamper-proof against a local attacker — see module docstring).
    """

    def __init__(self, cache_dir: Path, device_hash: str) -> None:
        self._cache_dir = cache_dir
        self._device_hash = device_hash
        self._seal_key = self._derive_seal_key(device_hash)

    @staticmethod
    def _derive_seal_key(device_hash: str) -> bytes:
        """Derive a stable seal key from the device hash.

        Forgeable by a local attacker (device_hash is reconstructable) —
        this protects against accidental corruption / cross-machine copy,
        not against a local adversary.
        """
        from sawabona_sdk._crypto import sha256_hex

        return sha256_hex(f"cache:{device_hash}".encode()).encode()

    def _cache_file(self, license_key: str) -> Path:
        from sawabona_sdk._crypto import sha256_hex

        key_hash = sha256_hex(license_key.encode())[:16]
        return self._cache_dir / f"license_{key_hash}.json"

    def _lock_file(self, license_key: str) -> Path:
        return self._cache_file(license_key).with_suffix(".lock")

    def _spool_file(self, license_key: str) -> Path:
        """Where offline usage is buffered, SEPARATE from the cached token.

        It used to live inside the token entry, which meant a licence with no
        cached token had nowhere to put an event — and the write was skipped in
        silence while the caller was told "tracked locally". A usage event is
        recorded before anything has been validated, so its home cannot be the
        validation's home.

        Same seal and the SAME lock as the entry, so a take-and-clear stays
        atomic against a concurrent token refresh.
        """
        return self._cache_file(license_key).with_suffix(".usage.json")

    @contextlib.contextmanager
    def _entry_lock(self, license_key: str) -> Iterator[None]:
        """Exclusive inter-process lock for one cache entry.

        The SAME lock guards every read-modify-write path — ``save_token``
        (token replacement), ``update_usage_delta``, ``take_usage_deltas``
        and ``invalidate`` — so concurrent processes serialize consistently
        and usage deltas are neither lost nor duplicated. The lock file is
        never deleted (unlinking lock files is itself racy); it is a tiny
        empty sibling of the cache entry. ``OSError`` from lock-file creation
        propagates — callers already treat ``OSError`` as cache-unavailable.
        """
        self._mkdir_private()
        fd = os.open(
            self._lock_file(license_key),
            os.O_RDWR | os.O_CREAT,
            _CACHE_FILE_MODE,
        )
        try:
            _lock_fd(fd)
            try:
                yield
            finally:
                _unlock_fd(fd)
        finally:
            os.close(fd)

    def _seal(self, data: dict) -> dict:
        """Seal data with HMAC-SHA256 — returns ``{"data": ..., "mac": ...}``."""
        from sawabona_sdk._crypto import hmac_sha256

        serialized = json.dumps(data, separators=(",", ":"), sort_keys=True)
        mac = hmac_sha256(self._seal_key, serialized.encode()).hex()
        return {"data": serialized, "mac": mac}

    def _unseal(self, sealed: dict) -> Optional[dict]:
        """Verify HMAC and deserialize.  Returns ``None`` on tamper."""
        import hmac as _hmac
        from sawabona_sdk._crypto import hmac_sha256

        serialized = sealed.get("data")
        stored_mac = sealed.get("mac")
        if serialized is None or stored_mac is None:
            return None

        computed_mac = hmac_sha256(self._seal_key, serialized.encode()).hex()
        if not _hmac.compare_digest(computed_mac, stored_mac):
            logger.warning("Cache integrity check failed — tampered entry rejected")
            return None

        try:
            return _normalize_usage(json.loads(serialized))
        except json.JSONDecodeError:
            return None

    def _mkdir_private(self) -> None:
        """Create the cache dir with 0700 perms (best-effort tighten if it
        already exists with looser perms)."""
        self._cache_dir.mkdir(parents=True, exist_ok=True, mode=_CACHE_DIR_MODE)
        try:
            os.chmod(self._cache_dir, _CACHE_DIR_MODE)
        except OSError:
            pass  # best-effort (e.g. Windows / non-owner)

    def _atomic_write_sealed(self, path: Path, sealed: dict) -> None:
        """Atomically write sealed JSON to ``path`` with 0600 perms."""
        # Atomic write: write to temp file then rename to avoid partial reads
        fd, tmp = tempfile.mkstemp(dir=self._cache_dir, suffix=".tmp")
        try:
            os.write(fd, json.dumps(sealed).encode("utf-8"))
            os.close(fd)
            try:
                os.chmod(tmp, _CACHE_FILE_MODE)
            except OSError:
                pass  # best-effort (e.g. Windows)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _read_entry_locked(self, path: Path) -> Optional[dict]:
        """Read + unseal one cache entry. Caller holds the entry lock. Returns
        the data dict, or None if missing / unreadable / tampered."""
        if not path.exists():
            return None
        try:
            sealed = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return self._unseal(sealed)

    def save_token(self, license_key: str, token: CachedToken) -> None:
        try:
            with self._entry_lock(license_key):
                path = self._cache_file(license_key)
                merged = asdict(token)
                # Preserve buffered offline usage deltas across a token refresh:
                # a fresh server token carries no deltas, so writing it
                # verbatim would silently ERASE whatever ``update_usage_delta``
                # had accumulated. Read the current entry under the SAME lock and
                # merge its deltas in (summing any that the new token also carries).
                # An invalid / expired / unreadable existing entry yields None
                # here — there are no recoverable deltas in it, so the refreshed
                # token's own deltas stand (nothing valid is dropped).
                existing = self._read_entry_locked(path)
                _normalize_usage(merged)
                prior = (existing or {}).get("usage_deltas") or {}
                if prior:
                    # Every surviving bucket keeps its key verbatim — a refresh
                    # carries no deltas of its own, so a replaced key would defeat
                    # server-side dedup on a lost response. A bucket the new token
                    # also carries under the SAME key is summed; any other stays
                    # its own bucket.
                    merged["usage_deltas"] = _merge_buckets(prior, merged["usage_deltas"])
                sealed = self._seal(merged)
                self._atomic_write_sealed(path, sealed)
        except OSError as e:
            logger.debug("Failed to save token cache: %s", e)

    def load_token(
        self, license_key: str, max_age_hours: float
    ) -> Optional[CachedToken]:
        path = self._cache_file(license_key)
        try:
            # Hold the entry lock for the whole read: the destructive cleanup of
            # a tampered/corrupt file (unlink) must not race a concurrent
            # save_token, or it could delete a freshly-written valid entry.
            with self._entry_lock(license_key):
                if not path.exists():
                    return None
                sealed = json.loads(path.read_text(encoding="utf-8"))
                data = self._unseal(sealed)
                if data is None:
                    # Tampered — delete the corrupt file (under the lock).
                    path.unlink(missing_ok=True)
                    return None
                try:
                    cached = CachedToken(**data)
                except TypeError as e:
                    logger.warning("Corrupted cache entry, deleting: %s", e)
                    path.unlink(missing_ok=True)
                    return None
                age_hours = (time.time() - cached.cached_at) / 3600
                if age_hours > max_age_hours:
                    logger.debug("Cache expired (%.1fh > %.1fh)", age_hours, max_age_hours)
                    return None
                # The spool lives in its own file now; a caller reading
                # `usage_deltas` off the token must still see what is buffered.
                spool = self._read_entry_locked(self._spool_file(license_key)) or {}
                # In-flight buckets count too. They are units the customer has
                # used and the server has not yet acknowledged; leaving them
                # out would make consumption invisible during a replay, and a
                # quota that cannot see usage FAILS OPEN.
                for section in ("usage_deltas", "in_flight"):
                    spooled = spool.get(section) or {}
                    if spooled:
                        cached.usage_deltas = _merge_buckets(
                            spooled, cached.usage_deltas or {}
                        )
                return cached
        except (OSError, json.JSONDecodeError) as e:
            logger.debug("Failed to load token cache: %s", e)
            return None

    def invalidate(self, license_key: str) -> None:
        """Delete the cached token and the usage spool for a licence key.

        Raises :class:`OSError` when a file could not be removed. A missing
        file is not a failure; one still there is, because whoever reads this
        directory next would find the refused licence in it. Both removals are
        attempted before the first failure is raised.

        A lock that cannot be taken is a failure only when there is something
        to remove: with neither file present there is nothing left to protect.
        """
        paths = (self._cache_file(license_key), self._spool_file(license_key))
        failures: list[OSError] = []
        try:
            with self._entry_lock(license_key):
                # The spool goes too: the licence is refused, so usage buffered
                # for it is owed to nobody and must not be replayed under a
                # later token.
                for path in paths:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError as exc:
                        failures.append(exc)
        except OSError as exc:
            if any(os.path.lexists(p) for p in paths):
                failures.append(exc)
        if failures:
            raise failures[0]

    def update_usage_delta(
        self,
        license_key: str,
        event_type: str,
        quantity: int,
        idem_key: Optional[str] = None,
    ) -> bool:
        """Add ``quantity`` to the buffered offline delta for ``event_type``.

        **Returns True only when the delta is durably on disk.** It returned
        nothing at all before, and every failure — no cache entry, an
        unwritable directory, a full buffer — was a log line the caller never
        saw, while it went on to report the event as recorded offline.

        Runs entirely under the inter-process entry lock and RE-READS the
        entry before merging, so re-buffering deltas from a failed replay
        never overwrites additions made concurrently by another process —
        it always merges into the freshest on-disk state.

        ``idem_key`` pins the stable idempotency key for a NEW bucket (a bucket
        the caller is (re-)creating): the failed-replay re-buffer passes the key
        it just took so the retry resends the SAME key. When a bucket already
        exists its key is kept as-is; when ``idem_key`` is None a fresh
        ``uuid4().hex`` is minted for a brand-new bucket.
        """
        try:
            with self._entry_lock(license_key):
                return self._update_usage_delta_locked(
                    self._spool_file(license_key), event_type, quantity, idem_key
                )
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Failed to update usage delta: %s", e)
            return False

    def _update_usage_delta_locked(
        self,
        path: Path,
        event_type: str,
        quantity: int,
        idem_key: Optional[str] = None,
    ) -> bool:
        """Read-merge-write one usage delta. Caller holds the entry lock.

        An absent or unreadable spool is STARTED, not skipped: the first event
        of a licence that has never validated is exactly the one that used to
        be dropped.
        """
        data = self._read_entry_locked(path) or {}
        deltas = data.get("usage_deltas", {})
        cap = _max_offline_usage_events()
        buckets = deltas.get(event_type, [])
        same_key = (
            next((b for b in buckets if b["idempotency_key"] == idem_key), None)
            if idem_key
            else None
        )
        if event_type not in deltas and len(deltas) >= cap:
            # Bound the buffer: cap distinct event types. Known event types
            # still accumulate. Override via SAWABONA_OFFLINE_USAGE_MAX_EVENTS.
            logger.warning(
                "Offline usage buffer full (%d event types) — dropping new "
                "event %r; offline usage is advisory until reconnect",
                len(deltas), event_type,
            )
            return False
        if same_key is not None:
            # The same logical event — a re-buffer after a lost or failed replay.
            same_key["units"] += quantity
        elif len(buckets) >= cap:
            # Bound one event type's bucket list too: a storm of distinct keys
            # cannot grow it without limit.
            logger.warning(
                "Offline usage buffer full (%d buckets for %r) — dropping; offline "
                "usage is advisory until reconnect", len(buckets), event_type,
            )
            return False
        else:
            # A key no bucket carries is its OWN bucket, never merged into
            # another; no key means genuinely new usage, with a fresh key.
            buckets.append({"units": quantity, "idempotency_key": idem_key or uuid.uuid4().hex})
        deltas[event_type] = buckets
        data["usage_deltas"] = deltas
        new_sealed = self._seal(data)
        self._atomic_write_sealed(path, new_sealed)
        return True

    def take_usage_deltas(self, license_key: str) -> dict[str, list[tuple[int, str]]]:
        """Return buffered offline usage buckets and clear them (replay-and-clear).

        Returns ``{event_type: [(quantity, idempotency_key), ...]}`` — one entry
        per bucket, so the caller replays each under its own key; on a failed or
        lost replay it re-buffers via ``update_usage_delta(..., idem_key=key)``
        so the retry resends the SAME key and the server dedups on
        ``UNIQUE(license_id, idempotency_key)``.

        Used on the next successful server contact to flush usage accumulated
        while offline. The read-and-clear runs under the SAME inter-process
        entry lock as ``update_usage_delta``, so a concurrent increment is
        neither lost (cleared before it was written) nor double-counted
        (returned here *and* left on disk): each buffered unit is claimed by
        exactly one ``take``. Both the deltas and their keys are cleared together.
        """
        try:
            with self._entry_lock(license_key):
                taken = self._take_usage_deltas_locked(self._spool_file(license_key))
                # An entry written before the spool existed still carries its
                # deltas inside it. Drain those too, or an upgrade would strand
                # whatever was buffered at the moment it happened.
                legacy = self._take_usage_deltas_locked(self._cache_file(license_key))
                for evt, buckets in legacy.items():
                    taken.setdefault(evt, []).extend(buckets)
                return taken
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Failed to read offline usage deltas: %s", e)
            return {}

    def claim_usage_deltas(self, license_key: str) -> dict[str, list[tuple[int, str]]]:
        """Move every buffered bucket to the in-flight section and return it.

        The move is on disk BEFORE anything is returned, so the units are never
        held only in memory. ``take_usage_deltas`` emptied the spool and handed
        the only copy to the caller: a process that died there — or after a POST
        the server committed but whose response was lost — lost them for good,
        silently, and they are money.

        Anything a previous run left in flight comes back FIRST: it is the older
        debt. Re-sending it is safe because it carries the SAME idempotency key,
        so the server dedupes on ``UNIQUE(license_id, idempotency_key)`` — a
        delta it had committed is not billed twice, and one it had not is not
        lost.
        """
        try:
            with self._entry_lock(license_key):
                path = self._spool_file(license_key)
                doc = self._read_entry_locked(path) or {}
                buffered = doc.get("usage_deltas") or {}
                in_flight = doc.get("in_flight") or {}

                # An entry written before the spool existed still carries its
                # deltas inside it. Drain those too, or an upgrade strands
                # whatever was buffered at the moment it happened.
                legacy_path = self._cache_file(license_key)
                legacy_doc = self._read_entry_locked(legacy_path)
                legacy = (legacy_doc or {}).get("usage_deltas") or {}
                if legacy:
                    buffered = _merge_buckets(legacy, buffered)

                if not buffered and not in_flight:
                    return {}

                in_flight = _merge_buckets(buffered, in_flight)
                doc["usage_deltas"] = {}
                doc["in_flight"] = in_flight
                # Not claimed until it is written: replaying what is still
                # buffered on disk would send it twice.
                self._atomic_write_sealed(path, self._seal(doc))
                if legacy and legacy_doc is not None:
                    legacy_doc["usage_deltas"] = {}
                    self._atomic_write_sealed(legacy_path, self._seal(legacy_doc))
                return {
                    evt: [(int(b["units"]), b["idempotency_key"]) for b in buckets]
                    for evt, buckets in in_flight.items()
                }
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Failed to claim offline usage deltas: %s", e)
            return {}

    def acknowledge_delta(self, license_key: str, event_type: str, idem_key: str) -> None:
        """Drop one in-flight bucket: the server has taken it."""
        self._rewrite_in_flight(license_key, event_type, idem_key, release=None)

    def release_delta(
        self, license_key: str, event_type: str, units: int, idem_key: str
    ) -> None:
        """Put one in-flight bucket back in the buffer, under its own key.

        A release that does not land is not a loss: the bucket stays in flight
        and the next claim returns it.
        """
        self._rewrite_in_flight(license_key, event_type, idem_key, release=units)

    def _rewrite_in_flight(
        self, license_key: str, event_type: str, idem_key: str, release: Optional[int]
    ) -> None:
        try:
            with self._entry_lock(license_key):
                path = self._spool_file(license_key)
                doc = self._read_entry_locked(path) or {}
                in_flight = doc.get("in_flight") or {}
                kept = [
                    b for b in in_flight.get(event_type, [])
                    if b.get("idempotency_key") != idem_key
                ]
                if kept:
                    in_flight[event_type] = kept
                else:
                    in_flight.pop(event_type, None)
                doc["in_flight"] = in_flight
                if release is not None:
                    # SET, never add. Two processes can hold the same in-flight
                    # bucket at once — recovery hands one back deliberately —
                    # and both may release it. Summing would double the units on
                    # every such pass. One key carries one absolute value, so
                    # restoring it is idempotent; the double SEND that remains
                    # is exactly what the idempotency key covers server-side.
                    buffered = doc.get("usage_deltas") or {}
                    others = [
                        b for b in (buffered.get(event_type) or [])
                        if b.get("idempotency_key") != idem_key
                    ]
                    buffered[event_type] = others + [
                        {"units": int(release), "idempotency_key": idem_key}
                    ]
                    doc["usage_deltas"] = buffered
                self._atomic_write_sealed(path, self._seal(doc))
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Failed to update in-flight usage: %s", e)

    def _take_usage_deltas_locked(self, path: Path) -> dict[str, list[tuple[int, str]]]:
        """Read-and-clear buffered deltas + keys. Caller holds the entry lock."""
        data = self._read_entry_locked(path)
        if data is None:
            return {}
        deltas = data.get("usage_deltas", {})
        if not deltas:
            return {}
        data["usage_deltas"] = {}
        new_sealed = self._seal(data)
        self._atomic_write_sealed(path, new_sealed)
        return {
            evt: [(int(b["units"]), b["idempotency_key"]) for b in buckets]
            for evt, buckets in deltas.items()
        }


def _normalize_usage(data: dict) -> dict:
    """Bring ``usage_deltas`` to the bucket-list shape, in place.

    Entries written by earlier versions held ONE quantity per event type, with
    its key in a parallel ``usage_idem_keys`` map. Each becomes a one-bucket
    list carrying that key; a quantity that had no key gets a fresh one, as the
    old replay did. The parallel map is dropped.
    """
    deltas = data.get("usage_deltas") or {}
    legacy_keys = data.pop("usage_idem_keys", None) or {}
    normalized: dict[str, list[dict]] = {}
    for event_type, value in deltas.items():
        if isinstance(value, list):
            buckets = [
                {"units": int(b["units"]), "idempotency_key": str(b["idempotency_key"])}
                for b in value
                if isinstance(b, dict) and b.get("idempotency_key")
            ]
        elif isinstance(value, (int, float)) and value:
            buckets = [{
                "units": int(value),
                "idempotency_key": legacy_keys.get(event_type) or uuid.uuid4().hex,
            }]
        else:
            buckets = []
        if buckets:
            normalized[event_type] = buckets
    data["usage_deltas"] = normalized
    return data


def _merge_buckets(prior: dict, incoming: dict) -> dict:
    """``prior`` plus ``incoming``: same key sums, a different key is its own bucket."""
    merged = {evt: [dict(b) for b in buckets] for evt, buckets in prior.items()}
    for evt, buckets in incoming.items():
        target = merged.setdefault(evt, [])
        for bucket in buckets:
            same = next(
                (b for b in target if b["idempotency_key"] == bucket["idempotency_key"]), None
            )
            if same is not None:
                same["units"] += bucket["units"]
            else:
                target.append(dict(bucket))
    return merged


def usage_units(cached: "CachedToken", event_type: str) -> int:
    """Buffered units for ``event_type``, across every bucket."""
    return sum(int(b.get("units", 0)) for b in (cached.usage_deltas or {}).get(event_type, []))


# Named default; env-overridable per the no-hardcoded-caps rule.
_DEFAULT_OFFLINE_USAGE_MAX_EVENTS = 256


def _max_offline_usage_events() -> int:
    raw = os.environ.get("SAWABONA_OFFLINE_USAGE_MAX_EVENTS")
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return _DEFAULT_OFFLINE_USAGE_MAX_EVENTS
