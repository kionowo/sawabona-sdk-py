"""Geometric-proof computation, backed by the native ``sawabona-proof`` kernel.

The proof is **not** reimplemented in Python. It is computed by the
``sawabona_sdk._native`` extension, which binds the exact same Rust crate
(``sawabona-proof``) the server uses — so the proof is byte-identical by
construction, including the figure-selection, descriptor-bound key and the
secret-seeded GPV second factor. There is no cross-language drift to maintain.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from sawabona_sdk._exceptions import SawabonaError
from sawabona_sdk._native import compute_proof as _native_compute_proof

#: The proof protocol version this build computes. The kernel answers no
#: other: a challenge advertising a higher one needs a newer SDK.
PROOF_VERSION = 1


def sha256_hex(data: bytes) -> str:
    """SHA-256 hash returned as lowercase hex string."""
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256, raw 32-byte digest.

    Used only for the SDK's *local* token-cache integrity MAC — a client-side
    concern with no wire/protocol contract — so a stdlib implementation is
    correct here. The geometric *proof* goes through the native kernel
    (:func:`compute_proof`), never this helper.
    """
    return hmac.new(key, data, hashlib.sha256).digest()


def compute_proof(
    license_key: str,
    device_hash: str,
    challenge_id: str,
    seed: int,
    ops: list[dict[str, Any]],
    proof_version: int = 1,
    require_gpv: bool = False,
) -> dict[str, str]:
    """Compute the geometric proof for a challenge via the native kernel.

    Returns ``{"challenge_id": ..., "proof": <base64>}`` and, when the challenge
    set ``require_gpv``, also ``"gpv_proof": <base64>``.

    There is no ``target_set`` argument. Which figure family the proof is
    computed against is derived from the bootstrap secret inside the kernel, on
    this side and on the server's, and is never named on the wire — a name in
    the challenge told anyone reading the traffic which of the three collections
    to look at.
    """
    if not isinstance(seed, int) or seed < 0 or seed >= (1 << 64):
        raise SawabonaError(
            f"seed must be a non-negative integer within u64 range (0 to 2^64-1), got {seed!r}"
        )

    ops_json = json.dumps(ops, separators=(",", ":"))
    try:
        proof_b64, gpv_proof_b64 = _native_compute_proof(
            license_key,
            device_hash,
            challenge_id,
            seed,
            ops_json,
            proof_version,
            require_gpv,
        )
    except (ValueError, OverflowError, TypeError) as exc:
        # The kernel's refusals of its input — an operation it cannot read, a
        # version it does not compute, an argument outside its range — are
        # protocol errors of this exchange: the SDK's own error, which the
        # validation loop retries, falls back on, and drops the previous grant
        # behind. They used to escape as the bare Python exception, past all
        # of that. Nothing wider is caught: a bug stays a bug.
        hint = ""
        if isinstance(proof_version, int) and proof_version > PROOF_VERSION:
            # Nothing about the licence is wrong and the only action is an
            # upgrade: the engine speaks a version of the exchange this
            # build does not compute.
            hint = (
                f"; the challenge asks for proof_version {proof_version} and this "
                f"build computes {PROOF_VERSION}: upgrade the Sawabona SDK"
            )
        raise SawabonaError(f"proof kernel refused the challenge: {exc}{hint}") from exc

    result: dict[str, str] = {"challenge_id": challenge_id, "proof": proof_b64}
    if gpv_proof_b64 is not None:
        result["gpv_proof"] = gpv_proof_b64
    return result
