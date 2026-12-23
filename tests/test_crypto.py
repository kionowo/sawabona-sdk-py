"""Tests for the crypto module (native kernel-backed)."""

import base64

from sawabona_sdk._crypto import compute_proof, sha256_hex


class TestSha256Hex:
    def test_known_value(self):
        # SHA-256 of empty string
        assert sha256_hex(b"") == (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )

    def test_hello(self):
        result = sha256_hex(b"hello")
        assert len(result) == 64
        assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


class TestComputeProof:
    def test_deterministic(self):
        ops = [{"op_type": "translate", "params": {"x": 10}}]
        p1 = compute_proof("key", "dev", "ch1", 42, ops)
        p2 = compute_proof("key", "dev", "ch1", 42, ops)
        assert p1["proof"] == p2["proof"]
        assert p1["challenge_id"] == "ch1"
        assert "gpv_proof" not in p1  # not required by default

    def test_different_challenges_produce_different_proofs(self):
        p1 = compute_proof("key", "dev", "ch1", 1, [])
        p2 = compute_proof("key", "dev", "ch2", 1, [])
        assert p1["proof"] != p2["proof"]

    def test_different_seeds_produce_different_proofs(self):
        p1 = compute_proof("key", "dev", "ch1", 1, [])
        p2 = compute_proof("key", "dev", "ch1", 2, [])
        assert p1["proof"] != p2["proof"]

    def test_different_keys_produce_different_proofs(self):
        p1 = compute_proof("key1", "dev", "ch1", 1, [])
        p2 = compute_proof("key2", "dev", "ch1", 1, [])
        assert p1["proof"] != p2["proof"]

    def test_proof_is_valid_base64(self):
        result = compute_proof("key", "dev", "ch", 0, [])
        decoded = base64.b64decode(result["proof"])
        assert len(decoded) == 32  # HMAC-SHA256 → 32 bytes

    def test_with_multiple_ops(self):
        ops = [
            {"op_type": "translate", "params": {"x": 10}},
            {"op_type": "rotate", "params": {"angle": 90}},
        ]
        result = compute_proof("key", "dev", "ch1", 42, ops)
        assert "proof" in result
        assert "challenge_id" in result

    def test_gpv_proof_present_when_required(self):
        ops = [{"op_type": "rotate", "params": {"angle": 180}}]
        result = compute_proof(
            "key", "dev", "ch1", 42, ops, 1, require_gpv=True
        )
        assert "gpv_proof" in result
        assert len(base64.b64decode(result["gpv_proof"])) == 32

    def test_unsupported_proof_version_rejected(self):
        import pytest

        with pytest.raises(Exception):
            compute_proof("key", "dev", "ch1", 1, [], 2, False)

    def test_known_answer_vector_matches_kernel(self):
        # Byte-identical parity with sawabona-proof's pinned KAT golden — proves
        # the Python native extension, the Rust kernel and the server agree.
        #
        # No target set is passed: the family is derived from the bootstrap
        # secret inside the kernel. These inputs happen to derive
        # `geometric_forms`, which is what this vector was pinned against, so it
        # is unchanged — one chance in three, not design.
        ops = [{"op_type": "rotate", "params": {"angle": 180}}]
        result = compute_proof(
            "SAW-KAT-FIXED-KEY",
            "kat-device-hash",
            "chal_kat0000000001",
            7654321,
            ops,
            1,
            require_gpv=True,
        )
        got = base64.b64decode(result["gpv_proof"]).hex()
        assert got == "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e"
