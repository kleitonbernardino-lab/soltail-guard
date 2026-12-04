"""Cryptographic provenance receipts: RFC 8785 JCS + chained SHA-256 + Ed25519 (RFC 8032) + Solana Memo 32B helper."""

from __future__ import annotations

import hashlib
import os
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from soltail_guard.clients import MEMO_PROGRAM_ID
from soltail_guard.jcs import canonicalize_jcs_bytes
from soltail_guard.rules_engine import (
    evaluate_snapshot,
    load_exclusion_registry,
    load_policy,
)

RECEIPT_SCHEMA_VERSION = "soltail.receipt.v2"

_EPHEMERAL_PRIVATE_KEY: Ed25519PrivateKey | None = None


def sha256_jcs(obj: Any) -> str:
    """Compute hex SHA-256 over RFC 8785 JCS canonical UTF-8 bytes."""
    return hashlib.sha256(canonicalize_jcs_bytes(obj)).hexdigest()


def _get_signing_key() -> tuple[Ed25519PrivateKey, str]:
    """Load 32-byte Ed25519 seed from SOLTAIL_SIGNING_SEED_HEX or use a declared session ephemeral key."""
    global _EPHEMERAL_PRIVATE_KEY
    seed_hex = os.environ.get("SOLTAIL_SIGNING_SEED_HEX", "").strip()
    if seed_hex:
        try:
            raw = bytes.fromhex(seed_hex)
            if len(raw) == 32:
                return Ed25519PrivateKey.from_private_bytes(raw), "env_configured"
        except ValueError:
            pass
    if _EPHEMERAL_PRIVATE_KEY is None:
        _EPHEMERAL_PRIVATE_KEY = Ed25519PrivateKey.generate()
    return _EPHEMERAL_PRIVATE_KEY, "ephemeral_session"


def build_memo_anchor_payload(receipt_hash_hex: str) -> dict[str, Any]:
    """Build CoinGecko-license-compliant Solana Memo payload containing ONLY the opaque 32-byte SHA-256 hash.

    CRITICAL COMPLIANCE RULE: Never publish raw CoinGecko prices, volumes, or holder payloads on-chain.
    Only the 32-byte cryptographic commitment hash is anchored.
    """
    memo_utf8 = f"soltail:v2:{receipt_hash_hex}"
    return {
        "program_id": MEMO_PROGRAM_ID,
        "memo_utf8": memo_utf8,
        "hash_bytes_len": 32,
        "coingecko_data_onchain": False,
        "compliance_note": "Anchors ONLY the opaque 32-byte SHA-256 receipt digest; zero CoinGecko market/onchain data is written on-chain.",
    }


def issue_receipt(
    *,
    snapshot: dict[str, Any],
    assessment: dict[str, Any],
    policy: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
    prev_receipt_hash: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    """Emit a chained RFC 8785 JCS + SHA-256 + Ed25519 signed cryptographic receipt."""
    pol = policy or load_policy()
    reg = registry or load_exclusion_registry()

    input_snapshot_hash = sha256_jcs(snapshot)
    policy_digest = sha256_jcs(pol)
    registry_digest = sha256_jcs(reg)
    deterministic_output_hash = sha256_jcs(assessment)

    body = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "canonicalization": "RFC8785-JCS",
        "hash_algorithm": "SHA-256",
        "mint": snapshot.get("mint"),
        "snapshot_captured_at_utc": snapshot.get("captured_at_utc"),
        "policy_version": pol.get("policy_version"),
        "exclusion_registry_version": reg.get("registry_version"),
        "input_snapshot_hash": input_snapshot_hash,
        "policy_digest": policy_digest,
        "registry_digest": registry_digest,
        "deterministic_output_hash": deterministic_output_hash,
        "prev_receipt_hash": prev_receipt_hash,
    }
    receipt_hash = sha256_jcs(body)

    if private_key is not None:
        sk = private_key
        key_origin = "injected"
    else:
        sk, key_origin = _get_signing_key()

    pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig_bytes = sk.sign(bytes.fromhex(receipt_hash))

    return {
        **body,
        "receipt_hash": receipt_hash,
        "signature": {
            "algorithm": "Ed25519",
            "rfc": "RFC8032",
            "key_origin": key_origin,
            "public_key_hex": pk_bytes.hex(),
            "signature_hex": sig_bytes.hex(),
        },
        "solana_memo_anchor": build_memo_anchor_payload(receipt_hash),
    }


def verify_receipt(
    *,
    receipt: dict[str, Any],
    snapshot: dict[str, Any],
    policy: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Offline bit-for-bit verification: recomputes Layer 2 assessment, all 5 SHA-256 digests, and Ed25519 signature."""
    pol = policy or load_policy()
    reg = registry or load_exclusion_registry()

    replayed_assessment = evaluate_snapshot(snapshot, policy=pol, registry=reg)
    calc_input = sha256_jcs(snapshot)
    calc_policy = sha256_jcs(pol)
    calc_registry = sha256_jcs(reg)
    calc_output = sha256_jcs(replayed_assessment)

    rebuilt_body = {
        "schema_version": receipt.get("schema_version"),
        "canonicalization": receipt.get("canonicalization"),
        "hash_algorithm": receipt.get("hash_algorithm"),
        "mint": receipt.get("mint"),
        "snapshot_captured_at_utc": receipt.get("snapshot_captured_at_utc"),
        "policy_version": receipt.get("policy_version"),
        "exclusion_registry_version": receipt.get("exclusion_registry_version"),
        "input_snapshot_hash": receipt.get("input_snapshot_hash"),
        "policy_digest": receipt.get("policy_digest"),
        "registry_digest": receipt.get("registry_digest"),
        "deterministic_output_hash": receipt.get("deterministic_output_hash"),
        "prev_receipt_hash": receipt.get("prev_receipt_hash"),
    }
    calc_receipt_hash = sha256_jcs(rebuilt_body)

    checks = {
        "input_snapshot_hash_match": calc_input == receipt.get("input_snapshot_hash"),
        "policy_digest_match": calc_policy == receipt.get("policy_digest"),
        "registry_digest_match": calc_registry == receipt.get("registry_digest"),
        "deterministic_output_hash_match": calc_output == receipt.get("deterministic_output_hash"),
        "receipt_hash_match": calc_receipt_hash == receipt.get("receipt_hash"),
        "ed25519_signature_valid": False,
    }

    sig_obj = receipt.get("signature") or {}
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(sig_obj.get("public_key_hex") or "")))
        sig_bytes = bytes.fromhex(str(sig_obj.get("signature_hex") or ""))
        pk.verify(sig_bytes, bytes.fromhex(calc_receipt_hash))
        checks["ed25519_signature_valid"] = True
    except (ValueError, InvalidSignature):
        checks["ed25519_signature_valid"] = False

    valid = all(checks.values())
    return {
        "valid": valid,
        "checks": checks,
        "recomputed": {
            "input_snapshot_hash": calc_input,
            "policy_digest": calc_policy,
            "registry_digest": calc_registry,
            "deterministic_output_hash": calc_output,
            "receipt_hash": calc_receipt_hash,
        },
        "replayed_assessment": replayed_assessment,
    }
