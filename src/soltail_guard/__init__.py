"""SolTail Guard v2.0.0 — Deterministic Solana Long-Tail Token Forensics & Verifiable AI Agent."""

__version__ = "2.1.0"

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent
from soltail_guard.jcs import canonicalize_jcs
from soltail_guard.receipts import issue_receipt, verify_receipt
from soltail_guard.rules_engine import evaluate_snapshot
from soltail_guard.verifier import verify_narrative_claims

__all__ = [
    "__version__",
    "TOOL_SCHEMAS",
    "SolTailAgent",
    "canonicalize_jcs",
    "evaluate_snapshot",
    "issue_receipt",
    "verify_receipt",
    "verify_narrative_claims",
]
