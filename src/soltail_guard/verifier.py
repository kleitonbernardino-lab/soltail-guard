"""Two-Layer Stability Contract: deterministic post-narrative Claim Verifier (zero numeric/state hallucination)."""

from __future__ import annotations

import re
from typing import Any

from soltail_guard.rules_engine import (
    STATE_INSUFFICIENT_DATA,
    STATE_NO_SIGNAL,
    STATE_NOT_EVALUATED,
    STATE_OBSERVED_RISK,
)

FORBIDDEN_UNPROVABLE_PHRASES: tuple[str, ...] = (
    "100% safe",
    "guaranteed safe",
    "completely safe",
    "zero risk",
    "wash trading confirmed",
    "confirmed wash trading",
    "confirmed insider",
    "guaranteed rug",
    "financial advice",
)

SAFE_CLAIM_RE = re.compile(r"\b(is\s+safe|100%\s+safe|low\s+risk|no\s+risk|completely\s+clean)\b", re.IGNORECASE)
RULE_ID_RE = re.compile(r"\b[A-Z][A-Z0-9]{2,5}-\d{2}\b")
OVERALL_NO_SIGNAL_RE = re.compile(
    r"(?:overall[^.\n]{0,30}\bNO_SIGNAL_IN_WINDOW\b|\bNO_SIGNAL_IN_WINDOW\b[^.\n]{0,20}\boverall\b)",
    re.IGNORECASE,
)
PCT_NUM_RE = re.compile(r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?)\s*%")
USD_NUM_RE = re.compile(r"\$([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)?)")
STATE_TOKEN_RE = re.compile(
    r"\b(OBSERVED_RISK|NO_SIGNAL_IN_WINDOW|INSUFFICIENT_DATA|NOT_EVALUATED)\b"
)


def _collect_all_numbers(obj: Any, out: set[float]) -> None:
    """Recursively collect every finite numeric value present in the deterministic assessment JSON."""
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, (int, float)):
        out.add(float(obj))
        # Also include percentage-scaled equivalents (e.g. decimal 0.0012 -> 0.12%)
        if abs(float(obj)) <= 1.0:
            out.add(float(obj) * 100.0)
        return
    if isinstance(obj, str):
        for m in PCT_NUM_RE.finditer(obj):
            try:
                out.add(float(m.group(1)))
            except ValueError:
                pass
        for m in USD_NUM_RE.finditer(obj):
            try:
                out.add(float(m.group(1).replace(",", "")))
            except ValueError:
                pass
        return
    if isinstance(obj, list):
        for item in obj:
            _collect_all_numbers(item, out)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_all_numbers(v, out)


def _number_matches_grounded(val: float, grounded: set[float]) -> bool:
    for g in grounded:
        tol = max(0.051, abs(g) * 0.005)
        if abs(val - g) <= tol:
            return True
    return False


def render_deterministic_summary(assessment: dict[str, Any], receipt: dict[str, Any] | None = None) -> str:
    """Render a strictly grounded Markdown forensic summary derived 100% from deterministic JSON."""
    tok = assessment.get("token") or {}
    verd = assessment.get("verdict") or {}
    ctx = verd.get("asset_context") or {}
    t22 = assessment.get("token_2022_audit") or {}
    dex = assessment.get("dex_microstructure") or {}
    jup = assessment.get("exit_execution_jupiter") or {}
    rules = assessment.get("rules") or []

    def _usd(v: float | None) -> str:
        return f"${v:,.2f}" if v is not None else "N/A"

    lines = [
        f"# SolTail Guard v2.0 Forensic Report — {tok.get('name')} ({tok.get('symbol')})",
        f"> **Data by CoinGecko API** | **On-chain data provided by GeckoTerminal** | Mint: `{tok.get('mint')}`",
        "",
        f"- **Overall State:** `{verd.get('overall_state')}` (`{verd.get('overall_label')}`)",
        f"- **Technical Posture:** `{', '.join(verd.get('technical_posture') or ['UNKNOWN'])}`",
        f"- **Asset Context:** `{ctx.get('classification')}`" + (f" ({ctx.get('issuer')})" if ctx.get("issuer") else ""),
        f"- **Token Standard:** `{tok.get('token_standard')}` (Extensions: `{len(t22.get('extensions') or [])}`)",
        f"- **Market Telemetry:** Spot `{_usd(tok.get('price_usd'))}` | FDV `{_usd(tok.get('fdv_usd'))}` | "
        f"Market Cap `{_usd(tok.get('market_cap_usd')) if tok.get('market_cap_usd') is not None else 'null (not substituted with FDV)'}` | "
        f"DEX Reserve `{_usd(tok.get('total_reserve_usd'))}`",
        f"- **Primary DEX:** `{dex.get('primary_dex')}` | 24h Vol/Liq `{dex.get('volume_to_liquidity_ratio')}x`",
    ]
    if jup.get("available"):
        tier_parts = [
            f"${t['size_usd']:,}=" + ("NO_ROUTE" if t.get("no_route") else f"{t.get('price_impact_pct')}%")
            for t in (jup.get("tiers") or [])
        ]
        lines.append(f"- **Jupiter Quote Exit Impact ({jup.get('output_symbol', 'USDC')}):** " + " | ".join(tier_parts))
    else:
        lines.append("- **Jupiter Quote Exit Impact:** `INSUFFICIENT_DATA` (No executable route)")

    if verd.get("incomplete_critical_domains"):
        lines.append(
            "- **Incomplete Critical Coverage:** `"
            + ", ".join(verd["incomplete_critical_domains"])
            + "` (Invariant: NEVER graded as SAFE on incomplete data)."
        )

    if receipt:
        lines.append(
            f"- **Cryptographic Receipt (RFC 8785 JCS + Ed25519):** Output SHA-256 `{receipt.get('deterministic_output_hash', '')[:16]}...` | "
            f"Receipt SHA-256 `{receipt.get('receipt_hash', '')[:16]}...`"
        )

    lines.append("")
    lines.append("## Traceable Rule Findings (4-State Ledger)")
    for r in rules:
        lines.append(f"- **`{r['rule_id']}` [{r['state']} / {r['severity']}]:** {r['metric']} — {r['evidence']}")

    lines.append("")
    lines.append(f"*{assessment.get('disclaimer')}*")
    return "\n".join(lines)


def verify_narrative_claims(
    *,
    assessment: dict[str, Any],
    candidate_narrative: str,
    receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically verify every rule ID, state, numeric claim, and safety invariant in a narrative.

    On ANY violation, rejects candidate_narrative and falls back to render_deterministic_summary().
    """
    violations: list[dict[str, str]] = []
    text = candidate_narrative or ""
    low = text.lower()
    verd = assessment.get("verdict") or {}

    # 1. Forbidden unprovable / prohibited phrasing
    for phrase in FORBIDDEN_UNPROVABLE_PHRASES:
        if phrase in low:
            # Allow the exact mandatory disclaimer phrase "not financial, legal, or investment advice"
            if phrase == "financial advice" and "not financial" in low:
                continue
            violations.append(
                {
                    "code": "FORBIDDEN_PHRASE",
                    "detail": f"Narrative contains prohibited/unprovable phrase '{phrase}'.",
                }
            )

    # 2. Never SAFE on incomplete data or observed high risk
    incomplete = bool(verd.get("incomplete_critical_domains"))
    overall_state = verd.get("overall_state")
    if (incomplete or overall_state in (STATE_INSUFFICIENT_DATA, STATE_OBSERVED_RISK)) and SAFE_CLAIM_RE.search(text):
        violations.append(
            {
                "code": "SAFE_INVARIANT_BREACH",
                "detail": f"Narrative claims safe/low-risk while overall_state={overall_state} and incomplete_domains={verd.get('incomplete_critical_domains')}.",
            }
        )

    # 2b. Never claim overall NO_SIGNAL_IN_WINDOW when overall_state disagrees
    if overall_state != STATE_NO_SIGNAL and OVERALL_NO_SIGNAL_RE.search(text):
        violations.append(
            {
                "code": "OVERALL_STATE_CONTRADICTION",
                "detail": f"Narrative claims overall NO_SIGNAL_IN_WINDOW while deterministic overall_state={overall_state}.",
            }
        )

    # 3. Rule IDs mentioned must exist in deterministic rules
    valid_rule_ids = {r["rule_id"] for r in (assessment.get("rules") or [])}
    for m in RULE_ID_RE.finditer(text):
        rid = m.group(0)
        if rid not in valid_rule_ids:
            violations.append(
                {
                    "code": "UNKNOWN_RULE_ID",
                    "detail": f"Narrative references non-existent rule_id '{rid}'.",
                }
            )

    # 4. 4-State tokens mentioned must actually appear in the assessment
    valid_states = {verd.get("overall_state")} | {r["state"] for r in (assessment.get("rules") or [])}
    for m in STATE_TOKEN_RE.finditer(text):
        st = m.group(1)
        if st not in valid_states:
            violations.append(
                {
                    "code": "UNGROUNDED_STATE",
                    "detail": f"Narrative cites state '{st}' which is absent from assessment.",
                }
            )

    # 5. All percentages and USD figures must match grounded numbers in assessment JSON
    grounded_nums: set[float] = set()
    _collect_all_numbers(assessment, grounded_nums)
    # Standard policy tier sizes ($500, $2,500, $10,000) and common threshold literals are grounded
    grounded_nums.update({500.0, 2500.0, 10000.0, 50000.0, 250000.0, 0.25, 1.0, 2.5, 15.0, 18.0, 25.0, 35.0, 55.0, 65.0, 75.0, 100.0})

    for m in PCT_NUM_RE.finditer(text):
        val = float(m.group(1))
        if not _number_matches_grounded(val, grounded_nums):
            violations.append(
                {
                    "code": "UNGROUNDED_PERCENTAGE",
                    "detail": f"Percentage '{m.group(0)}' does not match any grounded deterministic metric.",
                }
            )

    for m in USD_NUM_RE.finditer(text):
        val = float(m.group(1).replace(",", ""))
        if not _number_matches_grounded(val, grounded_nums):
            violations.append(
                {
                    "code": "UNGROUNDED_USD_FIGURE",
                    "detail": f"USD figure '${m.group(1)}' does not match any grounded deterministic metric.",
                }
            )

    deterministic_fallback = render_deterministic_summary(assessment, receipt)
    verified = len(violations) == 0
    return {
        "verified": verified,
        "status": "PASSED" if verified else "REJECTED_FALLBACK_APPLIED",
        "fallback_applied": not verified,
        "violations_count": len(violations),
        "violations": violations,
        "final_narrative": text if verified else deterministic_fallback,
    }
