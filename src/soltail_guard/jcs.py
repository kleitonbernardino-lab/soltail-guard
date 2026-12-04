"""RFC 8785 (JSON Canonicalization Scheme - JCS) deterministic serializer."""

from __future__ import annotations

import math
from typing import Any


def _utf16_sort_key(text: str) -> bytes:
    """RFC 8785 Section 3.2.3: Sort object property names by UTF-16 code units."""
    return text.encode("utf-16-be")


def _escape_jcs_string(text: str) -> str:
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_number(val: int | float) -> str:
    """Serialize IEEE-754 double / int per RFC 8785 / ES6 Number.prototype.toString."""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if math.isnan(val) or math.isinf(val):
        raise ValueError("RFC 8785 JCS prohibits NaN and Infinity numbers.")
    if val == 0.0:
        return "0"

    # Exact integer floats within ES6 safe non-exponential range (< 1e21)
    abs_v = abs(val)
    if val.is_integer() and 1e-6 <= abs_v < 1e21:
        return str(int(val))

    # Python repr(float) uses David Gay / shortest round-trip IEEE-754 representation.
    # Normalize exponent syntax to match ES6/RFC 8785 (e+21, e-7 without leading zeros).
    s = repr(float(val))
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e", 1)
        exp = int(exp_str)
        if -6 <= exp < 21:
            # Expand into fixed decimal form per ES6 rules
            sign = "-" if mant.startswith("-") else ""
            digits = mant.lstrip("-").replace(".", "")
            dot_pos = mant.lstrip("-").find(".")
            int_len = len(mant.lstrip("-")) if dot_pos == -1 else dot_pos
            new_dot = int_len + exp
            if new_dot <= 0:
                fixed = "0." + ("0" * (-new_dot)) + digits
            elif new_dot >= len(digits):
                fixed = digits + ("0" * (new_dot - len(digits)))
            else:
                fixed = digits[:new_dot] + "." + digits[new_dot:]
            if "." in fixed:
                fixed = fixed.rstrip("0").rstrip(".")
            return sign + fixed
        if mant.endswith(".0"):
            mant = mant[:-2]
        sign_e = "+" if exp >= 0 else "-"
        return f"{mant}e{sign_e}{abs(exp)}"
    if s.endswith(".0") and abs_v < 1e21:
        return s[:-2]
    return s


def canonicalize_jcs(value: Any) -> str:
    """Return canonical RFC 8785 JSON string for any JSON-compatible Python structure."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 JCS requires string object keys, got {type(k).__name__}.")
            items.append((k, v))
        items.sort(key=lambda kv: _utf16_sort_key(kv[0]))
        return "{" + ",".join(f"{_escape_jcs_string(k)}:{canonicalize_jcs(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}")


def canonicalize_jcs_bytes(value: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 canonical JSON bytes."""
    return canonicalize_jcs(value).encode("utf-8")
