// Package main implements an independent RFC 8785 (JCS) + SHA-256 + Ed25519 (RFC 8032)
// cross-runtime verifier in zero-dependency Go for SolTail Guard snapshots and receipts.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func escapeJCSString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatJCSNumber(v float64) (string, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "", fmt.Errorf("RFC 8785 JCS prohibits NaN/Inf")
	}
	if v == 0 {
		return "0", nil
	}
	absV := math.Abs(v)
	if math.Trunc(v) == v && absV >= 1e-6 && absV < 1e21 {
		return strconv.FormatFloat(v, 'f', 0, 64), nil
	}
	// Shortest round-trip representation matching ES6 / RFC 8785
	s := strconv.FormatFloat(v, 'e', -1, 64)
	parts := strings.Split(s, "e")
	mant := parts[0]
	exp, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", err
	}
	if exp >= -6 && exp < 21 {
		sign := ""
		if strings.HasPrefix(mant, "-") {
			sign = "-"
			mant = mant[1:]
		}
		digits := strings.ReplaceAll(mant, ".", "")
		intLen := len(mant)
		if dot := strings.IndexByte(mant, '.'); dot >= 0 {
			intLen = dot
		}
		newDot := intLen + exp
		var fixed string
		switch {
		case newDot <= 0:
			fixed = "0." + strings.Repeat("0", -newDot) + digits
		case newDot >= len(digits):
			fixed = digits + strings.Repeat("0", newDot-len(digits))
		default:
			fixed = digits[:newDot] + "." + digits[newDot:]
		}
		if strings.Contains(fixed, ".") {
			fixed = strings.TrimRight(fixed, "0")
			fixed = strings.TrimRight(fixed, ".")
		}
		return sign + fixed, nil
	}
	mant = strings.TrimSuffix(mant, ".0")
	signE := "+"
	absExp := exp
	if exp < 0 {
		signE = "-"
		absExp = -exp
	}
	return fmt.Sprintf("%se%s%d", mant, signE, absExp), nil
}

func canonicalizeValue(v any, buf *bytes.Buffer) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		// Preserve exact integer or IEEE-754 float per RFC 8785
		if i, err := val.Int64(); err == nil && !strings.ContainsAny(val.String(), ".eE") {
			buf.WriteString(strconv.FormatInt(i, 10))
			return nil
		}
		f, err := val.Float64()
		if err != nil {
			return err
		}
		ns, err := formatJCSNumber(f)
		if err != nil {
			return err
		}
		buf.WriteString(ns)
	case float64:
		ns, err := formatJCSNumber(val)
		if err != nil {
			return err
		}
		buf.WriteString(ns)
	case string:
		buf.WriteString(escapeJCSString(val))
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonicalizeValue(item, buf); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(escapeJCSString(k))
			buf.WriteByte(':')
			if err := canonicalizeValue(val[k], buf); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
	return nil
}

func canonicalizeJCS(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := canonicalizeValue(v, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
