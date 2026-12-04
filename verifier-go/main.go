package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type VerifyResult struct {
	File                     string `json:"file"`
	Valid                    bool   `json:"valid"`
	InputSnapshotHashMatch   bool   `json:"input_snapshot_hash_match"`
	ReceiptHashMatch         bool   `json:"receipt_hash_match"`
	Ed25519SignatureValid    bool   `json:"ed25519_signature_valid"`
	MemoAnchorZeroCGDataOnly bool   `json:"memo_anchor_zero_cg_data_only"`
	Error                    string `json:"error,omitempty"`
}

func sha256HexJCS(v any) (string, error) {
	canon, err := canonicalizeJCS(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func verifyBundleFile(path string) VerifyResult {
	res := VerifyResult{File: filepath.Base(path)}
	raw, err := os.ReadFile(path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		res.Error = fmt.Sprintf("json decode: %v", err)
		return res
	}

	snap, ok := root["snapshot"]
	if !ok {
		res.Error = "missing 'snapshot'"
		return res
	}
	recMap, ok := root["receipt"].(map[string]any)
	if !ok {
		res.Error = "missing 'receipt'"
		return res
	}

	// 1. Recompute input_snapshot_hash independently via Go RFC 8785 JCS + SHA-256
	calcInputHash, err := sha256HexJCS(snap)
	if err != nil {
		res.Error = fmt.Sprintf("jcs snapshot: %v", err)
		return res
	}
	recInputHash, _ := recMap["input_snapshot_hash"].(string)
	res.InputSnapshotHashMatch = calcInputHash == recInputHash

	// 2. Recompute receipt_hash over canonical receipt body
	bodyFields := []string{
		"schema_version",
		"canonicalization",
		"hash_algorithm",
		"mint",
		"snapshot_captured_at_utc",
		"policy_version",
		"exclusion_registry_version",
		"input_snapshot_hash",
		"policy_digest",
		"registry_digest",
		"deterministic_output_hash",
		"prev_receipt_hash",
	}
	body := make(map[string]any, len(bodyFields))
	for _, k := range bodyFields {
		body[k] = recMap[k]
	}
	calcReceiptHash, err := sha256HexJCS(body)
	if err != nil {
		res.Error = fmt.Sprintf("jcs receipt: %v", err)
		return res
	}
	recReceiptHash, _ := recMap["receipt_hash"].(string)
	res.ReceiptHashMatch = calcReceiptHash == recReceiptHash

	// 3. Independently verify Ed25519 (RFC 8032) signature using Go stdlib crypto/ed25519
	sigMap, _ := recMap["signature"].(map[string]any)
	pkHex, _ := sigMap["public_key_hex"].(string)
	sigHex, _ := sigMap["signature_hex"].(string)
	pkBytes, err1 := hex.DecodeString(pkHex)
	sigBytes, err2 := hex.DecodeString(sigHex)
	msgBytes, err3 := hex.DecodeString(calcReceiptHash)
	if err1 == nil && err2 == nil && err3 == nil && len(pkBytes) == ed25519.PublicKeySize && len(sigBytes) == ed25519.SignatureSize {
		res.Ed25519SignatureValid = ed25519.Verify(ed25519.PublicKey(pkBytes), msgBytes, sigBytes)
	}

	// 4. Verify CoinGecko license compliance: Memo anchor commits ONLY 32B SHA-256 hash
	memoMap, _ := recMap["solana_memo_anchor"].(map[string]any)
	cgOnchain, okFlag := memoMap["coingecko_data_onchain"].(bool)
	memoUtf8, _ := memoMap["memo_utf8"].(string)
	res.MemoAnchorZeroCGDataOnly = okFlag && !cgOnchain && memoUtf8 == ("soltail:v2:"+calcReceiptHash)

	res.Valid = res.InputSnapshotHashMatch && res.ReceiptHashMatch && res.Ed25519SignatureValid && res.MemoAnchorZeroCGDataOnly
	return res
}

func main() {
	dir := flag.String("dir", "../snapshots", "Directory containing frozen SolTail Guard snapshot bundles")
	single := flag.String("file", "", "Optional single snapshot bundle file to verify")
	flag.Parse()

	start := time.Now()
	var files []string
	if *single != "" {
		files = []string{*single}
	} else {
		entries, err := os.ReadDir(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading dir %s: %v\n", *dir, err)
			os.Exit(1)
		}
		for _, e := range entries {
			if !e.IsDir() && filepath.Ext(e.Name()) == ".json" && e.Name() != "manifest.json" {
				files = append(files, filepath.Join(*dir, e.Name()))
			}
		}
		sort.Strings(files)
	}

	passed := 0
	results := make([]VerifyResult, 0, len(files))
	for _, f := range files {
		r := verifyBundleFile(f)
		results = append(results, r)
		if r.Valid {
			passed++
		}
	}

	summary := map[string]any{
		"verifier":    "soltail-verify-go (independent Go stdlib RFC 8785 JCS + Ed25519)",
		"total_files": len(files),
		"passed":      passed,
		"all_valid":   passed == len(files) && len(files) > 0,
		"elapsed_ms":  float64(time.Since(start).Microseconds()) / 1000.0,
		"results":     results,
	}
	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))
	if passed != len(files) || len(files) == 0 {
		os.Exit(1)
	}
}
