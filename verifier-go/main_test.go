package main

import (
	"path/filepath"
	"testing"
)

func TestAll25SnapshotsCrossRuntimePythonToGo(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("..", "snapshots", "*.json"))
	if err != nil {
		t.Fatalf("glob failed: %v", err)
	}
	checked := 0
	for _, m := range matches {
		if filepath.Base(m) == "manifest.json" {
			continue
		}
		res := verifyBundleFile(m)
		if !res.Valid {
			t.Errorf("cross-runtime verification failed for %s: %+v", m, res)
		}
		checked++
	}
	if checked < 25 {
		t.Fatalf("expected >= 25 snapshots verified by Go cross-runtime verifier, got %d", checked)
	}
}
