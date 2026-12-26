package engine

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func storeRecord(id string, commit uint64) map[string]any {
	return map[string]any{
		"format": "re-kline/1", "id": id,
		"focal":   map[string]any{"machine": "m", "sequence": "s"},
		"outcome": "completed",
		"open":    map[string]any{"step": 0},
		"close":   map[string]any{"commit": commit, "step": 0},
	}
}

// RealityEngine_CI#1160: opening reads nothing; the first use reads the
// directory, and an append into an unread store keeps what was there.
func TestKlineStoreIsReadOnFirstUseNotAtOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "segment-1.jsonl"), []byte(jcs(storeRecord("a", 1))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(dir, "index.json")

	s, err := openKlineStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(index); err == nil {
		t.Fatal("open wrote index.json: the store was read at open")
	}
	if len(s.metas) != 0 {
		t.Fatalf("open indexed %d records", len(s.metas))
	}

	// Concurrent first uses (K-line routes under the read lock) share one load.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); s.stats(defaultKlineControls()) }()
	}
	wg.Wait()
	if _, err := os.Stat(index); err != nil {
		t.Fatal("first use did not read the store")
	}
	if len(s.metas) != 1 {
		t.Fatalf("got %d records, want 1", len(s.metas))
	}

	fresh, err := openKlineStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.append([]map[string]any{storeRecord("b", 2)}, "f", 2); err != nil {
		t.Fatal(err)
	}
	if len(fresh.metas) != 2 {
		t.Fatalf("append into an unread store: %d records, want 2", len(fresh.metas))
	}

	budget, err := openKlineStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	budget.refreshWarnings(defaultKlineControls())
	if len(budget.metas) != 2 {
		t.Fatalf("a budget change did not read the store: %d records", len(budget.metas))
	}
}
