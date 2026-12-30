package pe

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
)

func loadTestRegistry(t *testing.T, entries []map[string]any) engine.Registry {
	t.Helper()
	dir := t.TempDir()
	domainsDir := filepath.Join(dir, "domains")
	if err := os.MkdirAll(domainsDir, 0o755); err != nil {
		t.Fatalf("mkdir domains: %v", err)
	}
	payload, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatalf("marshal registry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(domainsDir, "arbitration-registry.json"), payload, 0o600); err != nil {
		t.Fatalf("write registry: %v", err)
	}
	return engine.LoadRegistry(dir)
}

func sensorBody(id, origin string, offset, length int64) map[string]any {
	return map[string]any{
		"id":        id,
		"name":      id,
		"type":      "sensor",
		"sensorId":  id,
		"origin":    origin,
		"region":    map[string]any{"offset": float64(offset), "length": float64(length)},
		"ttlMs":     float64(300_000),
		"active":    false,
		"lastValue": []any{},
	}
}

func TestSourceProviderAliases(t *testing.T) {
	p := New(8, "https://127.0.0.1:1")
	cases := []struct {
		id     string
		origin string
		want   string
	}{
		{"c0", "acp.openclaw.target.assessment", "acp"},
		{"c1", "openclaw", "acp"},
		{"c2", "openclaw.agent.reply", "acp"},
		{"c3", "ollama", "localai"},
		{"c4", "localaistack", "localai"},
		{"c5", "localai.x-mcp-y", "localai"},
		{"c6", "mqtt", "mqtt"},
		{"c7", "", "sensor"},
		{"c8", "signal", "sensor"},
	}
	for _, tc := range cases {
		if _, err := p.CreateSource(sensorBody(tc.id, tc.origin, 0, 1)); err != nil {
			t.Fatalf("CreateSource(%s): %v", tc.id, err)
		}
		if got := p.sources[tc.id].provider(); got != tc.want {
			t.Errorf("origin %q: provider() = %q, want %q", tc.origin, got, tc.want)
		}
	}

	if _, err := p.CreateSource(map[string]any{
		"id":           "seed",
		"name":         "seed",
		"type":         "test",
		"machineId":    "m",
		"machineName":  "m",
		"sequenceName": "s",
		"region":       map[string]any{"offset": float64(0), "length": float64(1)},
		"inputs":       []any{[]any{1.0}},
		"loop":         true,
		"active":       true,
	}); err != nil {
		t.Fatalf("CreateSource(seed): %v", err)
	}
	if got := p.sources["seed"].provider(); got != "synthetic" {
		t.Errorf("test source provider() = %q, want %q", got, "synthetic")
	}

	if _, err := p.CreateSource(sensorBody("unknown", "somesurface.x", 0, 1)); err != nil {
		t.Fatalf("CreateSource(unknown): %v", err)
	}
	if got := engine.DeterminismRank(p.sources["unknown"].provider()); got != 1 {
		t.Errorf("DeterminismRank(%q) = %v, want 1", p.sources["unknown"].provider(), got)
	}
}

func TestFoldDeclaredRuleAndUnrankedReview(t *testing.T) {
	reg := loadTestRegistry(t, []map[string]any{
		{"cell": 50, "rule": "PRECEDENCE", "providerRanks": map[string]int{"acp": 1, "machine": 3}},
		{"cell": 52, "rule": "PRECEDENCE", "providerRanks": map[string]int{"acp": 3, "machine": 3}},
		{"cell": 53, "rule": "PRECEDENCE", "providerRanks": map[string]int{"acp": 1, "machine": 3}},
		{"cell": 54, "rule": "PRECEDENCE", "providerRanks": map[string]int{"acp": 1, "machine": 3}},
		{"cell": 55, "rule": "PRECEDENCE", "providerRanks": map[string]int{"acp": 1, "machine": 3}},
	})

	p := New(64, "https://127.0.0.1:1")
	p.registry = reg

	space := make([]float64, 64)
	space[51] = 0.2
	p.adoptSpace(space)

	// Named provider (`acp.*`) across cells 50..52: 50 declared (acp:1 < machine:3),
	// 51 undeclared, 52 declared with equal ranks (3 == 3).
	if _, err := p.CreateSource(sensorBody("agent", "acp.openclaw.target.assessment", 50, 3)); err != nil {
		t.Fatalf("CreateSource(agent): %v", err)
	}
	if !p.updateSensor("agent", []float64{1, 1, 1}) {
		t.Fatalf("updateSensor(agent) returned false")
	}

	// Unnamed synthetic seed on declared cell 53 keeps T_M with review=provider-unranked.
	if _, err := p.CreateSource(map[string]any{
		"id":           "seed",
		"name":         "unnamed seed",
		"type":         "test",
		"machineId":    "m",
		"machineName":  "m",
		"sequenceName": "s",
		"region":       map[string]any{"offset": float64(53), "length": float64(1)},
		"inputs":       []any{[]any{1.0}},
		"loop":         true,
		"active":       true,
	}); err != nil {
		t.Fatalf("CreateSource(seed): %v", err)
	}

	// `openclaw` origin aliases to `acp`, so declared cell 54 applies PRECEDENCE.
	if _, err := p.CreateSource(sensorBody("openclaw-src", "openclaw", 54, 1)); err != nil {
		t.Fatalf("CreateSource(openclaw-src): %v", err)
	}
	if !p.updateSensor("openclaw-src", []float64{1}) {
		t.Fatalf("updateSensor(openclaw-src) returned false")
	}

	// Unnamed `mqtt` live sensor on declared cell 55 keeps T_M with review=provider-unranked.
	if _, err := p.CreateSource(sensorBody("mqtt-src", "mqtt", 55, 1)); err != nil {
		t.Fatalf("CreateSource(mqtt-src): %v", err)
	}
	if !p.updateSensor("mqtt-src", []float64{1}) {
		t.Fatalf("updateSensor(mqtt-src) returned false")
	}

	for cell := int64(50); cell <= 55; cell++ {
		p.osreFold[cell] = [2]string{"Peer", "or"}
	}

	var folds []any
	v := p.assembleRecording(&folds)

	near := func(cell int, want float64, why string) {
		t.Helper()
		if math.Abs(v[cell]-want) >= 1e-12 {
			t.Errorf("cell %d (%s): got %v, want %v", cell, why, v[cell], want)
		}
	}
	near(50, 0.0, "PRECEDENCE: machine 0 beats acp 1")
	near(51, 1.0, "undeclared cell keeps T_M = max(1, 0.2)")
	near(52, 1.0, "equal ranks fall back to T_M")
	near(53, 1.0, "unnamed synthetic keeps T_M")
	near(54, 0.0, "openclaw aliases to acp under PRECEDENCE")
	near(55, 1.0, "unnamed mqtt keeps T_M")

	if len(folds) != 6 {
		t.Fatalf("len(folds) = %d, want 6", len(folds))
	}
	foldAt := func(i int) map[string]any { return folds[i].(map[string]any) }
	for i, wantCell := range []int64{50, 51, 52, 53, 54, 55} {
		if got := foldAt(i)["cell"]; got != wantCell {
			t.Fatalf("folds[%d].cell = %v, want %d", i, got, wantCell)
		}
	}

	// Cell 50: named acp -> declared-rule PRECEDENCE, osre kept.
	f0 := foldAt(0)
	if f0["resolution"] != "declared-rule" || f0["rule"] != "PRECEDENCE" || f0["kept"] != "osre" {
		t.Errorf("cell 50 fold unexpected: %#v", f0)
	}
	if f0["source"].(map[string]any)["provider"] != "acp" || f0["osre"].(map[string]any)["machine"] != "Peer" {
		t.Errorf("cell 50 fold sides unexpected: %#v", f0)
	}
	if _, hasReview := f0["review"]; hasReview {
		t.Errorf("cell 50 should not carry review: %#v", f0)
	}

	// Cell 51: undeclared -> osre-fold, no declaredRule or review.
	f1 := foldAt(1)
	if f1["resolution"] != "osre-fold" || f1["operator"] != "or" || f1["kept"] != "source" {
		t.Errorf("cell 51 fold unexpected: %#v", f1)
	}
	if _, ok := f1["declaredRule"]; ok {
		t.Errorf("cell 51 should not carry declaredRule: %#v", f1)
	}
	if _, ok := f1["review"]; ok {
		t.Errorf("cell 51 should not carry review: %#v", f1)
	}

	// Cell 52: declared equal ranks -> osre-fold with declaredRule, no provider-unranked review.
	f2 := foldAt(2)
	if f2["resolution"] != "osre-fold" || f2["declaredRule"] != "PRECEDENCE" {
		t.Errorf("cell 52 fold unexpected: %#v", f2)
	}
	if _, ok := f2["review"]; ok {
		t.Errorf("cell 52 should not carry review: %#v", f2)
	}

	// Cell 53: unnamed synthetic -> osre-fold with review=provider-unranked.
	f3 := foldAt(3)
	if f3["resolution"] != "osre-fold" || f3["declaredRule"] != "PRECEDENCE" || f3["review"] != "provider-unranked" {
		t.Errorf("cell 53 fold unexpected: %#v", f3)
	}
	if f3["source"].(map[string]any)["provider"] != "synthetic" {
		t.Errorf("cell 53 source provider = %v, want synthetic", f3["source"].(map[string]any)["provider"])
	}

	// Cell 54: openclaw alias -> acp -> declared-rule PRECEDENCE, osre kept.
	f4 := foldAt(4)
	if f4["resolution"] != "declared-rule" || f4["rule"] != "PRECEDENCE" || f4["kept"] != "osre" {
		t.Errorf("cell 54 fold unexpected: %#v", f4)
	}
	if f4["source"].(map[string]any)["provider"] != "acp" {
		t.Errorf("cell 54 source provider = %v, want acp", f4["source"].(map[string]any)["provider"])
	}
	if _, ok := f4["review"]; ok {
		t.Errorf("cell 54 should not carry review: %#v", f4)
	}

	// Cell 55: unnamed mqtt -> osre-fold with review=provider-unranked.
	f5 := foldAt(5)
	if f5["resolution"] != "osre-fold" || f5["declaredRule"] != "PRECEDENCE" || f5["review"] != "provider-unranked" {
		t.Errorf("cell 55 fold unexpected: %#v", f5)
	}
	if f5["source"].(map[string]any)["provider"] != "mqtt" {
		t.Errorf("cell 55 source provider = %v, want mqtt", f5["source"].(map[string]any)["provider"])
	}

	// Contention counters record on push only; assemble() does not mutate counters.
	p.recordContention()
	if len(p.contention.folds) != 6 {
		t.Fatalf("recorded folds = %d, want 6", len(p.contention.folds))
	}
	if got := p.contention.counters["agent"]; got != [2]uint64{1, 1} {
		t.Errorf("agent counter = %v, want [1 1]", got)
	}
	if got := p.contention.counters["openclaw-src"]; got != [2]uint64{1, 1} {
		t.Errorf("openclaw-src counter = %v, want [1 1]", got)
	}
	if got := p.contention.counters["seed"]; got != [2]uint64{1, 0} {
		t.Errorf("seed counter = %v, want [1 0]", got)
	}
	if got := p.contention.counters["mqtt-src"]; got != [2]uint64{1, 0} {
		t.Errorf("mqtt-src counter = %v, want [1 0]", got)
	}

	_ = p.assemble()
	if got := p.contention.counters["agent"]; got != [2]uint64{1, 1} {
		t.Errorf("assemble() mutated agent counter: %v", got)
	}

	p.Reset(false)
	if len(p.contention.folds) != 0 {
		t.Errorf("Reset() left %d folds", len(p.contention.folds))
	}
}
