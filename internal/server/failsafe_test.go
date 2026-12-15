package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestFailSafeVectorGOVR25(t *testing.T) {
	t.Setenv("RE_LOAD_MACHINES", "0")
	t.Setenv("VECTOR_DIMENSION", "32")
	h, err := NewHandler("RE")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	req := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// Default unconfigured state.
	code, state := req("GET", "/api/engine/failsafe", nil)
	if code != 200 || state["configured"] != false || state["engineFailSafeVectorAsserted"] != false {
		t.Fatalf("unexpected default failsafe: %d %v", code, state)
	}
	// Activating before configuring returns 409.
	if code, _ = req("POST", "/api/engine/failsafe/activate", map[string]any{"reason": "test"}); code != 409 {
		t.Fatalf("expected 409 when unconfigured, got %d", code)
	}
	// Invalid key returns 400.
	if code, _ = req("PUT", "/api/engine/failsafe", map[string]any{"failSafeVector": map[string]any{"bad": 1.0}}); code != 400 {
		t.Fatalf("expected 400 for invalid cell key, got %d", code)
	}

	// Register a minimal trigger machine: input cell 0 == 1.0 -> outputs [1.0, 1.0] at cells 10..11.
	machineDoc := map[string]any{
		"version": "1.0.0",
		"machine": map[string]any{
			"id": "M_TRIG", "name": "M_TRIG", "arbiterRule": "PASSTHROUGH",
			"matchAlgorithm": "equals", "outputMergeTransformation": "or",
			"perceptualMapping": map[string]any{
				"input":  map[string]any{"offset": 0, "length": 1},
				"output": map[string]any{"offset": 10, "length": 2},
			},
			"sequences": []any{map[string]any{
				"id": "s1", "name": "s1", "schemaVersion": "1.0",
				"events": []any{map[string]any{
					"id": "e0", "isInitial": true,
					"elements":     []any{map[string]any{"value": 1.0, "comparatorType": "equals"}},
					"nextEventIds": []any{},
					"outputEvents": []any{map[string]any{"id": "o0", "vector": []any{1.0, 1.0}}},
				}},
			}},
		},
	}
	if code, body := req("POST", "/api/machines", machineDoc); code != 201 && code != 200 {
		t.Fatalf("register machine: %d %v", code, body)
	}

	// Configure s_safe: cell 20 = 1.0, cell 11 = 0.0 (overrides machine output 1.0 on cell 11), trigger on cell 10.
	code, state = req("PUT", "/api/engine/failsafe", map[string]any{
		"failSafeVector": map[string]any{"20": 1.0, "11": 0.0},
		"triggerCells":   []any{10},
	})
	if code != 200 || state["configured"] != true || state["active"] != false {
		t.Fatalf("configure failsafe: %d %v", code, state)
	}

	// Step 0: input 0 -> trigger does not fire -> s_safe inactive.
	code, _ = req("POST", "/api/perceive", map[string]any{"vector": []any{0.0}})
	if code != 200 {
		t.Fatalf("step 0 perceive: %d", code)
	}
	_, state = req("GET", "/api/engine/failsafe", nil)
	if state["active"] != false {
		t.Fatalf("expected inactive after step 0, got %v", state)
	}

	// Step 1: input 1 -> machine asserts cell 10=1.0, 11=1.0 -> auto-activates s_safe!
	// Cell 20 becomes 1.0 and cell 11 is forced to 0.0 in OSRE(1).
	code, _ = req("POST", "/api/perceive", map[string]any{"vector": []any{1.0}})
	if code != 200 {
		t.Fatalf("step 1 perceive: %d", code)
	}
	_, state = req("GET", "/api/engine/failsafe", nil)
	if state["active"] != true || state["engineFailSafeVectorAsserted"] != true || state["reason"] != "trigger-cell:10" {
		t.Fatalf("expected trigger activation, got %v", state)
	}
	_, pair := req("GET", "/api/engine/steps/1/pair", nil)
	osre := pair["osre"].(map[string]any)["nonZero"].([]any)
	cells := map[int]float64{}
	for _, entry := range osre {
		m := entry.(map[string]any)
		cells[int(m["index"].(float64))] = m["value"].(float64)
	}
	if cells[20] != 1.0 || cells[11] != 0.0 {
		t.Fatalf("expected s_safe cell 20=1.0 and cell 11=0.0 in OSRE(1), got %v", cells)
	}

	// Release clears active while keeping configuration.
	code, state = req("POST", "/api/engine/failsafe/release", nil)
	if code != 200 || state["active"] != false || state["configured"] != true {
		t.Fatalf("release failsafe: %d %v", code, state)
	}
	// Manual activate + reset clears active while keeping configuration.
	code, state = req("POST", "/api/engine/failsafe/activate", map[string]any{"reason": "operator"})
	if code != 200 || state["active"] != true || state["reason"] != "operator" {
		t.Fatalf("manual activate: %d %v", code, state)
	}
	code, _ = req("POST", "/api/engine/reset", map[string]any{})
	if code != 200 {
		t.Fatalf("reset: %d", code)
	}
	_, state = req("GET", "/api/engine/failsafe", nil)
	if state["active"] != false || state["configured"] != true {
		t.Fatalf("expected reset to clear active and keep config, got %v", state)
	}
}
