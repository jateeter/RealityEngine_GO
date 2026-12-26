package server

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestEngineProcessHistoryAndReset(t *testing.T) {
	t.Setenv("VECTOR_DIMENSION", "16")
	h := machinesHandler(t)
	_, out := send(t, h, "POST", "/api/machines", fooMachine) // input region at 10, length 1
	id := out["machine"].(map[string]any)["id"].(string)

	// Machine-space: the vector goes to every machine whole, so the corpus's
	// Zed (one-cell events) fires alongside Foo: a, then b.
	send(t, h, "POST", "/api/engine/process", `{"vector": [1]}`)
	_, p := send(t, h, "POST", "/api/engine/process", `{"vector": [0]}`)
	result := p["result"].(map[string]any)
	if outs := result["outputs"].([]any); len(outs) != 2 || result["inputEvent"].([]any)[0] != 0.0 {
		t.Fatalf("machine-space: %v", p)
	}

	// The audit trail is newest first, enveloped, and ?limit takes the newest.
	_, hist := send(t, h, "GET", "/api/engine/history", "")
	entries := hist["history"].([]any)
	first := entries[0].(map[string]any)
	if len(entries) != 2 || first["type"] != "engine-process" || first["result"].(map[string]any)["inputEvent"].([]any)[0] != 0.0 {
		t.Fatalf("%v", hist)
	}
	if _, hist := send(t, h, "GET", "/api/engine/history?limit=1", ""); len(hist["history"].([]any)) != 1 {
		t.Fatalf("%v", hist)
	}

	// Active events: Foo's a is active again after b's hand-off back.
	_, act := send(t, h, "GET", "/api/engine/active", "")
	found := false
	for _, e := range act["activeEvents"].([]any) {
		e := e.(map[string]any)
		if e["machineId"] == id && e["sequenceId"] == "s" && e["vector"].(map[string]any)["id"] == "a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a is not listed active: %v", act)
	}

	// Universal: a 16-cell vector is decomposed; Foo reads cell 10.
	cells := make([]string, 16)
	for i := range cells {
		cells[i] = "0"
	}
	cells[10] = "1"
	send(t, h, "POST", "/api/engine/process", `{"vector": [`+strings.Join(cells, ",")+`]}`)
	cells[10] = "0"
	_, u := send(t, h, "POST", "/api/engine/process", `{"vector": [`+strings.Join(cells, ",")+`]}`)
	if outs := u["result"].(map[string]any)["outputs"].([]any); len(outs) != 1 {
		t.Fatalf("universal: %v", u)
	}

	// Reset: Foo back to its initial events; the audit trail survives.
	send(t, h, "POST", "/api/engine/process", `{"vector": [1]}`) // activates b
	if _, r := send(t, h, "POST", "/api/engine/reset?clearAudit=1", ""); r["success"] != true || r["auditCleared"] != true {
		t.Fatalf("%v", r)
	}
	if _, r := send(t, h, "POST", "/api/engine/reset", `{"clearAudit": false`); r["auditCleared"] != false {
		t.Fatalf("a malformed body must not refuse the reset: %v", r)
	}
	if _, p := send(t, h, "POST", "/api/engine/process", `{"vector": [0]}`); len(p["result"].(map[string]any)["outputs"].([]any)) != 0 {
		t.Fatalf("b survived the reset: %v", p)
	}
	if _, hist := send(t, h, "GET", "/api/engine/history", ""); len(hist["history"].([]any)) != 6 {
		t.Fatalf("%v", hist)
	}
}

func TestEngineClockAndStats(t *testing.T) {
	h := machinesHandler(t)
	_, c := send(t, h, "GET", "/api/engine/clock", "")
	if len(c["instance"].(string)) != 36 || c["lamport"] != 0.0 || c["step"] != -1.0 {
		t.Fatalf("%v", c)
	}
	_, s := send(t, h, "GET", "/api/engine/stats", "")
	stats := s["stats"].(map[string]any)
	if stats["machineCount"] != 2.0 || stats["mappingVersion"] != 2.0 {
		t.Fatalf("%v", s)
	}
}

// A vote (SURFACE_SPEC 1.7.0, RealityEngine_CI#1175) is answered with a signed
// verdict and commits nothing: no history record, no clock tick, no change to
// any machine's active events.
func TestEngineProcessACSVote(t *testing.T) {
	dir := t.TempDir()
	policy := dir + "/policy.json"
	key := dir + "/acs.key"
	writeTestFile(t, policy, `{"policyVersion":"re-a2a-policy-v0.1","default":{"disposition":"deny"},
	  "rules":[{"id":"r","hook":"protocols/MCP/tools/call","when":{"field":"request.name","op":"eq","value":"re.read_state"},
	  "then":{"disposition":"allow","reason":"read"}}]}`)
	writeTestFile(t, key, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n")
	t.Setenv("VECTOR_DIMENSION", "16")
	t.Setenv("RE_ACS_POLICY_PATH", policy)
	t.Setenv("INSTANCE_ACS_KEY_FILE", key)
	h := machinesHandler(t)
	send(t, h, "POST", "/api/machines", fooMachine)
	_, act0 := send(t, h, "GET", "/api/engine/active", "")
	_, clk0 := send(t, h, "GET", "/api/engine/clock", "")

	code, v := send(t, h, "POST", "/api/engine/process",
		`{"acsVote":{"voteId":"vote-1","hook":"protocols/MCP/tools/call","request":{"name":"re.read_state"}}}`)
	res, _ := v["result"].(map[string]any)
	verdict, _ := res["acsVerdict"].(map[string]any)
	sig, _ := verdict["signature"].(string)
	_, clk := send(t, h, "GET", "/api/engine/clock", "")
	if code != 200 || verdict["verdict"] != "allow" || verdict["ruleId"] != "r" || len(sig) != 64 ||
		verdict["instanceUuid"] == "" || verdict["instanceUuid"] != clk["instance"] {
		t.Fatalf("%d %v", code, v)
	}
	if _, hist := send(t, h, "GET", "/api/engine/history", ""); len(hist["history"].([]any)) != 0 {
		t.Fatalf("a vote recorded history: %v", hist)
	}
	if _, act := send(t, h, "GET", "/api/engine/active", ""); !reflect.DeepEqual(act, act0) {
		t.Fatalf("a vote moved active events")
	}
	// headers counts requests that carried no clock; it is not the clock.
	_, clk1 := send(t, h, "GET", "/api/engine/clock", "")
	for _, k := range []string{"instance", "lamport", "commit", "step"} {
		if clk1[k] != clk0[k] {
			t.Fatalf("a vote ticked the clock (%s): %v -> %v", k, clk0, clk1)
		}
	}
	if code, _ := send(t, h, "POST", "/api/engine/process", `{"acsVote":{"voteId":"v","hook":"h"},"vector":[1]}`); code != 400 {
		t.Fatalf("a vote with a vector: %d", code)
	}
	if code, _ := send(t, h, "POST", "/api/engine/process", `{"acsVote":{"hook":"h"}}`); code != 400 {
		t.Fatalf("a vote without voteId: %d", code)
	}

	t.Setenv("INSTANCE_ACS_KEY_FILE", "")
	h2 := machinesHandler(t)
	if code, out := send(t, h2, "POST", "/api/engine/process", `{"acsVote":{"voteId":"v","hook":"h"}}`); code != 503 {
		t.Fatalf("an instance without a key voted: %d %v", code, out)
	}
}

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
