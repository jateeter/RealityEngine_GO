package server

import (
	"os"
	"path/filepath"
	"testing"
)

// auditMachine is fooMachine with a determination on its completing event.
const auditMachine = `{"version": "1.0.0", "machine": {"name": "Fall Detection",
  "perceptualMapping": {"input": {"offset": 10, "length": 1}, "output": {"offset": 11, "length": 1}},
  "sequences": [{"id": "fall-confirmed", "name": "fall-confirmed", "events": [
    {"id": "fall-conf-v5", "isInitial": true, "elements": [{"value": 1}], "nextEventIds": ["fall-conf-v6"]},
    {"id": "fall-conf-v6", "elements": [{"value": 0}], "outputEvents": [{"id": "fall-conf-out", "vector": [1],
      "metadata": {"action": "emergency-dispatch", "ragStatusCode": "RED"}}]}]}]}}`

// SEMANTIC_AUDIT_CONTRACT.md, SURFACE_SPEC 1.4.0 "Semantic Audit" (#66): a step
// records one re:SequenceObservation per matched step, the completing one
// carries the determination and its IRIs from the manifest, and only
// clearAudit empties the trail.
func TestSemanticAuditTrail(t *testing.T) {
	t.Setenv("VECTOR_DIMENSION", "16")
	h := machinesHandler(t)
	base := "https://realityengine.example.org/machines/health-personal/FallDetection"
	manifest := filepath.Join(t.TempDir(), "abox-manifest.json")
	body := `{"machines": {"health-personal/FallDetection": {"name": "Fall Detection", "iri": "` + base + `#machine"}}}`
	if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEMANTICS_MANIFEST", manifest)

	if code, empty := send(t, h, "GET", "/api/audit/semantics", ""); code != 200 || empty["count"] != 0.0 || len(empty["records"].([]any)) != 0 {
		t.Fatalf("an empty trail is 200 with no records: %d %v", code, empty)
	}
	send(t, h, "POST", "/api/machines", auditMachine)
	// Cell 10 is Fall Detection's input: 1, then 0.
	send(t, h, "POST", "/api/perceive", `{"vector": [0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0]}`)
	send(t, h, "POST", "/api/perceive", `{"vector": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}`)

	_, trail := send(t, h, "GET", "/api/audit/semantics", "")
	records := trail["records"].([]any)
	var done map[string]any
	for _, r := range records {
		if rec := r.(map[string]any); rec["machineName"] == "Fall Detection" && rec["completed"] == true {
			done = rec
		}
	}
	if done == nil {
		t.Fatalf("no completed Fall Detection observation: %v", records)
	}
	want := map[string]any{
		"type": "re:SequenceObservation", "sequenceId": "fall-confirmed", "stepId": "fall-conf-v6",
		"machineIri": base + "#machine", "sequenceIri": base + "#seq-fall-confirmed",
		"stepIri": base + "#step-fall-conf-v6", "determinationIri": base + "#out-fall-conf-out",
		"actionCode": "emergency-dispatch", "ragStatus": "RED",
	}
	for k, v := range want {
		if done[k] != v {
			t.Errorf("%s: got %v, want %v", k, done[k], v)
		}
	}
	if trail["count"] != float64(len(records)) {
		t.Fatalf("count %v for %d records", trail["count"], len(records))
	}
	if _, one := send(t, h, "GET", "/api/audit/semantics?limit=1", ""); len(one["records"].([]any)) != 1 {
		t.Fatalf("limit=1: %v", one)
	}

	if _, r := send(t, h, "POST", "/api/engine/reset", `{}`); r["auditCleared"] != false {
		t.Fatalf("plain reset: %v", r)
	}
	if _, kept := send(t, h, "GET", "/api/audit/semantics", ""); kept["count"] != trail["count"] {
		t.Fatalf("a plain reset keeps the trail: %v", kept["count"])
	}
	if _, r := send(t, h, "POST", "/api/engine/reset?clearAudit=true", ""); r["auditCleared"] != true {
		t.Fatalf("clearAudit reset: %v", r)
	}
	if _, cleared := send(t, h, "GET", "/api/audit/semantics", ""); cleared["count"] != 0.0 {
		t.Fatalf("clearAudit empties the trail: %v", cleared)
	}
}
