package engine

import (
	"testing"

	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

func auditTransition() map[string]any {
	return map[string]any{"sequenceResults": map[string]any{
		"watch": map[string]any{"matchedEvents": []string{"w1", "w 2"}, "assertedOutputs": []any{}},
		"idle":  map[string]any{"matchedEvents": []string{}, "assertedOutputs": []any{}},
		"fall": map[string]any{"matchedEvents": []string{"v6"}, "assertedOutputs": []any{map[string]any{
			"id": "out", "metadata": map[string]any{"action": "page", "ragStatusCode": "RED"}}}},
	}}
}

func TestAuditRecordsOneObservationPerMatchedStepInSequenceOrder(t *testing.T) {
	var a semanticAudit
	a.record(&machine.Machine{ID: "m1", Name: "M"}, auditTransition())
	got := a.recent(auditDefaultLimit)
	if len(got) != 3 {
		t.Fatalf("idle matched nothing; want 3 records, got %v", got)
	}
	if got[0].sequenceID != "fall" || !got[0].completed || got[0].determinationID != "out" ||
		got[0].actionCode != "page" || got[0].ragStatus != "RED" {
		t.Fatalf("completed record: %+v", got[0])
	}
	for _, o := range got[1:] {
		if o.sequenceID != "watch" || o.completed || o.determinationID != "" {
			t.Fatalf("uncompleted record: %+v", o)
		}
	}
}

func TestAuditIRIsJoinByNameAndSanitize(t *testing.T) {
	var a semanticAudit
	a.record(&machine.Machine{ID: "m1", Name: "M"}, auditTransition())
	a.record(&machine.Machine{ID: "m2", Name: "localai/x"}, auditTransition())
	bases := auditBases(map[string]any{"d/M": map[string]any{"name": "M", "iri": "https://x/d/M#machine"}})
	recs := a.recent(10)
	if j := recs[0].json(bases); j["determinationIri"] != "https://x/d/M#out-out" || j["stepIri"] != "https://x/d/M#step-v6" {
		t.Fatalf("%v", j)
	}
	if j := recs[2].json(bases); j["stepIri"] != "https://x/d/M#step-w_2" || j["determinationIri"] != nil {
		t.Fatalf("sanitized, no determination: %v", j)
	}
	if j := recs[3].json(bases); j["machineIri"] != nil || j["machineId"] != "m2" {
		t.Fatalf("not in the manifest: %v", j)
	}
}

func TestAuditKeepsTheNewestThousand(t *testing.T) {
	var a semanticAudit
	for i := 0; i < 400; i++ {
		a.record(&machine.Machine{ID: "m", Name: "M"}, auditTransition())
	}
	if len(a.records) != auditCapacity {
		t.Fatalf("%d records", len(a.records))
	}
	if newest := a.recent(1); newest[0].stepID != "w 2" {
		t.Fatalf("newest: %+v", newest)
	}
}
