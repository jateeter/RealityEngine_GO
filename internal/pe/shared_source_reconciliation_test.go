package pe

import (
	"encoding/json"
	"testing"
)

func TestScopedRetirementFencesLateReplyWithoutForeignReset(t *testing.T) {
	p := New(8, "https://127.0.0.1:1")
	body := map[string]any{}
	raw := []byte(`{"id":"owned","sensorId":"owned","name":"original","type":"sensor","origin":"mqtt","region":{"offset":0,"length":1},"ttlMs":10,"lastValue":[0.5]}`)
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	body["lastUpdated"] = float64(nowMS() - 1000)
	if _, err := p.CreateSource(body); err != nil {
		t.Fatal(err)
	}
	p.adoptSpace([]float64{0.5, 0, 0.75, 0.375, 0, 0, 0, 0})
	p.globalStep = 37
	actual := p.sources["owned"].json(nowMS())
	expected := map[string]any{}
	for _, key := range []string{"id", "sensorId", "name", "type", "origin", "ttlMs", "region", "lastUpdated", "lastValue"} {
		expected[key] = actual[key]
	}
	if !p.reconcileExpiredSource("owned", expected) {
		t.Fatal("retirement refused")
	}
	p.adoptSpace([]float64{0.5, 0, 0.75, 0.375, 0, 0, 0, 0})
	v := p.assemble()
	if p.globalStep != 37 || v[0] != 0 || v[2] != 0.75 || v[3] != 0.375 {
		t.Fatalf("state changed: %v", v)
	}
	if !p.updateSensor("owned", []float64{0.625}) || p.assemble()[0] != 0.625 {
		t.Fatal("fresh ingress refused")
	}
	if p.reconcileExpiredSource("owned", expected) {
		t.Fatal("stale CAS accepted")
	}
}
