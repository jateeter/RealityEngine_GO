package engine

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// latchMachine is a one-event machine writing [1, 0] into cells 10..11 when
// cell 0 is 1, with latchedOutput declared as given ("" for none).
func latchMachine(machineLatch, seqLatch, eventLatch string) string {
	return fmt.Sprintf(`{"version": "1.0.0", "machine": {"name": "L"%s,
		"perceptualMapping": {"input": {"offset": 0, "length": 1}, "output": {"offset": 10, "length": 2}},
		"sequences": [{"id": "s"%s, "events": [{"id": "e", "isInitial": true%s,
		"elements": [{"value": 1}], "outputEvents": [{"id": "o", "vector": [1, 0]}]}]}]}}`,
		machineLatch, seqLatch, eventLatch)
}

// Latched and single-shot outputs (SURFACE_SPEC 1.6.3, RealityEngine_CI#1028
// part 2), the cases of C++ verify_latched_outputs.
func TestLatchedAndSingleShotOutputs(t *testing.T) {
	latched := func(m, s, ev string) bool {
		parsed, err := machine.Parse([]byte(latchMachine(m, s, ev)))
		if err != nil {
			t.Fatal(err)
		}
		return parsed.OutputLatched("s", "e")
	}
	tr, fa := `, "latchedOutput": true`, `, "latchedOutput": false`
	if latched("", "", "") || !latched(tr, "", "") || latched(tr, fa, "") || !latched(fa, fa, tr) || latched(tr, "", fa) {
		t.Fatal("event, then CES, then machine, then single-shot")
	}

	run := func(decl string) (*Engine, func(v float64) *step) {
		e, err := New("", 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Add([]byte(latchMachine(decl, "", ""))); err != nil {
			t.Fatal(err)
		}
		return e, func(v float64) *step {
			vec := make([]any, 16)
			for i := range vec {
				vec[i] = 0.0
			}
			vec[0] = v
			if _, err := e.Perceive(map[string]any{"vector": vec}); err != nil {
				t.Fatal(err)
			}
			return e.steps.history[0]
		}
	}
	holds := func(s *step) int {
		n := 0
		for _, op := range s.mergeBatch {
			if op.hold {
				n++
			}
		}
		return n
	}

	// Single-shot: presented, then -1 with no entry, kept by a matching final.
	e, perceive := run("")
	if s := perceive(1); s.space[10] != 1 || s.space[11] != 0 {
		t.Fatalf("presented: %v", s.space)
	}
	s := perceive(0)
	if len(s.mergeBatch) != 0 || s.space[10] != -1 || s.space[11] != -1 {
		t.Fatalf("t+1: %v %v", s.mergeBatch, s.space)
	}
	osre := e.steps.osre[len(e.steps.osre)-1].nonZero
	if len(osre) != 2 || osre[0] != (cellValue{10, -1}) || osre[1] != (cellValue{11, -1}) {
		t.Fatalf("osre %v", osre)
	}
	if s := perceive(0); s.space[10] != -1 {
		t.Fatal("stays -1")
	}
	for _, c := range e.steps.isre[len(e.steps.isre)-1].nonZero {
		if c.value == -1 {
			t.Fatal("-1 in an ISRE")
		}
	}
	perceive(1)
	if s := perceive(1); s.space[10] != 1 {
		t.Fatal("a final matching the next step keeps the cell")
	}

	// Latched: a hold entry re-presents the held values until reset.
	e, perceive = run(tr)
	perceive(1)
	s = perceive(0)
	if holds(s) != 1 || len(s.mergeBatch) != 1 || s.space[10] != 1 || s.space[11] != 0 {
		t.Fatalf("hold: %+v %v", s.mergeBatch, s.space)
	}
	h := s.mergeBatch[0]
	if len(h.sequenceIDs) != 0 || len(h.provenance) != 0 || h.values[0] != 1 || h.values[1] != 0 || h.json()["hold"] != true {
		t.Fatalf("%+v", h)
	}
	if s := perceive(0); holds(s) != 1 || s.space[10] != 1 {
		t.Fatal("holds")
	}
	e.steps.reset()
	if s := perceive(0); holds(s) != 0 || s.space[10] != 0 {
		t.Fatal("reset clears the held cells")
	}

	// A snapshot keeps the held cells and a restore re-instantiates them
	// (`heldAfter`, RealityEngine_CI#1108).
	e, perceive = run(tr)
	perceive(1)
	held := heldJSON(e.heldSnapshotOf())
	if got := jcs(held); got != `[{"latched":[[10,1],[11,0]],"machine":"L","region":{"length":2,"offset":10}}]` {
		t.Fatalf("heldAfter %s", got)
	}
	e.steps.reset()
	e.restoreHeld(map[string]bool{"other": true}, parseHeld(roundTrip(t, held)))
	if len(e.heldSnapshotOf()) != 0 {
		t.Fatal("out of scope: nothing installed")
	}
	e.restoreHeld(map[string]bool{"L": true}, parseHeld(roundTrip(t, held)))
	if s := perceive(0); holds(s) != 1 || s.space[10] != 1 || s.space[11] != 0 {
		t.Fatalf("the restored latch holds: %v", s.space)
	}
	e, perceive = run("")
	perceive(1)
	held = heldJSON(e.heldSnapshotOf())
	e.steps.reset()
	e.restoreHeld(map[string]bool{"L": true}, parseHeld(roundTrip(t, held)))
	if s := perceive(0); len(s.mergeBatch) != 0 || s.space[10] != -1 || s.space[11] != -1 {
		t.Fatalf("the restored unlatched region is committed -1: %v", s.space)
	}

	// The arbiter reads -1 as an abstention.
	minimum := &arbitrationEntry{rule: "MIN", providerRanks: map[string]float64{}}
	if v, _ := resolveCell(3, 0, []contribution{contestant(-1, "", "a"), contestant(0.4, "", "b")}, minimum); v != 0.4 {
		t.Fatal(v)
	}
	if v, _ := resolveCell(3, 0, []contribution{contestant(-1, "", "a"), contestant(-1, "", "b")}, minimum); v != -1 {
		t.Fatal(v)
	}
}

// roundTrip is v as a decoded JSON document, as a restore body carries it.
func roundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
