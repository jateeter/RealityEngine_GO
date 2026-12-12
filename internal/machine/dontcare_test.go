package machine

import (
	"errors"
	"reflect"
	"testing"
)

// The RS flip-flop SET event with R as a don't care (RealityEngine_Machines
// schemas/examples/machines/valid/dont-care-cell.json), under equals so that
// -1 read as a letter would never match.
const dontCareSet = `{"machine": {"name": "DC", "matchAlgorithm": "equals",
  "perceptualMapping": {"input": {"offset": 0, "length": 2}, "output": {"offset": 2, "length": 2}},
  "sequences": [{"id": "set", "events": [
    {"id": "e", "isInitial": true, "elements": [{"value": 1}, {"value": -1}],
     "outputEvents": [{"id": "o", "vector": [1, 0]}]}]}]}}`

// SURFACE_SPEC "A machine's alphabets": {"value": -1} accepts every input cell
// before any comparator, the machine's matchAlgorithm or an override.
func TestDontCareMatchesAnyValue(t *testing.T) {
	m := mustParse(t, dontCareSet)
	e := m.Sequences["set"].Events["e"]
	if !e.Elements[1].DontCare || e.Elements[0].DontCare {
		t.Fatalf("don't-care flags: %+v", e.Elements)
	}
	for _, override := range []string{"", "equals", "gte", "threshold", "pattern"} {
		for _, in := range [][]float64{{1, 0}, {1, 1}, {1, 0.5}, {1, 7}} {
			if !e.Matches(in, m.MatchAlgorithm, override) {
				t.Errorf("override %q: %v should match", override, in)
			}
		}
		if e.Matches([]float64{0, 1}, m.MatchAlgorithm, override) {
			t.Errorf("override %q: [0,1] must not match: cell 0 is still a letter", override)
		}
	}
	// Reported back as declared: no comparatorType or threshold filled in.
	view := e.View(m.MatchAlgorithm, 0)["elements"].([]any)
	if !reflect.DeepEqual(view[1], map[string]any{"value": -1.0}) {
		t.Errorf("view: %v", view[1])
	}
}

func TestDontCareMisuseIsRefused(t *testing.T) {
	for name, doc := range map[string]string{
		"threshold":  `{"machine": {"name": "Bad", "sequences": [{"id": "s", "events": [{"id": "e", "isInitial": true, "elements": [{"value": -1, "threshold": 0.5}]}]}]}}`,
		"comparator": `{"machine": {"name": "Bad", "sequences": [{"id": "s", "events": [{"id": "e", "isInitial": true, "elements": [{"value": -1, "comparatorType": "equals"}]}]}]}}`,
		"output":     `{"machine": {"name": "Bad", "sequences": [{"id": "s", "events": [{"id": "e", "isInitial": true, "elements": [{"value": 1}], "outputEvents": [{"id": "o", "vector": [1, -1]}]}]}]}}`,
	} {
		_, err := Parse([]byte(doc))
		var dc *DontCareMisuse
		if !errors.As(err, &dc) || dc.Machine != "Bad" || !reflect.DeepEqual(dc.Events, []string{"e"}) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// -1.0 is the same symbol.
	if _, err := Parse([]byte(`{"machine": {"name": "Ok", "sequences": [{"id": "s", "events": [{"id": "e", "isInitial": true, "elements": [{"value": -1.0, "metadata": {}}]}]}]}}`)); err != nil {
		t.Errorf("-1.0 with metadata: %v", err)
	}
}

// RealityEngine_CI docs/FOLD_PLACEMENT.md: a chain fold reads each
// contribution as the nearest member of the machine's output alphabet, so
// IFRS's 0.5 survives join (RealityEngine_Machines#503).
func TestFoldOverOutputAlphabet(t *testing.T) {
	ifrs := []float64{0, 0.5, 1}
	if got, _ := FoldOver([][]float64{{0.5, 0, 0, 0}}, "join", nil, ifrs); !reflect.DeepEqual(got, []float64{0.5, 0, 0, 0}) {
		t.Errorf("one CES: %v", got)
	}
	if got, _ := FoldOver([][]float64{{0.5, 0, 0, 0}, {0, 1, 0, 0}}, "join", nil, ifrs); !reflect.DeepEqual(got, []float64{0.5, 1, 0, 0}) {
		t.Errorf("both CESs: %v", got)
	}
	// An integer alphabet folds as the nearest-integer rule did.
	vs := [][]float64{{1, 0, 2.9999999996, -1}, {1, 1, 1}}
	if got, _ := FoldOver(vs, "join", nil, []float64{0, 1, 2, 3}); !reflect.DeepEqual(got, []float64{1, 1, 3, 0}) {
		t.Errorf("integer alphabet: %v", got)
	}
	// A tie goes to the larger member.
	if got := chainMember(0.75, ifrs); got != 1 {
		t.Errorf("tie: %v", got)
	}
	m := mustParse(t, chain)
	if !reflect.DeepEqual(m.OutputAlphabet, []float64{0, 1}) {
		t.Errorf("output alphabet: %v", m.OutputAlphabet)
	}
}
