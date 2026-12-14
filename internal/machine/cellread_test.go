package machine

import (
	"bytes"
	"log"
	"math"
	"reflect"
	"strings"
	"testing"
)

// RealityEngine_CI docs/FOLD_PLACEMENT.md "How a contribution is read":
// binary reads 0 when x < 0.5, else 1, and NaN as the don't-care -1, which
// abstains, before every fold.
func TestFoldReadBinary(t *testing.T) {
	ifrs := []float64{0, 0.5, 1}
	cases := []struct {
		name      string
		vectors   [][]float64
		transform string
		want      []float64
	}{
		{"0.5 reads 1 (strict <)", [][]float64{{0.5, 0.49999, 0, 1}}, "join", []float64{1, 0, 0, 1}},
		{"join over two", [][]float64{{0.5, 0, 0, 0}, {0, 1, 0, 0}}, "join", []float64{1, 1, 0, 0}},
		{"or counts only a high cell", [][]float64{{0.3, 0.5, 0, 0}}, "or", []float64{0, 1, 0, 0}},
		{"and", [][]float64{{0.5, 0.4}, {1, 1}}, "and", []float64{1, 0}},
		// NaN reads -1, the don't-care, and abstains (owner, 2026-12-14).
		{"NaN alone presents 0", [][]float64{{math.NaN(), 2}}, "join", []float64{0, 1}},
		{"NaN abstains from and", [][]float64{{math.NaN()}, {1}}, "and", []float64{1}},
		{"NaN abstains from or", [][]float64{{math.NaN()}, {0}}, "or", []float64{0}},
		{"all abstain: 0", [][]float64{{math.NaN()}, {math.NaN()}}, "nor", []float64{0}},
	}
	for _, c := range cases {
		got, ok := FoldRead(c.vectors, c.transform, nil, ifrs, CellReadBinary)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if got, _ := FoldRead([][]float64{{0.5, 0, 0, 0}}, "join", nil, ifrs, CellReadAlphabet); !reflect.DeepEqual(got, []float64{0.5, 0, 0, 0}) {
		t.Errorf("alphabet: %v", got)
	}
	if got, _ := FoldRead([][]float64{{2, 0}}, "join", nil, []float64{0, 2}, CellReadBinary); !reflect.DeepEqual(got, []float64{1, 0}) {
		t.Errorf("wide alphabet: %v", got)
	}
}

const cellReadMachine = `{"machine": {"name": "R", "perceptualMapping": {"input": {"offset": 0, "length": 1}, "output": {"offset": 1, "length": 1}%s},
  "sequences": [{"id": "s", "events": [{"id": "e", "isInitial": true, "elements": [{"value": 1}], "outputEvents": [{"vector": [0.5]}]}]}]}}`

func TestOutputCellReadDeclaration(t *testing.T) {
	m, err := Parse([]byte(strings.Replace(cellReadMachine, "%s", "", 1)))
	if err != nil || m.OutputCellRead != CellReadAlphabet {
		t.Fatalf("absent: %v", err)
	}
	m, err = Parse([]byte(strings.Replace(cellReadMachine, "%s", `, "outputCellRead": "binary"`, 1)))
	if err != nil || m.OutputCellRead != CellReadBinary {
		t.Fatalf("binary: %v", err)
	}
	for _, bad := range []string{`"Binary"`, `"round"`, `1`, `null`} {
		if _, err := Parse([]byte(strings.Replace(cellReadMachine, "%s", `, "outputCellRead": `+bad, 1))); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestComparatorWarnings(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	doc := `{"machine": {"name": "W", "matchAlgorithm": "Custom", "sequences": [{"id": "s", "events": [
	  {"id": "a", "isInitial": true, "elements": [{"value": 1, "comparatorType": "exact"}, {"value": 1, "comparatorType": "fuzzy"}, {"value": 1, "comparatorType": "exact"}, {"value": 1, "comparatorType": "EQUALS"}]}]}]}}`
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		`comparator warning: machine W: matchAlgorithm "Custom" is not implemented; matched as equals`,
		`comparator warning: machine W: comparatorType "exact" is unknown; matched as gte`,
		`comparator warning: machine W: comparatorType "fuzzy" is unknown; matched as gte`,
	} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("missing %q in %q", w, buf.String())
		}
	}
	if n := strings.Count(buf.String(), "comparator warning"); n != 3 {
		t.Errorf("%d warnings: %q", n, buf.String())
	}
}
