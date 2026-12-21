package machine

import (
	"math"
	"sort"
)

// Clock supplies what a transition stamps: the time in ms, and a fresh id for
// the arbiter's pick (minted per transition, as every engine mints it).
type Clock struct {
	NowMS  func() int64
	MintID func() string
}

type assertion struct {
	output     Output
	provenance []string
}

// Respond is the machine's answer to one Reality Event. Inhibited
// (transitionsInhibited), the event is accepted and not passed forward: the
// shape of a machine that matched nothing, no state change, the arbiter
// metadata zeroed (SURFACE_SPEC "transitionsInhibited").
func (m *Machine) Respond(input []float64, override string, clock Clock) map[string]any {
	if !m.TransitionsInhibited {
		return m.Transition(input, override, clock)
	}
	empty := map[string]any{}
	for _, id := range m.SequenceIDs() {
		empty[id] = map[string]any{"matchedEvents": []string{}, "activatedEvents": []string{}, "assertedOutputs": []any{}}
	}
	return map[string]any{
		"machineId":       m.ID,
		"inputEvent":      input,
		"timestamp":       clock.NowMS(),
		"sequenceResults": empty,
		"machineOutput":   nil,
		"mergedOutput":    nil,
		"arbiterMetadata": map[string]any{
			"rule": m.ArbiterRule, "totalInputs": 0, "sequencesWithOutput": 0, "shouldOutput": false,
		},
	}
}

// Transition presents one Reality Event to every sequence, in sequence-id
// order, and answers with each sequence's result, the arbiter's pick and the
// per-machine output fold.
//
// Within a sequence:
//   - every event that was active when the event arrived is tried, in id order;
//     wasJustMatched is cleared first;
//   - an active event that does not match is deactivated, unless it is initial;
//   - a matched event asserts its outputs, with its provenance (its
//     predecessor chain and itself);
//   - a matched, non-initial event is deactivated too, final or not, with or
//     without successors: matching keeps nothing (RealityEngine_CI#1028,
//     MACHINE_CONCEPT §1). Active is recomputed every step;
//   - successors are activated after every active event has been tried
//     (deferred activation), so an event activated this step is not tried
//     until the next; the first matched predecessor's provenance is kept.
//     Every follower of every matched event is activated, an event listing
//     itself included. The next Active set is therefore the initial events
//     plus the followers of the events that matched.
func (m *Machine) Transition(input []float64, override string, clock Clock) map[string]any {
	now := clock.NowMS()
	results := map[string]any{}
	var all []assertion
	sequencesWithOutput, mainSequences := 0, 0
	// A bus-bound CES's outputs, by bus: kept out of the arbiter and the fold,
	// presented on the bus's output region by the step (#972).
	busOutputs := map[string][]any{}
	machineInput := input

	for _, seqID := range m.SequenceIDs() {
		seq := m.Sequences[seqID]
		input := machineInput
		if seq.Bus == "" {
			mainSequences++
		} else if in, ok := m.BusInputs[seq.Bus]; ok {
			input = in
		} else {
			input = make([]float64, m.Buses[seq.Bus].In.Length)
		}
		var active []string
		for _, id := range seq.EventIDs() {
			seq.Events[id].WasJustMatched = false
			if seq.Events[id].Active {
				active = append(active, id)
			}
		}
		matched, activated, emitted := []string{}, []string{}, []any{}
		pending := map[string][]string{}

		for _, id := range active {
			ev := seq.Events[id]
			if !ev.Matches(input, m.MatchAlgorithm, override) {
				if !ev.Initial {
					ev.Active = false
					ev.PredecessorChain = nil
				}
				continue
			}
			matched = append(matched, id)
			provenance := append(append([]string{}, ev.PredecessorChain...), ev.ID)
			if len(ev.Outputs) > 0 {
				ev.WasJustMatched = true
			}
			for _, out := range ev.Outputs {
				emitted = append(emitted, map[string]any{
					"id": out.ID, "vector": nonNil(out.Vector), "metadata": out.Metadata,
					"timestamp": now, "provenance": provenance,
				})
				if seq.Bus == "" {
					all = append(all, assertion{out, provenance})
				} else {
					busOutputs[seq.Bus] = append(busOutputs[seq.Bus], map[string]any{
						"sequenceId": seqID, "vector": nonNil(out.Vector), "provenance": provenance})
				}
			}
			if !ev.Initial {
				ev.Active = false
				ev.PredecessorChain = nil
			}
			for _, next := range ev.NextIDs {
				if _, seen := pending[next]; !seen {
					pending[next] = provenance
				}
			}
		}
		for _, next := range sortedKeys(pending) {
			if ev, ok := seq.Events[next]; ok && !ev.Active {
				ev.Active = true
				ev.PredecessorChain = pending[next]
				activated = append(activated, next)
			}
		}
		if len(emitted) > 0 && seq.Bus == "" {
			sequencesWithOutput++
		}
		results[seqID] = map[string]any{
			"matchedEvents": matched, "activatedEvents": activated, "assertedOutputs": emitted,
		}
	}

	var shouldOutput bool
	switch m.ArbiterRule {
	case "and":
		shouldOutput = mainSequences > 0 && sequencesWithOutput == mainSequences
	case "or":
		shouldOutput = sequencesWithOutput > 0
	default:
		shouldOutput = len(all) > 0
	}
	var picked, merged any
	if shouldOutput && len(all) > 0 {
		sources := make([]string, len(all))
		assertedOutputs := make([]any, len(all))
		for i, a := range all {
			sources[i] = a.output.ID
			assertedOutputs[i] = map[string]any{
				"outputVectorId": a.output.ID,
				"vector":         nonNil(a.output.Vector),
				"provenance":     a.provenance,
			}
		}
		picked = map[string]any{
			"id":              "machine-output-" + clock.MintID(),
			"vector":          nonNil(all[0].output.Vector),
			"metadata":        map[string]any{"arbiter": true, "combinedFrom": len(all), "sources": sources},
			"timestamp":       now,
			"provenance":      all[0].provenance,
			"assertedOutputs": assertedOutputs,
		}
	}
	if shouldOutput {
		vectors := make([][]float64, len(all))
		for i, a := range all {
			vectors[i] = a.output.Vector
		}
		if folded, ok := FoldRead(vectors, m.OutputMerge, m.OutputAlphabetTop, m.OutputAlphabet, m.OutputCellRead); ok {
			merged = folded
		}
	}
	out := map[string]any{
		"machineId":       m.ID,
		"inputEvent":      nonNil(machineInput),
		"timestamp":       now,
		"sequenceResults": results,
		"machineOutput":   picked,
		"mergedOutput":    merged,
		"arbiterMetadata": map[string]any{
			"rule": m.ArbiterRule, "totalInputs": mainSequences,
			"sequencesWithOutput": sequencesWithOutput, "shouldOutput": shouldOutput,
		},
	}
	// Internal, taken off by the step before anything is serialised.
	if len(busOutputs) > 0 {
		out["%busOutputs"] = busOutputs
	}
	return out
}

func nonNil(v []float64) []float64 {
	if v == nil {
		return []float64{}
	}
	return v
}

// chainMember reads a cell as a member of the output chain: the chain bottom
// (0) for anything not positive, NaN included. With the machine's output
// alphabet (ascending, 0 first) it is the nearest member, a tie going to the
// larger (RealityEngine_CI docs/FOLD_PLACEMENT.md). Without one it is the
// nearest integer, halves away from zero, saturated at 2^40. Either way an
// arbiter-scaled 2.9999999996 folds as 3 on every runtime.
func chainMember(cell float64, alphabet []float64) float64 {
	if !(cell > 0) {
		return 0
	}
	if len(alphabet) == 0 {
		const ceiling = float64(uint64(1) << 40)
		return math.Min(math.Round(cell), ceiling)
	}
	best := alphabet[0]
	for _, a := range alphabet[1:] {
		if math.Abs(a-cell) <= math.Abs(best-cell) {
			best = a
		}
	}
	return best
}

// Fold is the per-machine output fold (outputMergeTransformation) over the
// outputs a transition asserted, cell by cell; a shorter vector reads 0 past
// its end. It is false when there is nothing to fold, or a strong fold has no
// declared chain top (outputAlphabetTop).
func Fold(vectors [][]float64, transformation string, chainTop *int) ([]float64, bool) {
	return FoldOver(vectors, transformation, chainTop, nil)
}

// FoldOver is Fold reading each contributed cell as a member of the machine's
// output alphabet (ascending, 0 first); a nil alphabet reads integers.
func FoldOver(vectors [][]float64, transformation string, chainTop *int, alphabet []float64) ([]float64, bool) {
	return FoldRead(vectors, transformation, chainTop, alphabet, CellReadAlphabet)
}

// binaryCell is the binary read: 0 when x < 0.5, else 1; the comparison is
// strict, so 0.5 reads 1, and NaN reads DontCare (docs/FOLD_PLACEMENT.md).
func binaryCell(x float64) float64 {
	if math.IsNaN(x) {
		return DontCare
	}
	if x >= 0.5 {
		return 1
	}
	return 0
}

// DontCare is the binary read of a NaN contribution (owner, 2026-12-14): the
// don't-care symbol -1, which abstains from the fold. It is a reading, never a
// value: -1 is in no output alphabet, so a cell every contribution abstains
// from presents 0, the value of a cell nothing asserts.
const DontCare = -1.0

// FoldRead is FoldOver with the machine's declared outputCellRead: "binary"
// reads every contribution as 0 or 1 before any fold, Boolean gates included.
func FoldRead(vectors [][]float64, transformation string, chainTop *int, alphabet []float64, read string) ([]float64, bool) {
	if len(vectors) == 0 {
		return nil, false
	}
	if (transformation == "strong-conjunction" || transformation == "strong-disjunction") && chainTop == nil {
		return nil, false
	}
	width := 0
	for _, v := range vectors {
		width = max(width, len(v))
	}
	top := 0.0
	if chainTop != nil {
		top = float64(*chainTop)
	}
	result := make([]float64, 0, width)
	for i := 0; i < width; i++ {
		asserted := 0
		cells := make([]float64, 0, len(vectors))
		for _, v := range vectors {
			raw := 0.0
			if i < len(v) {
				raw = v[i]
			}
			if read == CellReadBinary {
				raw = binaryCell(raw)
				if raw == DontCare {
					continue // abstains
				}
			}
			if raw != 0 {
				asserted++
			}
			cell := raw
			if read != CellReadBinary {
				cell = chainMember(raw, alphabet)
			}
			if transformation == "join" && chainTop != nil {
				cell = math.Min(cell, top)
			}
			cells = append(cells, cell)
		}
		n := len(cells)
		if n == 0 {
			result = append(result, 0)
			continue
		}
		var value float64
		switch transformation {
		case "and":
			value = boolf(asserted == n)
		case "xor":
			value = boolf(asserted%2 == 1)
		case "nor":
			value = boolf(asserted == 0)
		case "nand":
			value = boolf(asserted < n)
		case "meet":
			value = math.Inf(1)
			for _, c := range cells {
				value = math.Min(value, c)
			}
		case "join":
			value = math.Inf(-1)
			for _, c := range cells {
				value = math.Max(value, c)
			}
		case "discrete-median":
			sorted := append([]float64(nil), cells...)
			sort.Float64s(sorted)
			value = sorted[(len(sorted)-1)/2]
		case "strong-disjunction":
			sum := 0.0
			for _, c := range cells {
				sum += c
			}
			value = math.Min(sum, top)
		case "strong-conjunction":
			sum := 0.0
			for _, c := range cells {
				sum += c
			}
			value = math.Max(sum-top*float64(n-1), 0)
		default: // "or"
			value = boolf(asserted > 0)
		}
		result = append(result, value)
	}
	return result, true
}

func boolf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
