// Package machine is the Reality Engine's dFSA machine: the canonical machine
// definition, its Critical Event Sequences (CESs) and Reality Events, one
// transition, and the per-machine output fold (RealityEngine_GO#10).
//
// The contract is RealityEngine_CI's SURFACE_SPEC.md and what C++, LSP and
// Scala agree on. RealityEngine_Rust is prior art for how those rules read in
// code, never the reference. Canonical orderings never depend on map
// iteration: sequences and events are visited in id order.
package machine

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"unicode"
)

// Error is a rejected machine definition or request: the message names what
// and where. Status is the HTTP status a route answers with.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

func badRequest(format string, args ...any) *Error {
	return &Error{Status: 400, Message: fmt.Sprintf(format, args...)}
}

// NotDisjoint refuses a machine whose CESs are not disjoint (SURFACE_SPEC
// "CESs are disjoint"): within one sequence an event id appears once, and
// every nextEventIds entry names an event of its own sequence. Boot skips the
// machine; the POST routes answer 422 {error, machine, events}.
type NotDisjoint struct {
	Machine string
	Events  []string
}

func (e *NotDisjoint) Error() string {
	return fmt.Sprintf("%s: CESs are not disjoint: %s", e.Machine, strings.Join(e.Events, ", "))
}

// DontCareMisuse refuses a machine that misuses the don't-care symbol -1
// (SURFACE_SPEC "A machine's alphabets"): an element {"value": -1} that also
// declares threshold or comparatorType, or -1 in an outputEvents vector. Boot
// skips the machine; the POST routes answer 422 {error, machine, events}.
type DontCareMisuse struct {
	Machine string
	Events  []string
}

func (e *DontCareMisuse) Error() string {
	return fmt.Sprintf("%s: don't-care symbol misused: %s", e.Machine, strings.Join(e.Events, ", "))
}

// dontCareViolations is the ids of the events that misuse -1, sorted and unique.
func dontCareViolations(sequences []any) []string {
	bad := map[string]bool{}
	for _, s := range sequences {
		seq, _ := s.(map[string]any)
		for _, e := range list(seq["events"]) {
			ev, _ := e.(map[string]any)
			id := str(ev["id"], "")
			for _, el := range list(ev["elements"]) {
				obj, _ := el.(map[string]any)
				if v, ok := obj["value"].(float64); ok && v == DontCareSymbol {
					_, hasT := obj["threshold"]
					_, hasC := obj["comparatorType"]
					if hasT || hasC {
						bad[id] = true
					}
				}
			}
			for _, out := range list(ev["outputEvents"]) {
				o, _ := out.(map[string]any)
				for _, c := range list(o["vector"]) {
					if v, ok := c.(float64); ok && v == DontCareSymbol {
						bad[id] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(bad))
	for id := range bad {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// cesDisjointViolations is the event ids that break disjointness, sorted and unique.
func cesDisjointViolations(sequences []any) []string {
	bad := map[string]bool{}
	for _, s := range sequences {
		seq, _ := s.(map[string]any)
		events := list(seq["events"])
		own := map[string]bool{}
		for _, e := range events {
			ev, _ := e.(map[string]any)
			id := str(ev["id"], "")
			if own[id] {
				bad[id] = true
			}
			own[id] = true
		}
		for _, e := range events {
			ev, _ := e.(map[string]any)
			for _, n := range list(ev["nextEventIds"]) {
				if id, ok := n.(string); ok && !own[id] {
					bad[id] = true
				}
			}
		}
	}
	out := make([]string, 0, len(bad))
	for id := range bad {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Element is one cell of a Reality Event as a CES declares it.
type Element struct {
	Value      float64
	Comparator string   // lower-cased comparatorType; empty when not declared
	Threshold  *float64 // nil when not declared
	// DontCare is the don't-care symbol {"value": -1}: not a letter of the
	// input alphabet, it accepts every input cell before any comparator is
	// chosen (SURFACE_SPEC "A machine's alphabets", RealityEngine_CI#1029).
	DontCare bool
}

// DontCareSymbol is the element value that stands for "any value".
const DontCareSymbol = -1.0

// Output is an output event an event asserts when it matches.
type Output struct {
	ID       string
	Vector   []float64
	Metadata any
}

// Event is one Reality Event of a sequence, with its run state.
type Event struct {
	ID             string
	Initial        bool
	Active         bool
	Elements       []Element
	Outputs        []Output
	NextIDs        []string
	Metadata       any
	WasJustMatched bool
	// The ids of the events that led here, in order: the provenance of what
	// this event asserts.
	PredecessorChain []string
	// Latched is latchedOutput as the event declares it, nil when it does not
	// (SURFACE_SPEC "Latched and single-shot outputs", 1.6.3).
	Latched *bool
}

// Sequence is one Critical Event Sequence.
type Sequence struct {
	ID            string
	Name          string
	Metadata      any
	SchemaVersion string
	DeprecatedAt  string
	ReplacedBy    string
	Events        map[string]*Event
	// Bus is the mutation-bus interconnection this CES is bound to, or empty:
	// it reads that edge's busInputRegion and writes its busOutputRegion
	// (SURFACE_SPEC "Re-deployment", RealityEngine_CI#972).
	Bus string
	// Latched is latchedOutput as the CES declares it, nil when it does not.
	Latched *bool
}

// BusRegions is a mutation-bus edge's busInputRegion and busOutputRegion.
type BusRegions struct{ In, Out Region }

// EventIDs is the sequence's events in id order.
func (s *Sequence) EventIDs() []string { return sortedKeys(s.Events) }

// Machine is a loaded machine definition and its run state.
type Machine struct {
	ID                string
	Name              string
	Description       string
	InputOffset       int
	InputLength       int
	MatchAlgorithm    string // lower-cased; default gte
	ArbiterRule       string // lower-cased; default passthrough
	OutputMerge       string // lower-cased outputMergeTransformation; default or
	OutputAlphabetTop *int
	// OutputCellRead is how a fold reads a contribution: "alphabet" (the
	// default) or "binary" (RealityEngine_CI docs/FOLD_PLACEMENT.md, "How a
	// contribution is read").
	OutputCellRead string
	// OutputAlphabet is the machine's output alphabet as a chain: every value
	// of its outputEvents vectors, with 0 as its bottom, ascending
	// (RealityEngine_CI docs/FOLD_PLACEMENT.md, "A chain fold reads each
	// contribution as a member of the machine's output alphabet").
	OutputAlphabet []float64
	Raw            map[string]any // the machine object as declared
	// Declared is the machine object as its corpus file or request body
	// declared it, without what ingestion assigns (no id): the corpus
	// fingerprint's input (SURFACE_SPEC "Corpus fingerprint"). Raw is changed
	// by ingestion; Declared never is.
	Declared             map[string]any
	Sequences            map[string]*Sequence
	TransitionsInhibited bool
	// SourceFile is the corpus file name it was loaded from; empty for a
	// machine registered from a request body. Not serialised.
	SourceFile string
	// CloneOf, AssetID and EnvelopeID are set on a clone only: its
	// template's id, and the assetID and dispatch envelope it serves
	// (SURFACE_SPEC "Cloneable machines").
	CloneOf, AssetID, EnvelopeID string
	// LoadedAtMS is when the machine was loaded: a declared output's
	// timestamp in the full view, as C++ stamps it.
	LoadedAtMS int64
	// Buses are the machine's mutation-bus interconnections by id, and
	// NotificationBus the notification one's id (#972). BusInputs is each
	// bus's input slice for the step being composed, set by the step.
	Buses           map[string]BusRegions
	NotificationBus string
	BusInputs       map[string][]float64
	// Latched is latchedOutput as the machine declares it, nil when it does not.
	Latched *bool
}

// OutputLatched is whether the output a final event presents is latched: the
// event's declaration, else its CES's, else the machine's, else single-shot
// (SURFACE_SPEC "Latched and single-shot outputs", 1.6.3).
func (m *Machine) OutputLatched(sequenceID, eventID string) bool {
	if seq, ok := m.Sequences[sequenceID]; ok {
		if ev, ok := seq.Events[eventID]; ok && ev.Latched != nil {
			return *ev.Latched
		}
		if seq.Latched != nil {
			return *seq.Latched
		}
	}
	return m.Latched != nil && *m.Latched
}

// declaredBool is a declared boolean, nil when absent or not a boolean.
func declaredBool(v any) *bool {
	if b, ok := v.(bool); ok {
		return &b
	}
	return nil
}

// SequenceIDs is the machine's sequences in id order.
func (m *Machine) SequenceIDs() []string { return sortedKeys(m.Sequences) }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// CanonicalID is the id a corpus file's machine gets on every engine:
// "machine-" and the file stem lower-cased, each character that is not an
// ASCII letter or digit replaced by "-".
func CanonicalID(stem string) string {
	var b strings.Builder
	b.WriteString("machine-")
	for _, r := range stem {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// Parse reads a machine definition: either the machine object itself or a
// document with it under "machine". Retired Reality Event keys are refused,
// as SURFACE_SPEC "Reality Event key names" requires: a legacy file must not
// load as valid but empty.
func Parse(data []byte) (*Machine, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, badRequest("machine definition is not valid JSON: %v", err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		return nil, badRequest("machine definition must be a JSON object")
	}
	if version, ok := root["version"].(string); ok {
		if major, _, _ := strings.Cut(version, "."); major != "1" {
			return nil, badRequest("unsupported machine version: %s", version)
		}
	}
	machineValue, ok := root["machine"]
	if !ok {
		machineValue = doc
	}
	obj, ok := machineValue.(map[string]any)
	if !ok {
		return nil, badRequest("machine must be a JSON object")
	}
	name := str(obj["name"], "")
	if strings.TrimSpace(name) == "" {
		return nil, badRequest("machine.name is required and must not be empty")
	}
	if bad := cesDisjointViolations(list(obj["sequences"])); len(bad) > 0 {
		return nil, &NotDisjoint{name, bad}
	}
	if bad := dontCareViolations(list(obj["sequences"])); len(bad) > 0 {
		return nil, &DontCareMisuse{name, bad}
	}
	// mutation-bus interconnections (SURFACE_SPEC "Re-deployment", #972).
	buses := map[string]BusRegions{}
	notificationBus := ""
	if meta, ok := obj["metadata"].(map[string]any); ok {
		for _, icv := range list(meta["interconnections"]) {
			ic, ok := icv.(map[string]any)
			if !ok || ic["type"] != "mutation-bus" {
				continue
			}
			busID := str(ic["id"], "")
			in, inOK := ic["busInputRegion"].(map[string]any)
			out, outOK := ic["busOutputRegion"].(map[string]any)
			if busID == "" || !inOK || !outOK {
				return nil, badRequest("mutation-bus interconnection needs id, busInputRegion and busOutputRegion")
			}
			buses[busID] = BusRegions{In: Region{integer(in["offset"], 0), integer(in["length"], 0)},
				Out: Region{integer(out["offset"], 0), integer(out["length"], 0)}}
			if ic["role"] == "notification" {
				notificationBus = busID
			}
		}
	}
	// A declared id is the machine object's own: an envelope's id is not one
	// (C++ and LSP read machine.id only; the corpus declares ids there).
	id := str(obj["id"], "")
	mapping, _ := obj["perceptualMapping"].(map[string]any)
	inputRegion, _ := mapping["input"].(map[string]any)

	for i, s := range list(obj["inputSequences"]) {
		if err := rejectRetired(s, "vectors", "events", fmt.Sprintf("inputSequences[%d]", i)); err != nil {
			return nil, err
		}
	}

	sequences := map[string]*Sequence{}
	firstEventWidth := 0
	for _, sv := range list(obj["sequences"]) {
		seq, _ := sv.(map[string]any)
		seqID := str(seq["id"], "")
		if seqID == "" {
			return nil, badRequest("every sequence must have a non-empty id")
		}
		at := "sequence " + seqID
		if err := rejectRetired(sv, "vectors", "events", at); err != nil {
			return nil, err
		}
		eventsJSON := list(seq["events"])
		if len(eventsJSON) == 0 {
			return nil, badRequest("%s has no events", at)
		}
		events := map[string]*Event{}
		for _, ev := range eventsJSON {
			e, _ := ev.(map[string]any)
			eventID := str(e["id"], "")
			if eventID == "" {
				return nil, badRequest("every event in %s must have a non-empty id", at)
			}
			eventAt := fmt.Sprintf("event %s in %s", eventID, at)
			if err := rejectRetired(ev, "outputVectors", "outputEvents", eventAt); err != nil {
				return nil, err
			}
			if err := rejectRetired(ev, "nextVectorIds", "nextEventIds", eventAt); err != nil {
				return nil, err
			}
			var elements []Element
			for _, el := range list(e["elements"]) {
				elObj, _ := el.(map[string]any)
				element := Element{
					Value:      num(elObj["value"], 0),
					Comparator: strings.ToLower(str(elObj["comparatorType"], "")),
				}
				element.DontCare = element.Value == DontCareSymbol
				if t, ok := elObj["threshold"].(float64); ok {
					element.Threshold = &t
				}
				elements = append(elements, element)
			}
			if firstEventWidth == 0 && len(elements) > 0 {
				firstEventWidth = len(elements)
			}
			var outputs []Output
			for i, out := range list(e["outputEvents"]) {
				o, _ := out.(map[string]any)
				metadata, ok := o["metadata"]
				if !ok {
					metadata = map[string]any{}
				}
				outputs = append(outputs, Output{
					ID:       str(o["id"], fmt.Sprintf("%s-output-%d", eventID, i)),
					Vector:   vector(o["vector"]),
					Metadata: metadata,
				})
			}
			var next []string
			for _, n := range list(e["nextEventIds"]) {
				if s, ok := n.(string); ok {
					next = append(next, s)
				}
			}
			initial, _ := e["isInitial"].(bool)
			if _, dup := events[eventID]; dup {
				return nil, badRequest("duplicate event id %s in %s", eventID, at)
			}
			events[eventID] = &Event{
				ID: eventID, Initial: initial, Active: initial,
				Elements: elements, Outputs: outputs, NextIDs: next,
				Metadata: objectOrEmpty(e["metadata"]),
				Latched:  declaredBool(e["latchedOutput"]),
			}
		}
		if _, dup := sequences[seqID]; dup {
			return nil, badRequest("duplicate sequence id %s", seqID)
		}
		bus := str(seq["bus"], "")
		if _, known := buses[bus]; bus != "" && !known {
			return nil, badRequest("sequence %s binds unknown bus %s", seqID, bus)
		}
		sequences[seqID] = &Sequence{
			ID: seqID, Name: str(seq["name"], "unnamed"), Metadata: objectOrEmpty(seq["metadata"]),
			SchemaVersion: str(seq["schemaVersion"], ""), DeprecatedAt: str(seq["deprecatedAt"], ""),
			ReplacedBy: str(seq["replacedBy"], ""), Events: events, Bus: bus,
			Latched: declaredBool(seq["latchedOutput"]),
		}
	}
	m := &Machine{
		ID: id, Name: name, Description: str(obj["description"], ""),
		InputOffset:     integer(inputRegion["offset"], 0),
		InputLength:     integer(inputRegion["length"], firstEventWidth),
		MatchAlgorithm:  strings.ToLower(str(obj["matchAlgorithm"], "gte")),
		ArbiterRule:     strings.ToLower(str(obj["arbiterRule"], "passthrough")),
		OutputMerge:     strings.ToLower(str(obj["outputMergeTransformation"], "or")),
		Raw:             obj,
		Sequences:       sequences,
		Buses:           buses,
		NotificationBus: notificationBus,
		Latched:         declaredBool(obj["latchedOutput"]),
	}
	m.Declared, _ = deepCopy(obj).(map[string]any)
	delete(m.Declared, "id")
	m.OutputAlphabet = outputAlphabet(sequences)
	if top, ok := mapping["outputAlphabetTop"].(float64); ok && top >= 0 && top == math.Trunc(top) {
		t := int(top)
		m.OutputAlphabetTop = &t
	}
	m.OutputCellRead = CellReadAlphabet
	if raw, present := mapping["outputCellRead"]; present {
		read, _ := raw.(string)
		if read != CellReadAlphabet && read != CellReadBinary {
			return nil, badRequest("%s: outputCellRead %s is not alphabet or binary", name, jsonText(raw))
		}
		m.OutputCellRead = read
	}
	for _, w := range ComparatorWarnings(name, obj) {
		log.Print(w)
	}
	return m, nil
}

// The two ways a fold reads a contribution (perceptualMapping.outputCellRead).
const (
	CellReadAlphabet = "alphabet"
	CellReadBinary   = "binary"
)

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// ComparatorWarnings is the load's comparator warnings for a machine object
// (SURFACE_SPEC 1.6.0, "The comparator names, and what a load does with any
// other"): one line per distinct (field, name) that is not one of the four
// implemented comparators, matchAlgorithm first, then comparatorType names
// in sorted order. custom is matched as equals, any other name as gte.
func ComparatorWarnings(machineName string, obj map[string]any) []string {
	reason := func(name string) string {
		switch strings.ToLower(name) {
		case "gte", "equals", "threshold", "pattern":
			return ""
		case "custom":
			return "is not implemented; matched as equals"
		}
		return "is unknown; matched as gte"
	}
	var out []string
	if name, ok := obj["matchAlgorithm"].(string); ok {
		if r := reason(name); r != "" {
			out = append(out, fmt.Sprintf("comparator warning: machine %s: matchAlgorithm %q %s", machineName, name, r))
		}
	}
	seen := map[string]bool{}
	var names []string
	for _, s := range list(obj["sequences"]) {
		seq, _ := s.(map[string]any)
		for _, e := range list(seq["events"]) {
			ev, _ := e.(map[string]any)
			for _, el := range list(ev["elements"]) {
				o, _ := el.(map[string]any)
				if name, ok := o["comparatorType"].(string); ok && !seen[name] && reason(name) != "" {
					seen[name] = true
					names = append(names, name)
				}
			}
		}
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, fmt.Sprintf("comparator warning: machine %s: comparatorType %q %s", machineName, name, reason(name)))
	}
	return out
}

// outputAlphabet is every value of the machine's outputEvents vectors, with 0,
// ascending and unique.
func outputAlphabet(sequences map[string]*Sequence) []float64 {
	seen := map[float64]bool{0: true}
	for _, s := range sequences {
		for _, e := range s.Events {
			for _, o := range e.Outputs {
				for _, v := range o.Vector {
					if !math.IsNaN(v) {
						seen[v] = true
					}
				}
			}
		}
	}
	out := make([]float64, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Float64s(out)
	return out
}

func rejectRetired(v any, retired, canonical, at string) error {
	if obj, ok := v.(map[string]any); ok {
		if _, has := obj[retired]; has {
			return badRequest("%s uses the retired key `%s`; the canonical key is `%s`", at, retired, canonical)
		}
	}
	return nil
}

func str(v any, def string) string {
	if s, ok := v.(string); ok {
		return s
	}
	return def
}

func num(v any, def float64) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return def
}

func integer(v any, def int) int {
	if f, ok := v.(float64); ok && f >= 0 && f == math.Trunc(f) && f <= math.MaxInt32 {
		return int(f)
	}
	return def
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func vector(v any) []float64 {
	out := []float64{}
	for _, x := range list(v) {
		if f, ok := x.(float64); ok {
			out = append(out, f)
		}
	}
	return out
}

func objectOrEmpty(v any) any {
	if obj, ok := v.(map[string]any); ok {
		return obj
	}
	return map[string]any{}
}

// Summary is the machine as GET /api/machines lists it.
func (m *Machine) Summary() map[string]any {
	total := 0
	for _, s := range m.Sequences {
		total += len(s.Events)
	}
	mapping, ok := m.Raw["perceptualMapping"]
	if !ok {
		mapping = nil
	}
	return map[string]any{
		"id":                m.ID,
		"name":              m.Name,
		"description":       m.Description,
		"sequenceCount":     len(m.Sequences),
		"totalEvents":       total,
		"sequenceIds":       m.SequenceIDs(),
		"perceptualMapping": mapping,
	}
}

// Reset returns every Reality Event to its loaded state, wasJustMatched
// included (SURFACE_SPEC "RE reset returns every Reality Event to its loaded
// state", owner 2026-10-01).
func (m *Machine) Reset() {
	for _, s := range m.Sequences {
		for _, e := range s.Events {
			e.Active = e.Initial
			e.WasJustMatched = false
			e.PredecessorChain = nil
		}
	}
}

// Matches reports whether a Reality Event matches this event (SURFACE_SPEC
// "Comparators", the owner's ruling on RealityEngine_CI#606): the element's
// comparatorType, else the machine's matchAlgorithm, else gte; the threshold t
// is the element's, else the comparator's default. gte binarises both sides at
// t, so a 0 means "must be off". An explicit override applies above all three.
func (e *Event) Matches(input []float64, machineAlgorithm, override string) bool {
	if len(input) != len(e.Elements) {
		return false
	}
	for i, el := range e.Elements {
		if el.DontCare {
			// Decided before any comparator: the element's, the machine's
			// matchAlgorithm and a runtime override all do not apply.
			continue
		}
		comparator := override
		if comparator == "" {
			comparator = el.Comparator
			if comparator == "" {
				comparator = machineAlgorithm
			}
		}
		actual, value := input[i], el.Value
		threshold := func(def float64) float64 {
			if el.Threshold != nil {
				return *el.Threshold
			}
			return def
		}
		var ok bool
		switch comparator {
		case "equals", "custom":
			ok = actual == value
		case "threshold":
			ok = math.Abs(value-actual) <= threshold(0.1)
		case "pattern":
			ok = 1-math.Abs(value-actual) >= threshold(0.5)
		default:
			t := threshold(0.5)
			ok = (actual >= t) == (value >= t)
		}
		if !ok {
			return false
		}
	}
	return true
}
