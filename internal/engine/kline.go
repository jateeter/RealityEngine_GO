package engine

// K-lines: episodes captured at their corpus boundaries while the engine
// steps, kept in a persistent store per engine instance (RealityEngine_CI#603,
// this repo's #17).
//
// SURFACE_SPEC.md governs: "Boundaries: where a K-line starts and ends",
// "Paths that dwell, fork or merge", "Scope", "Identity, clock and parity",
// "Managing K-lines during operation", "The K-line store" and "Record". This
// is the RE half: the episode, its active lists, OSRE, OSRE(m) and scope.
//
// The tracker observes committed steps and never re-derives the transition
// rule. It follows C++ kline.cpp (and RealityEngine_Rust's kline.rs) line for
// line, so the voters' records and this follower's are built the same way.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/jateeter/RealityEngine_GO/internal/instance"
	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// ── JCS, SHA-256, the corpus fingerprint ────────────────────────────────────

// jcs is RFC 8785: keys in code-point order, numbers in ECMAScript form, the
// minimal escapes.
func jcs(v any) string {
	var b strings.Builder
	appendJCS(&b, v)
	return b.String()
}

func appendJCS(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		appendJCSString(b, x)
	case float64:
		b.WriteString(ecmaNumber(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case json.Number:
		f, _ := x.Float64()
		b.WriteString(ecmaNumber(f))
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			appendJCS(b, item)
		}
		b.WriteByte(']')
	case []string:
		items := make([]any, len(x))
		for i, s := range x {
			items[i] = s
		}
		appendJCS(b, items)
	case []float64:
		items := make([]any, len(x))
		for i, f := range x {
			items[i] = f
		}
		appendJCS(b, items)
	case []map[string]any:
		items := make([]any, len(x))
		for i, m := range x {
			items[i] = m
		}
		appendJCS(b, items)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			appendJCSString(b, k)
			b.WriteByte(':')
			appendJCS(b, x[k])
		}
		b.WriteByte('}')
	default:
		// Anything else goes through encoding/json and back as a generic value.
		raw, err := json.Marshal(x)
		if err != nil {
			b.WriteString("null")
			return
		}
		var generic any
		_ = json.Unmarshal(raw, &generic)
		appendJCS(b, generic)
	}
}

func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func appendJCSString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ecmaNumber is ECMAScript Number::toString, which encoding/json writes for a
// float64.
func ecmaNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return "null"
	}
	return string(raw)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// corpusFingerprint is sha256/resident-declared-v1 over (name, declared
// machine object) pairs.
func corpusFingerprint(declared [][2]any) string {
	type line struct{ name, hex string }
	lines := make([]line, len(declared))
	for i, d := range declared {
		lines[i] = line{d[0].(string), sha256Hex([]byte(jcs(d[1])))}
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].name != lines[j].name {
			return lines[i].name < lines[j].name
		}
		return lines[i].hex < lines[j].hex
	})
	var all strings.Builder
	for _, l := range lines {
		all.WriteString(l.name + "\t" + l.hex + "\n")
	}
	return sha256Hex([]byte(all.String()))
}

// ── Values ──────────────────────────────────────────────────────────────────

type stamp struct {
	instance        string
	lamport, commit uint64
	step            int
}

func (s stamp) json() map[string]any {
	return map[string]any{"instance": s.instance, "lamport": s.lamport, "commit": s.commit, "step": s.step}
}

func stampFrom(v any) stamp {
	m, _ := v.(map[string]any)
	s, _ := m["instance"].(string)
	return stamp{s, uint64(num(m["lamport"])), uint64(num(m["commit"])), int(num(m["step"]))}
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

const (
	klineFeedbackHopsDefault = 3
	klineFeedbackHopsMax     = 16
	klineStoreMaxDefault     = 2 * 1024 * 1024 * 1024
	klineStoreMaxMax         = 9007199254740991
	// klineMaxSpan (SURFACE_SPEC "Windows", the span limit).
	klineMaxSpanDefault = 256
	klineMaxSpanMax     = 65536
	// klineQuietSteps (SURFACE_SPEC "Flow windows").
	klineQuietStepsDefault = 3
	klineQuietStepsMax     = 1024
)

type klineControls struct {
	capture       bool
	feedbackHops  int
	storeMaxBytes uint64
	maxSpan       int // applied to K-lines that open after it changes
	// Phase 2, flow windows: whether new flow K-lines open, and the quiet
	// steps that close one (SURFACE_SPEC "Flow windows").
	flowCapture bool
	quietSteps  int
}

// settledPair is a machine's settled pair: the step it came from (-1: the zero pair) and its cells.
type settledPair struct {
	step    int
	in, out map[int]float64
}

func defaultKlineControls() klineControls {
	return klineControls{false, klineFeedbackHopsDefault, klineStoreMaxDefault, klineMaxSpanDefault, false, klineQuietStepsDefault}
}

type kRegion struct{ offset, length int }

// klineOp is one machine's operation in a step's mergeBatch, by corpus name.
type klineOp struct {
	machine     string
	region      kRegion
	values      []float64
	sequenceIDs []string
}

type activeEntry struct {
	machine, sequence, event string
	justMatched              bool
}

func equalActives(a, b []activeEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// stepView is what the tracker reads at a step's completion point.
type stepView struct {
	step        int
	commit      uint64
	machines    map[string]*machine.Machine
	results     map[string]map[string]any
	isre, osre  trajectoryEntry
	ops         []klineOp
	held        []heldSnapshot // the held output regions after this step (#1134)
	fingerprint string
}

// regionsOf is the machine's (input, output) regions, when it declares a mapping.
func regionsOf(m *machine.Machine) (kRegion, kRegion, bool) {
	in, out, ok := m.Regions()
	if !ok {
		return kRegion{}, kRegion{}, false
	}
	return kRegion{in.Offset, in.Length}, kRegion{out.Offset, out.Length}, true
}

func overlaps(a, b kRegion) bool {
	return a.length > 0 && b.length > 0 && a.offset < b.offset+b.length && b.offset < a.offset+a.length
}

func entryJSON(e trajectoryEntry, keep []kRegion) map[string]any {
	nz := []any{}
	for _, c := range e.nonZero {
		in := len(keep) == 0
		for _, r := range keep {
			if c.index >= r.offset && c.index < r.offset+r.length {
				in = true
				break
			}
		}
		if in {
			nz = append(nz, map[string]any{"index": c.index, "value": c.value})
		}
	}
	return map[string]any{"stepNumber": e.stepNumber, "length": e.length, "nonZero": nz}
}

func activesJSON(list []activeEntry) []any {
	sorted := append([]activeEntry{}, list...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.machine != b.machine {
			return a.machine < b.machine
		}
		if a.sequence != b.sequence {
			return a.sequence < b.sequence
		}
		return a.event < b.event
	})
	out := make([]any, len(sorted))
	for i, e := range sorted {
		out[i] = map[string]any{"machine": e.machine, "sequence": e.sequence, "event": e.event, "justMatched": e.justMatched}
	}
	return out
}

// comparatorOf is the comparator an element is held to, under C++'s names.
func comparatorOf(declared, algorithm string) string {
	name := declared
	if name == "" {
		name = algorithm
	}
	switch name {
	case "equals", "custom":
		return "equals"
	case "threshold", "pattern":
		return name
	}
	return "gte"
}

// differenceOf is the first comparison that failed for ev against input.
func differenceOf(ev *machine.Event, algorithm string, input []float64, r kRegion) map[string]any {
	idx := 0
	if len(input) == len(ev.Elements) {
		for i, el := range ev.Elements {
			v, actual := el.Value, input[i]
			var ok bool
			switch comparatorOf(el.Comparator, algorithm) {
			case "equals":
				ok = actual == v
			case "threshold":
				ok = abs(v-actual) <= thresholdOr(el.Threshold, 0.1)
			case "pattern":
				ok = 1-abs(v-actual) >= thresholdOr(el.Threshold, 0.5)
			default:
				t := thresholdOr(el.Threshold, 0.5)
				ok = (actual >= t) == (v >= t)
			}
			if !ok {
				idx = i
				break
			}
		}
	}
	comparator := comparatorOf("", algorithm)
	var threshold any
	if idx < len(ev.Elements) {
		el := ev.Elements[idx]
		comparator = comparatorOf(el.Comparator, algorithm)
		switch comparator {
		case "threshold":
			threshold = thresholdOr(el.Threshold, 0.1)
		case "pattern", "gte":
			threshold = thresholdOr(el.Threshold, 0.5)
		}
	}
	value := 0.0
	if idx < len(input) {
		value = input[idx]
	}
	return map[string]any{
		"expected": []any{ev.ID}, "elementIndex": idx, "cell": r.offset + idx, "value": value,
		"comparator": comparator, "threshold": threshold, "cells": []any{r.offset, r.offset + r.length - 1},
	}
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

func thresholdOr(t *float64, d float64) float64 {
	if t == nil {
		return d
	}
	return *t
}

func initialActives(m *machine.Machine) []activeEntry {
	var out []activeEntry
	for _, sid := range m.SequenceIDs() {
		seq := m.Sequences[sid]
		for _, eid := range seq.EventIDs() {
			if seq.Events[eid].Initial {
				out = append(out, activeEntry{m.Name, sid, eid, false})
			}
		}
	}
	return out
}

func activesOf(m *machine.Machine) []activeEntry {
	var out []activeEntry
	for _, sid := range m.SequenceIDs() {
		seq := m.Sequences[sid]
		for _, eid := range seq.EventIDs() {
			if ev := seq.Events[eid]; ev.Active {
				out = append(out, activeEntry{m.Name, sid, eid, ev.WasJustMatched})
			}
		}
	}
	return out
}

// ── The store ───────────────────────────────────────────────────────────────

const sealBytes = 64 * 1024 * 1024

type klineMeta struct {
	id, machine, sequence, outcome string
	closeCommit                    uint64
	line                           int
	segment                        string
	offset                         int64
	// format is re-kline/1 or re-kline/2, empty for a composition record.
	format, kind, openReason string
}

type klineSegment struct {
	name                       string
	bytes                      int64
	sealed, exported, archived bool
	sha256, fingerprint        string
	format                     string // the K-line record format it holds, once it holds one
}

type klineEvent struct {
	through int
	raw     string
}

// klineStore is the append-only store under <INSTANCE_KLINE_DIR>/<uuid>/;
// without a directory it keeps its lines in memory (a minted UUID).
type klineStore struct {
	dir          string
	segments     []klineSegment
	metas        []klineMeta
	byID         map[string]int
	events       map[string][]klineEvent
	lines        []string
	appends      int
	warnMu       sync.Mutex
	warnings     []string
	lastControls klineControls
	// budgetName is the control named in the budget warning: the PE's ISRE
	// composition store shares this format (isreStoreMaxBytes).
	budgetName string
	// loadOnce reads the directory on first use, never at open: boot reads no
	// segment (SURFACE_SPEC "The K-line store", RealityEngine_CI#1160), as
	// C++ Store::ensure_loaded. A K-line route may be the first use under the
	// engine's read lock, so concurrent first uses wait on the one load.
	loadOnce sync.Once
	loadErr  error
}

// ensureLoaded reads the directory on first use: a K-line route, the first
// captured step, a budget or control change. Later calls return the first
// load's result.
func (s *klineStore) ensureLoaded() error {
	if s.dir == "" {
		return nil
	}
	s.loadOnce.Do(func() {
		s.loadErr = s.load()
		if s.loadErr != nil {
			s.warnMu.Lock()
			s.warnings = []string{fmt.Sprintf("K-line store unreadable: %v", s.loadErr)}
			s.warnMu.Unlock()
		}
	})
	return s.loadErr
}

func writeDurable(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write failed: %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

// segmentCommit is segment-<commit>.jsonl's commit, or -1.
func segmentCommit(name string) int64 {
	s, ok := strings.CutPrefix(name, "segment-")
	if !ok {
		return -1
	}
	s, ok = strings.CutSuffix(s, ".jsonl")
	if !ok {
		return -1
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func openKlineStore(dir string) (*klineStore, error) {
	s := &klineStore{dir: dir, byID: map[string]int{}, events: map[string][]klineEvent{}, lastControls: defaultKlineControls()}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("cannot create %s: %w", dir, err)
	}
	return s, nil
}

func (s *klineStore) load() error {
	known := map[string]klineSegment{}
	if data, err := os.ReadFile(filepath.Join(s.dir, "manifest.json")); err == nil {
		var m map[string]any
		if json.Unmarshal(data, &m) == nil {
			list, _ := m["segments"].([]any)
			for _, raw := range list {
				o, _ := raw.(map[string]any)
				seg := klineSegment{}
				seg.name, _ = o["segment"].(string)
				seg.sealed, _ = o["sealed"].(bool)
				seg.exported, _ = o["exported"].(bool)
				seg.sha256, _ = o["sha256"].(string)
				seg.fingerprint, _ = o["fingerprint"].(string)
				seg.archived, _ = o["archived"].(bool)
				seg.format, _ = o["format"].(string)
				known[seg.name] = seg
			}
		}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if segmentCommit(e.Name()) >= 0 {
			names = append(names, e.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { return segmentCommit(names[i]) < segmentCommit(names[j]) })
	for _, name := range names {
		path := filepath.Join(s.dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// A half-written last record is truncated: everything after the last newline.
		good := bytes.LastIndexByte(data, '\n') + 1
		if good != len(data) {
			if err := os.Truncate(path, int64(good)); err != nil {
				return err
			}
			data = data[:good]
		}
		seg := known[name]
		seg.name = name
		seg.bytes = int64(len(data))
		var offset int64
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 1<<20), 1<<30)
		for scanner.Scan() {
			line := scanner.Text()
			s.indexLine(line, name, offset, 0)
			offset += int64(len(line)) + 1
		}
		if seg.format == "" {
			for _, m := range s.metas {
				if m.segment == name && m.format != "" {
					seg.format = m.format
					break
				}
			}
		}
		s.segments = append(s.segments, seg)
	}
	return s.writeIndex()
}

func (s *klineStore) indexLine(raw, segment string, offset int64, line int) {
	var j map[string]any
	if json.Unmarshal([]byte(raw), &j) != nil {
		return // an unparseable line inside a segment is not a record
	}
	str := func(v any) string { x, _ := v.(string); return x }
	obj := func(v any) map[string]any { x, _ := v.(map[string]any); return x }
	switch j["format"] {
	case "re-kline/1", "re-kline/2", "re-kline/3", "re-kline/4":
		f := str(j["format"])
		id := str(j["id"])
		// A re-kline/1 record reads as an episode departure.
		kind, reason := "episode", "departure"
		if f != "re-kline/1" {
			if x := str(j["kind"]); x != "" {
				kind = x
			}
			if x := str(obj(j["open"])["reason"]); x != "" {
				reason = x
			}
		}
		for i := range s.segments {
			if s.segments[i].name == segment && s.segments[i].format == "" {
				s.segments[i].format = f
			}
		}
		m := klineMeta{
			id: id, machine: str(obj(j["focal"])["machine"]), sequence: str(obj(j["focal"])["sequence"]),
			outcome: str(j["outcome"]), closeCommit: uint64(num(obj(j["close"])["commit"])),
			line: line, segment: segment, offset: offset, format: f, kind: kind, openReason: reason,
		}
		s.byID[m.id] = len(s.metas)
		s.metas = append(s.metas, m)
	case "re-isre-composition/1":
		commit := uint64(num(obj(j["re"])["commit"]))
		m := klineMeta{id: strconv.FormatUint(commit, 10), closeCommit: commit, line: line, segment: segment, offset: offset}
		s.byID[m.id] = len(s.metas)
		s.metas = append(s.metas, m)
	case "re-kline-event/1":
		id := str(j["kline"])
		s.events[id] = append(s.events[id], klineEvent{int(num(j["through"])), raw})
	}
}

func (s *klineStore) activeSegment(fingerprint string, commit uint64, format string) (int, error) {
	if n := len(s.segments); n > 0 && !s.segments[n-1].sealed {
		last := &s.segments[n-1]
		otherCorpus := last.fingerprint != "" && last.fingerprint != fingerprint && last.bytes > 0
		// One K-line format per segment: a change seals it, as a fingerprint
		// change does (SURFACE_SPEC "Record", re-kline/2).
		otherFormat := format != "" && last.format != "" && last.format != format
		if !otherCorpus && !otherFormat && last.bytes < sealBytes {
			if last.fingerprint == "" {
				last.fingerprint = fingerprint
			}
			return n - 1, nil
		}
		if err := s.seal(n - 1); err != nil {
			return 0, err
		}
	}
	s.segments = append(s.segments, klineSegment{name: fmt.Sprintf("segment-%d.jsonl", commit), fingerprint: fingerprint})
	return len(s.segments) - 1, s.writeManifest()
}

func (s *klineStore) seal(i int) error {
	s.segments[i].sealed = true
	if s.dir != "" {
		data, _ := os.ReadFile(filepath.Join(s.dir, s.segments[i].name))
		s.segments[i].sha256 = sha256Hex(data)
	}
	return s.writeManifest()
}

// append writes the step's lines (records and events, in order) and makes
// them durable before returning.
func (s *klineStore) append(lines []map[string]any, fingerprint string, commit uint64) error {
	if len(lines) == 0 {
		return nil
	}
	if err := s.ensureLoaded(); err != nil {
		return err
	}
	format := ""
	for _, l := range lines {
		if f, _ := l["format"].(string); f == "re-kline/1" || f == "re-kline/2" || f == "re-kline/3" || f == "re-kline/4" {
			format = f
			break
		}
	}
	si, err := s.activeSegment(fingerprint, commit, format)
	if err != nil {
		return err
	}
	name := s.segments[si].name
	var buf strings.Builder
	type rawAt struct {
		raw    string
		offset int64
	}
	var raws []rawAt
	offset := s.segments[si].bytes
	for _, l := range lines {
		raw := jcs(l)
		raws = append(raws, rawAt{raw, offset})
		offset += int64(len(raw)) + 1
		buf.WriteString(raw)
		buf.WriteByte('\n')
	}
	if s.dir != "" {
		path := filepath.Join(s.dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err != nil {
			return fmt.Errorf("cannot append to %s: %w", path, err)
		}
		if _, err := f.WriteString(buf.String()); err != nil {
			f.Close()
			return fmt.Errorf("append failed: %s: %w", path, err)
		}
		// Durable before the step's completion is published.
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		f.Close()
	}
	for _, r := range raws {
		line := 0
		if s.dir == "" {
			s.lines = append(s.lines, r.raw)
			line = len(s.lines) - 1
		}
		s.indexLine(r.raw, name, r.offset, line)
	}
	s.segments[si].bytes += int64(buf.Len())
	// index.json is a cache rebuilt at boot: every 64 appends, not every step.
	s.appends++
	if s.appends%64 == 0 {
		return s.writeIndex()
	}
	return nil
}

func (s *klineStore) checkpoint(open map[string]any) error {
	if s.dir == "" {
		return nil
	}
	return writeDurable(filepath.Join(s.dir, "open.json"), []byte(jcs(open)+"\n"))
}

func (s *klineStore) readCheckpoint() map[string]any {
	if s.dir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "open.json"))
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	return m
}

func (s *klineStore) rawAt(m klineMeta) string {
	if s.dir == "" {
		if m.line < len(s.lines) {
			return s.lines[m.line]
		}
		return ""
	}
	data, err := os.ReadFile(filepath.Join(s.dir, m.segment))
	if err != nil || m.offset > int64(len(data)) {
		return ""
	}
	rest := data[m.offset:]
	if i := bytes.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	}
	return string(rest)
}

func (s *klineStore) recordAt(m klineMeta) map[string]any {
	var j map[string]any
	_ = json.Unmarshal([]byte(s.rawAt(m)), &j)
	// A sustain-end appended later belongs on the record as served.
	if list := s.events[m.id]; len(list) > 0 && j != nil {
		j["sustain"] = map[string]any{"through": list[len(list)-1].through, "ended": true}
	}
	return j
}

func (s *klineStore) record(id string) (map[string]any, bool) {
	_ = s.ensureLoaded() // a failed load is reported in the warnings
	i, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	return s.recordAt(s.metas[i]), true
}

func (s *klineStore) stats(c klineControls) map[string]any {
	_ = s.ensureLoaded() // a failed load is reported in the warnings
	byOutcome := map[string]any{}
	byMachine := map[string]any{}
	byReason := map[string]any{}
	byKind := map[string]any{}
	for _, m := range s.metas {
		byOutcome[m.outcome] = num(byOutcome[m.outcome]) + 1
		if m.format != "" { // a K-line, not a composition record
			byReason[m.openReason] = num(byReason[m.openReason]) + 1
			byKind[m.kind] = num(byKind[m.kind]) + 1
		}
		per, _ := byMachine[m.machine].(map[string]any)
		if per == nil {
			per = map[string]any{}
			byMachine[m.machine] = per
		}
		per[m.outcome] = num(per[m.outcome]) + 1
	}
	var total int64
	live := 0
	for _, seg := range s.segments {
		if !seg.archived {
			total += seg.bytes
			live++
		}
	}
	warnings := []any{}
	for _, w := range s.computeWarnings(c) {
		warnings = append(warnings, w)
	}
	return map[string]any{"byOutcome": byOutcome, "byMachine": byMachine, "byOpenReason": byReason, "byKind": byKind,
		"segments": live, "bytes": total,
		"budget": c.storeMaxBytes, "warnings": warnings}
}

func (s *klineStore) computeWarnings(c klineControls) []string {
	var sealed uint64
	unexported := 0
	for _, seg := range s.segments {
		if seg.archived || !seg.sealed {
			continue
		}
		sealed += uint64(seg.bytes)
		if !seg.exported {
			unexported++
		}
	}
	if sealed > c.storeMaxBytes && unexported > 0 {
		name := s.budgetName
		if name == "" {
			name = "klineStoreMaxBytes"
		}
		return []string{fmt.Sprintf("%s reached: %d unexported sealed segment(s) are kept; export them to free space", name, unexported)}
	}
	return nil
}

func (s *klineStore) markExported(names map[string]bool) error {
	if err := s.ensureLoaded(); err != nil {
		return err
	}
	for i := range s.segments {
		if names[s.segments[i].name] {
			s.segments[i].exported = true
		}
	}
	if err := s.writeManifest(); err != nil {
		return err
	}
	s.refreshWarnings(s.lastControls)
	return nil
}

func (s *klineStore) refreshWarnings(c klineControls) {
	s.lastControls = c
	// A budget change is a trigger: the warnings measure what is stored.
	if err := s.ensureLoaded(); err != nil {
		return // ensureLoaded left the unreadable-store warning
	}
	w := s.computeWarnings(c)
	s.warnMu.Lock()
	s.warnings = w
	s.warnMu.Unlock()
}

func (s *klineStore) cachedWarnings() []string {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	return append([]string{}, s.warnings...)
}

func (s *klineStore) enforceBudget(c klineControls) error {
	if err := s.ensureLoaded(); err != nil {
		return err
	}
	sealedBytes := func() uint64 {
		var b uint64
		for _, seg := range s.segments {
			if seg.sealed && !seg.archived {
				b += uint64(seg.bytes)
			}
		}
		return b
	}
	moved := false
	for sealedBytes() > c.storeMaxBytes {
		i := -1
		for k, seg := range s.segments {
			if seg.sealed && seg.exported && !seg.archived {
				i = k
				break
			}
		}
		if i < 0 {
			break // never evict an unexported segment
		}
		if s.dir != "" {
			if err := os.MkdirAll(filepath.Join(s.dir, "archive"), 0o755); err != nil {
				return err
			}
			name := s.segments[i].name
			if err := os.Rename(filepath.Join(s.dir, name), filepath.Join(s.dir, "archive", name)); err != nil {
				return err
			}
		}
		s.segments[i].archived = true
		moved = true
	}
	if moved {
		gone := map[string]bool{}
		for _, seg := range s.segments {
			if seg.archived {
				gone[seg.name] = true
			}
		}
		var kept []klineMeta
		s.byID = map[string]int{}
		for _, m := range s.metas {
			if gone[m.segment] {
				continue
			}
			s.byID[m.id] = len(kept)
			kept = append(kept, m)
		}
		s.metas = kept
		if err := s.writeManifest(); err != nil {
			return err
		}
		if err := s.writeIndex(); err != nil {
			return err
		}
	}
	s.refreshWarnings(c)
	return nil
}

func (s *klineStore) writeManifest() error {
	if s.dir == "" {
		return nil
	}
	segs := []any{}
	for _, seg := range s.segments {
		segs = append(segs, map[string]any{"segment": seg.name, "sealed": seg.sealed, "exported": seg.exported,
			"sha256": seg.sha256, "fingerprint": seg.fingerprint, "archived": seg.archived, "bytes": seg.bytes,
			"format": seg.format})
	}
	return writeDurable(filepath.Join(s.dir, "manifest.json"), []byte(jcs(map[string]any{"segments": segs})+"\n"))
}

func (s *klineStore) writeIndex() error {
	if s.dir == "" {
		return nil
	}
	ids := map[string]any{}
	counts := map[string]any{}
	for _, m := range s.metas {
		ids[m.id] = map[string]any{"segment": m.segment, "offset": m.offset}
		key := m.machine + "\t" + m.sequence
		c, _ := counts[key].(map[string]any)
		if c == nil {
			c = map[string]any{}
			counts[key] = c
		}
		c[m.outcome] = num(c[m.outcome]) + 1
	}
	return writeDurable(filepath.Join(s.dir, "index.json"), []byte(jcs(map[string]any{"ids": ids, "counts": counts})+"\n"))
}

// ── The tracker ─────────────────────────────────────────────────────────────

type pathEntry struct {
	event     string
	step      int
	milestone bool
	outputs   []any
	sequence  string // a flow K-line's entries name their sequence (reading 18)
}

func (p pathEntry) json() map[string]any {
	j := map[string]any{"event": p.event, "step": p.step, "milestone": p.milestone, "outputs": p.outputs}
	if p.sequence != "" {
		j["sequence"] = p.sequence
	}
	return j
}

func pathJSON(path []pathEntry) []any {
	out := make([]any, len(path))
	for i, p := range path {
		out[i] = p.json()
	}
	return out
}

type openKline struct {
	id, machine, sequence string
	activator             string // the event that activated what it holds first
	open                  stamp
	held                  map[string]bool
	path                  []pathEntry
	refusedBy             string
	focalPairs            []any // projected onto the focal machine: the shutdown record's pairs
	focalActiveBefore     []any
	focalHeldBefore       []any
	input, output         kRegion
	// re-kline/2 (SURFACE_SPEC "Windows", "Readings that pin the rules")
	reason, continues   string
	rank, maxSpan, rest int
	// spliced is the K-lines spliced into this one, each at the first step it
	// qualified, as checkpoint objects (SURFACE_SPEC "Splices", RealityEngine_CI#1103).
	spliced            []map[string]any
	restIn, restOut    map[int]float64
	histIsre, histOsre map[int]int
	claim              string
	// phase 2: a flow K-line (SURFACE_SPEC "Flow windows", readings 14-21)
	kind              string
	quietSteps, quiet int
	episodes          []string
}

func (k *openKline) heldIDs() []string {
	ids := make([]string, 0, len(k.held))
	for id := range k.held {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (k *openKline) clone() *openKline {
	c := *k
	c.held = map[string]bool{}
	for e := range k.held {
		c.held[e] = true
	}
	c.path = append([]pathEntry{}, k.path...)
	c.focalPairs = append([]any{}, k.focalPairs...)
	return &c
}

type sustainKline struct {
	id, machine, sequence, event string
	through                      int
}

type closedKline struct{ openStep, closeStep int }

type regionPair struct {
	input  kRegion
	output *kRegion
}

type stepRecord struct {
	step       int
	isre, osre trajectoryEntry
	ops        []klineOp
	changed    map[string][]activeEntry // machines whose active list changed (deltas)
	asserted   map[[2]string]string     // (machine, sequence) -> the K-line that asserted
	regions    map[string]regionPair
	held       []heldSnapshot // the held output regions after this step (#1134)
}

type touch struct {
	openIndex      int
	isNew          bool
	milestones     int
	closeOutcome   string
	difference     any
	subsumedBy     string
	sustainEndOf   string
	sustainThrough int
	machine        string
	sequence       string
	openStep       int
	rank           int
	activator      string
	carry          int             // the continuation carry its close opens; -1 none
	isFlow         bool            // a flow K-line (phase 2): ticks after its machine's episodes
	startHeld      map[string]bool // what it held at the start of the step; a departure, its initial event
}

// stepDelta is one captured step's K-line delta and what asserted at it,
// for the step response (SURFACE_SPEC "The step's K-line delta",
// RealityEngine_CI#972). step is -1 until a step is captured.
type stepDelta struct {
	step           int
	opened, closed []any
	sustainEnded   []any
	asserted       map[[2]string]string
}

func openedJSON(kl *openKline, step int) map[string]any {
	var seq any = kl.sequence
	if kl.kind == "flow" {
		seq = nil
	}
	var continues any
	if kl.continues != "" {
		continues = kl.continues
	}
	return map[string]any{"id": kl.id, "focal": map[string]any{"machine": kl.machine, "sequence": seq},
		"open": map[string]any{"step": step, "reason": kl.reason}, "continues": continues}
}

type klineTracker struct {
	delta        stepDelta
	instance     string
	clock        *instance.Clock
	store        *klineStore
	controls     klineControls
	longestPath  int
	fingerprint  string
	lastStep     int
	lastCommit   uint64
	open         []*openKline
	sustain      []*sustainKline
	closed       map[string]closedKline
	ring         []*stepRecord
	baseline     map[string][]activeEntry
	baselineHeld []heldSnapshot // held before ring[0] (#1134)
	current      map[string][]activeEntry
	carries      []*klineCarry
	asserters    map[string]asserter // what each K-line that asserted at the last step was then
	domains      map[string]string   // machine name -> metadata.domain ("" undeclared)
	baselineSet  bool
	rest         map[string]settledPair // each machine's settled pair (reading 15); absent: the zero pair
}

func newKlineTracker(clock *instance.Clock, store *klineStore) *klineTracker {
	t := &klineTracker{clock: clock, store: store, controls: defaultKlineControls(), longestPath: 7, lastStep: -1}
	if clock != nil {
		t.instance = clock.Instance()
	}
	t.clear()
	return t
}

func (t *klineTracker) clear() {
	t.open, t.sustain = nil, nil
	t.carries = nil
	t.asserters = map[string]asserter{}
	t.domains = map[string]string{}
	t.baselineSet = false
	t.rest = map[string]settledPair{}
	t.closed = map[string]closedKline{}
	t.ring = nil
	t.baseline = map[string][]activeEntry{}
	t.baselineHeld = nil
	t.current = map[string][]activeEntry{}
	t.lastStep = -1
}

func (t *klineTracker) tick() (uint64, error) { return t.clock.Send() }

func (t *klineTracker) stamp(lamport uint64, step int, commit uint64) stamp {
	return stamp{t.instance, lamport, commit, step}
}

// ringDepth is W = klineMaxSpan x (hops + 1) (SURFACE_SPEC "Windows", the span limit).
func (t *klineTracker) ringDepth() int { return t.controls.maxSpan * (t.controls.feedbackHops + 1) }

func (t *klineTracker) refreshBudget() { t.store.refreshWarnings(t.controls) }

func (t *klineTracker) recordFor(step int) *stepRecord {
	for _, r := range t.ring {
		if r.step == step {
			return r
		}
	}
	return nil
}

// activeAt is the newest change at or before step, else the state before the ring.
func (t *klineTracker) activeAt(machineName string, step int) []activeEntry {
	for i := len(t.ring) - 1; i >= 0; i-- {
		r := t.ring[i]
		if r.step > step {
			continue
		}
		if list, ok := r.changed[machineName]; ok {
			return list
		}
	}
	return t.baseline[machineName]
}

// heldAt is the held regions of `machines` after `step`: the newest ring record
// at or before it, else the state before the ring, as heldBefore (#1134).
func (t *klineTracker) heldAt(machines map[string]bool, step int) []any {
	held := t.baselineHeld
	for i := len(t.ring) - 1; i >= 0; i-- {
		if t.ring[i].step <= step {
			held = t.ring[i].held
			break
		}
	}
	var out []heldSnapshot
	for _, h := range held {
		if machines[h.machine] {
			out = append(out, h)
		}
	}
	return heldJSON(out)
}

func stringSet(v any) map[string]bool {
	out := map[string]bool{}
	switch x := v.(type) {
	case []string:
		for _, s := range x {
			out[s] = true
		}
	case []any:
		for _, s := range x {
			if str, ok := s.(string); ok {
				out[str] = true
			}
		}
	}
	return out
}

func floats(v any) []float64 {
	switch x := v.(type) {
	case []float64:
		return x
	case []any:
		out := make([]float64, 0, len(x))
		for _, f := range x {
			out = append(out, num(f))
		}
		return out
	}
	return nil
}

// setBaseline sets the active lists capture starts from, read from the running
// machines when capture starts mid-drive and after a restore, so a path
// already in flight opens an `entry` K-line (SURFACE_SPEC "Windows", openings).
func (t *klineTracker) setBaseline(machines map[string]*machine.Machine, held []heldSnapshot) {
	t.baseline = map[string][]activeEntry{}
	t.baselineHeld = held
	t.current = map[string][]activeEntry{}
	for _, m := range machines {
		t.baseline[m.Name] = activesOf(m)
	}
	t.baselineSet = true
}

// klineCarry is a continuation, opened at the start of the next step holding
// what its predecessor held (reading 3).
type klineCarry struct {
	machine, sequence, reason, continues string
	held                                 map[string]bool
	kind                                 string // "flow" for a flow continuation
}

// asserter is a K-line as it stood when it asserted: a splice from it takes
// its open and its path through that step.
type asserter struct {
	open stamp
	path []pathEntry
}

func rankOf(reason string) int {
	switch reason {
	case "continuation":
		return 0
	case "entry":
		return 1
	}
	return 3
}

func cellsIn(e trajectoryEntry, r kRegion) map[int]float64 {
	out := map[int]float64{}
	for _, c := range e.nonZero {
		if c.index >= r.offset && c.index < r.offset+r.length {
			out[c.index] = c.value
		}
	}
	return out
}

// deviation is the cells of now that differ from rest, compared exactly (reading 1).
func deviation(now, rest map[int]float64) int {
	d := 0
	for i, v := range now {
		if r, ok := rest[i]; !ok || r != v {
			d++
		}
	}
	for i := range rest {
		if _, ok := now[i]; !ok {
			d++
		}
	}
	return d
}

// findSplices returns the splices into kl at step k (SURFACE_SPEC "Splices",
// RealityEngine_CI#1103). K_i, which asserted cell c = v at step k-1 (v not
// -1), splices into kl, on another CES of the same machine or of any other
// machine, when an event kl held or opened on at the start of k reads c (its
// element there is not -1) and the fold placed v there (ISRE_k[c] = v). One
// splice per pair, at the first step it qualifies; it mutates neither.
// anyStr and anyObj read a decoded JSON value as a string or an object.
func anyStr(v any) string { x, _ := v.(string); return x }

func anyObj(v any) map[string]any { x, _ := v.(map[string]any); return x }

func (t *klineTracker) findSplices(m *machine.Machine, kl *openKline, startHeld map[string]bool, k int, now *stepRecord) []map[string]any {
	before := t.recordFor(k - 1)
	if m == nil || before == nil || len(startHeld) == 0 {
		return nil
	}
	seq, ok := m.Sequences[kl.sequence]
	if !ok {
		return nil
	}
	in := kl.input
	isre := cellsIn(now.isre, in)
	type found struct {
		machine, sequence string
		cells             map[int]float64
	}
	byFrom := map[string]*found{}
	for _, op := range before.ops {
		for i, v := range op.values {
			if i >= op.region.length {
				break
			}
			c := op.region.offset + i
			if v == -1 || c < in.offset || c >= in.offset+in.length {
				continue
			}
			// A cell the ISRE does not list is 0, and 0 is a value (RealityEngine_CI#1108).
			if isre[c] != v {
				continue
			}
			idx := c - in.offset
			reads := false
			for e := range startHeld {
				if ev, ok := seq.Events[e]; ok && idx < len(ev.Elements) && !ev.Elements[idx].DontCare {
					reads = true
					break
				}
			}
			if !reads {
				continue
			}
			for _, sid := range op.sequenceIDs {
				// The same CES feeding itself is a star inside the member.
				if op.machine == kl.machine && sid == kl.sequence {
					continue
				}
				id, ok := before.asserted[[2]string{op.machine, sid}]
				if !ok {
					continue
				}
				f, ok := byFrom[id]
				if !ok {
					f = &found{op.machine, sid, map[int]float64{}}
					byFrom[id] = f
				}
				f.cells[c] = v
			}
		}
	}
	froms := make([]string, 0, len(byFrom))
	for id := range byFrom {
		froms = append(froms, id)
	}
	sort.Strings(froms)
	var out []map[string]any
	for _, from := range froms {
		a, ok := t.asserters[from]
		if !ok || from == kl.id {
			continue
		}
		already := false
		for _, sp := range kl.spliced {
			if anyStr(sp["from"]) == from {
				already = true
			}
		}
		if already {
			continue
		}
		f := byFrom[from]
		idx := make([]int, 0, len(f.cells))
		for c := range f.cells {
			idx = append(idx, c)
		}
		sort.Ints(idx)
		cells := []any{}
		for _, c := range idx {
			cells = append(cells, []any{c, f.cells[c]})
		}
		prefix := []any{}
		for _, p := range a.path {
			if p.step < k {
				prefix = append(prefix, p.json())
			}
		}
		out = append(out, map[string]any{"from": from, "fromMachine": f.machine, "fromSequence": f.sequence,
			"fromDomain": t.domains[f.machine], "step": k, "cells": cells, "fromOpen": a.open.json(), "prefix": prefix})
	}
	return out
}

// spliceRecords is kl's splice records, closing with outcome at closeAt, in
// order of (step, from), each ticked after kl's own record.
func (t *klineTracker) spliceRecords(kl *openKline, outcome string, closeAt stamp) ([]map[string]any, error) {
	intoDomain := t.domains[kl.machine]
	domainJSON := func(d string) any {
		if d == "" {
			return nil
		}
		return d
	}
	spliced := append([]map[string]any{}, kl.spliced...)
	sort.SliceStable(spliced, func(i, j int) bool {
		a, b := int(num(spliced[i]["step"])), int(num(spliced[j]["step"]))
		if a != b {
			return a < b
		}
		return anyStr(spliced[i]["from"]) < anyStr(spliced[j]["from"])
	})
	var out []map[string]any
	for _, sp := range spliced {
		step := int(num(sp["step"]))
		fromMachine, fromDomain := anyStr(sp["fromMachine"]), anyStr(sp["fromDomain"])
		open := map[string]any{}
		for key, val := range anyObj(sp["fromOpen"]) {
			open[key] = val
		}
		open["reason"] = "splice"
		change := "domain"
		if fromMachine == kl.machine {
			change = "sequence"
		} else if fromDomain == intoDomain {
			change = "machine"
		}
		path := []any{}
		if p, ok := sp["prefix"].([]any); ok {
			path = append(path, p...)
		}
		for _, p := range kl.path {
			if p.step >= step {
				path = append(path, p.json())
			}
		}
		l, err := t.tick()
		if err != nil {
			return nil, err
		}
		cells := sp["cells"]
		if cells == nil {
			cells = []any{}
		}
		out = append(out, map[string]any{
			"format":  "re-kline/4",
			"id":      fmt.Sprintf("%s:%d", t.instance, l),
			"kind":    "splice",
			"corpus":  map[string]any{"algorithm": "sha256/resident-declared-v1", "fingerprint": t.fingerprint},
			"focal":   map[string]any{"machine": kl.machine, "sequence": kl.sequence},
			"outcome": outcome,
			"open":    open,
			"close":   closeAt.json(),
			// The machine change at the splice point (owner, 2026-12-20).
			"splice": map[string]any{
				"step": step, "cells": cells, "change": change,
				"from": map[string]any{"kline": anyStr(sp["from"]), "machine": fromMachine,
					"sequence": anyStr(sp["fromSequence"]), "domain": domainJSON(fromDomain)},
				"into": map[string]any{"kline": kl.id, "machine": kl.machine,
					"sequence": kl.sequence, "domain": domainJSON(intoDomain)},
			},
			"path": path,
		})
	}
	return out, nil
}

// newOpen is a new K-line on name's sequence sid, opened at k, its interest
// rest taken from step k-1 (readings 1 and 2).
func (t *klineTracker) newOpen(name string, m *machine.Machine, sid, reason, activator string, k int, commit uint64) *openKline {
	in, out, _ := regionsOf(m)
	kl := &openKline{machine: name, sequence: sid, activator: activator, open: t.stamp(0, k, commit),
		held: map[string]bool{}, input: in, output: out, reason: reason, rank: rankOf(reason),
		maxSpan: t.controls.maxSpan, rest: -1, restIn: map[int]float64{}, restOut: map[int]float64{},
		histIsre: map[int]int{}, histOsre: map[int]int{}, kind: "episode", quietSteps: t.controls.quietSteps}
	if r := t.recordFor(k - 1); r != nil {
		kl.rest = k - 1
		kl.restIn = cellsIn(r.isre, in)
		kl.restOut = cellsIn(r.osre, out)
	}
	kl.focalActiveBefore = activesJSON(t.activeAt(name, k-1))
	kl.focalHeldBefore = t.heldAt(map[string]bool{name: true}, k-1)
	return kl
}

// onStep is a committed step (its commit tick already taken).
func (t *klineTracker) onStep(v stepView) error {
	if !t.controls.capture {
		return nil
	}
	k := v.step
	t.fingerprint = v.fingerprint
	t.delta = stepDelta{step: k, opened: []any{}, closed: []any{}, sustainEnded: []any{}, asserted: map[[2]string]string{}}

	// Machines by corpus name.
	byName := map[string]*machine.Machine{}
	resultOf := map[string]map[string]any{}
	for id, m := range v.machines {
		byName[m.Name] = m
		resultOf[m.Name] = v.results[id]
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(t.ring) == 0 && len(t.current) == 0 && !t.baselineSet {
		for _, n := range names {
			t.baseline[n] = initialActives(byName[n])
		}
	}
	t.baselineSet = false

	// ── The step record (pushed now: closes this step read it) ──
	rec := &stepRecord{step: k, isre: v.isre, osre: v.osre, ops: v.ops, held: v.held,
		changed: map[string][]activeEntry{}, asserted: map[[2]string]string{}, regions: map[string]regionPair{}}
	beforeOf := map[string][]activeEntry{}
	for _, n := range names {
		m := byName[n]
		if in, out, ok := regionsOf(m); ok {
			o := out
			rec.regions[n] = regionPair{in, &o}
		}
		now := activesOf(m)
		before, ok := t.current[n]
		if !ok {
			if b, has := t.baseline[n]; has {
				before = b
			} else {
				before = initialActives(m)
			}
		}
		beforeOf[n] = before
		if !equalActives(now, before) {
			rec.changed[n] = now
		}
		t.current[n] = now
	}

	for _, n := range names {
		domain := ""
		if md, ok := byName[n].Raw["metadata"].(map[string]any); ok {
			domain, _ = md["domain"].(string)
		}
		t.domains[n] = domain
	}

	// ── Boundaries, per sequence ──
	var touches []*touch
	var opened []*openKline
	var nextCarries []*klineCarry
	carries := t.carries
	t.carries = nil
	claims := 0
	holder := map[[3]string]string{}
	for _, kl := range t.open {
		for e := range kl.held {
			holder[[3]string{kl.machine, kl.sequence, e}] = kl.id
		}
	}
	for _, s := range t.sustain {
		holder[[3]string{s.machine, s.sequence, s.event}] = s.id
	}
	stillOpen := make([]bool, len(t.open))
	for i := range stillOpen {
		stillOpen[i] = true
	}

	for _, name := range names {
		m := byName[name]
		result := resultOf[name]
		if result == nil {
			continue
		}
		transition, _ := result["transitionResult"].(map[string]any)
		seqResults, _ := transition["sequenceResults"].(map[string]any)
		input := floats(result["inputEvent"])
		inRegion, _, _ := regionsOf(m)
		for _, sid := range m.SequenceIDs() {
			sr, ok := seqResults[sid].(map[string]any)
			if !ok {
				continue
			}
			matched := stringSet(sr["matchedEvents"])
			activated := stringSet(sr["activatedEvents"])
			seq := m.Sequences[sid]
			events := seq.Events
			isActive := func(e string) bool { ev, ok := events[e]; return ok && ev.Active }
			isInitial := func(e string) bool { ev, ok := events[e]; return ok && ev.Initial }
			claimed := map[string]string{}
			entry := func(ev *machine.Event) pathEntry {
				outs := []any{}
				for _, o := range ev.Outputs {
					outs = append(outs, nonNilFloats(o.Vector))
				}
				return pathEntry{ev.ID, k, len(ev.Outputs) > 0 && len(ev.NextIDs) > 0, outs, ""}
			}

			// 1. Continuations of the previous step's windowed closes.
			firstNew := len(opened)
			for _, c := range carries {
				if c.machine != name || c.sequence != sid {
					continue
				}
				ids := make([]string, 0, len(c.held))
				for e := range c.held {
					ids = append(ids, e)
				}
				sort.Strings(ids)
				act := ""
				if len(ids) > 0 {
					act = ids[0]
				}
				kl := t.newOpen(name, m, sid, c.reason, act, k, v.commit)
				for e := range c.held {
					kl.held[e] = true
				}
				kl.continues = c.continues
				opened = append(opened, kl)
			}
			// 2. Entries: a non-initial event active before k that no K-line holds.
			carried := map[string]bool{}
			for _, kl := range opened[firstNew:] {
				for e := range kl.held {
					carried[e] = true
				}
			}
			for _, a := range beforeOf[name] {
				if a.sequence != sid || isInitial(a.event) {
					continue
				}
				if _, ok := events[a.event]; !ok {
					continue
				}
				if _, held := holder[[3]string{name, sid, a.event}]; held || carried[a.event] {
					continue
				}
				kl := t.newOpen(name, m, sid, "entry", a.event, k, v.commit)
				kl.held[a.event] = true
				carried[a.event] = true
				opened = append(opened, kl)
			}
			fresh := opened[firstNew:]
			sort.SliceStable(fresh, func(i, j int) bool {
				if fresh[i].rank != fresh[j].rank {
					return fresh[i].rank < fresh[j].rank
				}
				return fresh[i].activator < fresh[j].activator
			})
			// What a K-line held before this step's advance.
			preHeld := map[string]bool{}
			for e := range carried {
				preHeld[e] = true
			}
			for key := range holder {
				if key[0] == name && key[1] == sid {
					preHeld[key[2]] = true
				}
			}

			// 3. Advance and close every held K-line, older first.
			type ref struct {
				isNew bool
				i     int
			}
			var mine []ref
			for i, kl := range t.open {
				if kl.machine == name && kl.sequence == sid {
					mine = append(mine, ref{false, i})
				}
			}
			sort.SliceStable(mine, func(a, b int) bool {
				x, y := t.open[mine[a].i], t.open[mine[b].i]
				if x.open.step != y.open.step {
					return x.open.step < y.open.step
				}
				if x.rank != y.rank {
					return x.rank < y.rank
				}
				return x.activator < y.activator
			})
			for i := firstNew; i < len(opened); i++ {
				mine = append(mine, ref{true, i})
			}
			for _, r := range mine {
				var kl *openKline
				if r.isNew {
					kl = opened[r.i]
				} else {
					kl = t.open[r.i]
				}
				myClaim := kl.id
				if r.isNew {
					if kl.claim == "" {
						claims++
						kl.claim = fmt.Sprintf("#new:%d", claims)
					}
					myClaim = kl.claim
				}
				startHeld := map[string]bool{}
				for e := range kl.held {
					startHeld[e] = true
				}
				tc := &touch{openIndex: r.i, isNew: r.isNew, machine: name, sequence: sid, openStep: kl.open.step,
					rank: kl.rank, activator: kl.activator, carry: -1, startHeld: startHeld}
				next := map[string]bool{}
				completedBy, firstFailed := "", ""
				for _, e := range kl.heldIDs() {
					ev, ok := events[e]
					if !ok {
						continue
					}
					if matched[e] {
						kl.path = append(kl.path, entry(ev))
						if kl.path[len(kl.path)-1].milestone {
							tc.milestones++
						}
						if len(ev.NextIDs) == 0 {
							if completedBy == "" {
								completedBy = e
							}
							continue
						}
						for _, n := range ev.NextIDs {
							if n == e { // a dwell; an initial event that lists itself is no re-entry
								if !ev.Initial && isActive(n) {
									next[n] = true
								}
								continue
							}
							h, held := holder[[3]string{name, sid, n}]
							if activated[n] || isInitial(n) {
								// A successor it activated, or an initial event it re-enters.
								if c, taken := claimed[n]; taken && c != myClaim {
									if kl.refusedBy == "" {
										kl.refusedBy = c
									}
								} else if !activated[n] && held && h != kl.id {
									if kl.refusedBy == "" {
										kl.refusedBy = h
									}
								} else {
									claimed[n] = myClaim
									next[n] = true
								}
							} else if held {
								if h != kl.id {
									if kl.refusedBy == "" {
										kl.refusedBy = h
									}
								} else {
									next[n] = true // already this K-line's
								}
							}
						}
						// An event with outputs that is Active after it matches (a milestone):
						// only when a matched event passed it Active again, its own
						// self-loop included; matching keeps nothing (RealityEngine_CI#1028).
						if len(ev.Outputs) > 0 && isActive(e) {
							next[e] = true
						}
					} else if firstFailed == "" {
						firstFailed = e
					}
				}
				if completedBy != "" {
					tc.closeOutcome = "completed"
					t.sustain = append(t.sustain, &sustainKline{"", name, sid, completedBy, k})
					tc.sustainThrough = k
				} else if len(next) == 0 {
					if kl.refusedBy != "" {
						tc.closeOutcome = "subsumed"
						tc.subsumedBy = kl.refusedBy
					} else {
						tc.closeOutcome = "abandoned"
						e := firstFailed
						if e == "" {
							if ids := kl.heldIDs(); len(ids) > 0 {
								e = ids[0]
							}
						}
						if ev, ok := events[e]; ok {
							tc.difference = differenceOf(ev, m.MatchAlgorithm, input, inRegion)
						}
					}
				} else if k-kl.open.step+1 >= kl.maxSpan {
					// Flow returning from another machine closes nothing: it
					// splices (SURFACE_SPEC "Splices", RealityEngine_CI#1103).
					heldCopy := map[string]bool{}
					for e := range next {
						heldCopy[e] = true
					}
					tc.closeOutcome = "windowed"
					tc.carry = len(nextCarries)
					nextCarries = append(nextCarries, &klineCarry{name, sid, "continuation", "", heldCopy, "episode"})
				}
				kl.held = next
				if !r.isNew && tc.closeOutcome != "" {
					stillOpen[r.i] = false
				}
				touches = append(touches, tc)
			}

			// Sustains of this sequence.
			for _, s := range t.sustain {
				if s.machine != name || s.sequence != sid || s.id == "" {
					continue
				}
				if matched[s.event] {
					s.through = k
				} else {
					openStep := s.through
					if c, ok := t.closed[s.id]; ok {
						openStep = c.openStep
					}
					touches = append(touches, &touch{machine: name, sequence: sid, sustainEndOf: s.id,
						sustainThrough: s.through, openStep: openStep, carry: -1})
					s.through = -1 // removed below
				}
			}

			// 4. Departures: an initial event no K-line holds matched.
			heldNow := map[string]bool{}
			for _, kl := range t.open {
				if kl.machine == name && kl.sequence == sid {
					for e := range kl.held {
						heldNow[e] = true
					}
				}
			}
			for _, kl := range opened[firstNew:] {
				for e := range kl.held {
					heldNow[e] = true
				}
			}
			for _, eid := range seq.EventIDs() {
				ev := events[eid]
				if !ev.Initial || !matched[eid] || preHeld[eid] {
					continue
				}
				sustaining := false
				for _, s := range t.sustain {
					if s.machine == name && s.sequence == sid && s.event == eid && s.through == k {
						sustaining = true
					}
				}
				if sustaining {
					continue
				}
				kl := t.newOpen(name, m, sid, "departure", eid, k, v.commit)
				kl.path = append(kl.path, entry(ev))
				tc := &touch{isNew: true, machine: name, sequence: sid, openStep: k, rank: 3, activator: eid, carry: -1,
					startHeld: map[string]bool{eid: true}}
				if kl.path[0].milestone {
					tc.milestones++
				}
				if len(ev.NextIDs) == 0 {
					// a one-event sequence opens and completes
					tc.closeOutcome = "completed"
					t.sustain = append(t.sustain, &sustainKline{"", name, sid, eid, k})
					tc.sustainThrough = k
				} else {
					for _, n := range ev.NextIDs {
						if n == eid {
							continue // an initial event that lists itself
						}
						if _, taken := claimed[n]; (activated[n] || (isInitial(n) && !heldNow[n])) && !taken {
							claimed[n] = "#dep"
							kl.held[n] = true
						}
					}
					if len(kl.held) == 0 {
						continue // no successor activated: no departure
					}
				}
				tc.openIndex = len(opened)
				opened = append(opened, kl)
				touches = append(touches, tc)
			}
		}
	}
	kept := t.sustain[:0]
	for _, s := range t.sustain {
		if s.through >= 0 {
			kept = append(kept, s)
		}
	}
	t.sustain = kept

	// ── Flow windows (phase 2), per machine, after its sequences (readings 14-21) ──
	for _, name := range names {
		m := byName[name]
		result := resultOf[name]
		if result == nil {
			continue
		}
		transition, _ := result["transitionResult"].(map[string]any)
		seqResults, _ := transition["sequenceResults"].(map[string]any)
		inRegion, outRegion, _ := regionsOf(m)
		type match struct {
			sequence string
			ev       *machine.Event
		}
		var machineMatched []match
		finalMatched := false
		for _, sid := range m.SequenceIDs() {
			sr, ok := seqResults[sid].(map[string]any)
			if !ok {
				continue
			}
			matched := stringSet(sr["matchedEvents"])
			for _, eid := range m.Sequences[sid].EventIDs() {
				if matched[eid] {
					ev := m.Sequences[sid].Events[eid]
					machineMatched = append(machineMatched, match{sid, ev})
					if len(ev.NextIDs) == 0 {
						finalMatched = true
					}
				}
			}
		}
		atRest := !finalMatched
		for _, a := range t.current[name] {
			if sq, ok := m.Sequences[a.sequence]; ok {
				if ev, ok := sq.Events[a.event]; ok && !ev.Initial {
					atRest = false
				}
			}
		}
		curIn, curOut := cellsIn(rec.isre, inRegion), cellsIn(rec.osre, outRegion)
		rest, ok := t.rest[name]
		if !ok {
			rest = settledPair{-1, map[int]float64{}, map[int]float64{}}
		}
		var fl *openKline
		fi, fresh := -1, false
		for i, kl := range t.open {
			if kl.kind == "flow" && kl.machine == name && stillOpen[i] {
				fl, fi = kl, i
			}
		}
		flowOpen := func(reason string) {
			kl := t.newOpen(name, m, "", reason, "", k, v.commit)
			kl.kind, kl.rank = "flow", 0
			kl.rest, kl.restIn, kl.restOut = rest.step, rest.in, rest.out
			opened = append(opened, kl)
			fl, fi, fresh = kl, len(opened)-1, true
		}
		if fl == nil {
			for _, c := range carries {
				if c.kind == "flow" && c.machine == name {
					flowOpen("continuation")
					fl.continues = c.continues
					break
				}
			}
		}
		if fl == nil && t.controls.flowCapture &&
			(deviation(curIn, rest.in) != 0 || deviation(curOut, rest.out) != 0 || !atRest) {
			flowOpen("departure")
		}
		if fl == nil {
			continue
		}
		for _, mm := range machineMatched {
			outs := []any{}
			for _, o := range mm.ev.Outputs {
				outs = append(outs, nonNilFloats(o.Vector))
			}
			fl.path = append(fl.path, pathEntry{mm.ev.ID, k, len(mm.ev.Outputs) > 0 && len(mm.ev.NextIDs) > 0, outs, mm.sequence})
		}
		quiet := false
		if prev := t.recordFor(k - 1); atRest && prev != nil {
			quiet = deviation(cellsIn(prev.isre, inRegion), curIn) == 0 && deviation(cellsIn(prev.osre, outRegion), curOut) == 0
		}
		if quiet {
			fl.quiet++
		} else {
			fl.quiet = 0
		}
		tc := &touch{openIndex: fi, isNew: fresh, isFlow: true, machine: name, openStep: fl.open.step, carry: -1}
		if fl.quiet >= fl.quietSteps {
			tc.closeOutcome = "quiescent"
			t.rest[name] = settledPair{k, curIn, curOut} // the machine settled here (reading 15)
		} else if k-fl.open.step+1 >= fl.maxSpan {
			tc.closeOutcome = "windowed"
			tc.carry = len(nextCarries)
			nextCarries = append(nextCarries, &klineCarry{name, "", "continuation", "", map[string]bool{}, "flow"})
		}
		if !fresh && tc.closeOutcome != "" {
			stillOpen[fi] = false
		}
		touches = append(touches, tc)
	}

	t.ring = append(t.ring, rec)
	now := rec
	ref := func(tc *touch) *openKline {
		if tc.isNew {
			return opened[tc.openIndex]
		}
		return t.open[tc.openIndex]
	}

	// 5. Interest: step k on every K-line whose span covers it.
	for _, tc := range touches {
		if tc.sustainEndOf != "" {
			continue
		}
		kl := ref(tc)
		kl.histIsre[deviation(cellsIn(now.isre, kl.input), kl.restIn)]++
		kl.histOsre[deviation(cellsIn(now.osre, kl.output), kl.restOut)]++
	}

	// ── Ticks, in record order ──
	sort.SliceStable(touches, func(i, j int) bool {
		a, b := touches[i], touches[j]
		if a.machine != b.machine {
			return a.machine < b.machine
		}
		if a.isFlow != b.isFlow { // a machine's flow K-line comes after its episodes (reading 20)
			return !a.isFlow
		}
		if a.sequence != b.sequence {
			return a.sequence < b.sequence
		}
		if a.openStep != b.openStep {
			return a.openStep < b.openStep
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		return a.activator < b.activator
	})
	var lines []map[string]any
	for ti, tc := range touches {
		if tc.sustainEndOf != "" {
			l, err := t.tick()
			if err != nil {
				return err
			}
			lines = append(lines, map[string]any{"format": "re-kline-event/1", "kline": tc.sustainEndOf,
				"event": "sustain-end", "through": tc.sustainThrough, "at": t.stamp(l, k, v.commit).json()})
			t.delta.sustainEnded = append(t.delta.sustainEnded, tc.sustainEndOf)
			continue
		}
		kl := ref(tc)
		if tc.isFlow {
			// A flow K-line: its machine's episodes that opened on this step,
			// ticked already (readings 19 and 20). It never splices.
			if tc.isNew {
				l, err := t.tick()
				if err != nil {
					return err
				}
				kl.open.lamport = l
				kl.id = fmt.Sprintf("%s:%d", t.instance, l)
			}
			for _, e := range touches[:ti] {
				if !e.isFlow && e.isNew && e.sustainEndOf == "" && e.machine == tc.machine && e.openStep == k {
					kl.episodes = append(kl.episodes, ref(e).id)
				}
			}
		} else if tc.isNew {
			l, err := t.tick()
			if err != nil {
				return err
			}
			kl.open.lamport = l
			kl.id = fmt.Sprintf("%s:%d", t.instance, l)
		}
		if !tc.isFlow {
			kl.spliced = append(kl.spliced, t.findSplices(byName[kl.machine], kl, tc.startHeld, k, now)...)
		}
		if tc.isNew {
			t.delta.opened = append(t.delta.opened, openedJSON(kl, k))
		}
		for i := 0; i < tc.milestones; i++ {
			if _, err := t.tick(); err != nil {
				return err
			}
		}
		// The pair of this step, projected onto the focal machine (shutdown record).
		contribs := []any{}
		for _, op := range now.ops {
			if op.machine == kl.machine {
				contribs = append(contribs, opJSON(op))
			}
		}
		kl.focalPairs = append(kl.focalPairs, map[string]any{"stepNumber": k,
			"isre": entryJSON(now.isre, []kRegion{kl.input}), "osre": entryJSON(now.osre, []kRegion{kl.output}),
			"contributions": contribs})
		if tc.closeOutcome != "" {
			l, err := t.tick()
			if err != nil {
				return err
			}
			closeAt := t.stamp(l, k, v.commit)
			if tc.closeOutcome == "completed" {
				for _, s := range t.sustain {
					if s.id == "" && s.machine == kl.machine && s.sequence == kl.sequence {
						s.id = kl.id
						break
					}
				}
			}
			t.closed[kl.id] = closedKline{kl.open.step, k}
			// Refused by a K-line that opened on this step: name it by its id,
			// assigned already, since the claimer comes first in record order.
			subsumedBy := tc.subsumedBy
			if strings.HasPrefix(subsumedBy, "#new:") {
				for _, o := range opened {
					if o.claim == subsumedBy {
						subsumedBy = o.id
						break
					}
				}
			}
			lines = append(lines, t.buildRecord(kl, tc.closeOutcome, nil, closeAt, tc.difference, subsumedBy, tc.sustainThrough, true))
			splices, err := t.spliceRecords(kl, tc.closeOutcome, closeAt)
			if err != nil {
				return err
			}
			lines = append(lines, splices...)
			var sub any
			if subsumedBy != "" {
				sub = subsumedBy
			}
			var diff any
			if tc.difference != nil {
				diff = tc.difference
			}
			t.delta.closed = append(t.delta.closed, map[string]any{"id": kl.id, "outcome": tc.closeOutcome, "reason": nil,
				"close": map[string]any{"step": k}, "difference": diff, "subsumedBy": sub})
			if tc.carry >= 0 {
				nextCarries[tc.carry].continues = kl.id
			}
		}
	}
	// What asserted this step: contributor and feed searches at later steps read it.
	for _, tc := range touches {
		if tc.sustainEndOf != "" {
			continue
		}
		kl := ref(tc)
		if tc.milestones > 0 || tc.closeOutcome == "completed" {
			now.asserted[[2]string{kl.machine, kl.sequence}] = kl.id
		}
	}
	for _, s := range t.sustain {
		if s.through == k && s.id != "" {
			now.asserted[[2]string{s.machine, s.sequence}] = s.id
		}
	}
	for key, id := range now.asserted {
		t.delta.asserted[key] = id
	}
	// What each K-line that asserted at this step was then: a splice from it at
	// the next step takes its open and its path through this step (it may have
	// closed here, or be sustaining after an earlier completion).
	nextAsserters := map[string]asserter{}
	for _, id := range now.asserted {
		if _, ok := nextAsserters[id]; ok {
			continue
		}
		found := false
		for _, tc := range touches {
			if tc.sustainEndOf != "" {
				continue
			}
			if kl := ref(tc); kl.id == id {
				nextAsserters[id] = asserter{kl.open, append([]pathEntry{}, kl.path...)}
				found = true
				break
			}
		}
		if a, ok := t.asserters[id]; !found && ok {
			nextAsserters[id] = a
		}
	}
	t.asserters = nextAsserters

	// Keep what is still open.
	var keep []*openKline
	for i, kl := range t.open {
		if stillOpen[i] {
			keep = append(keep, kl)
		}
	}
	for _, tc := range touches {
		if tc.isNew && tc.sustainEndOf == "" && tc.closeOutcome == "" {
			keep = append(keep, opened[tc.openIndex])
		}
	}
	t.open = keep
	t.carries = nextCarries

	t.lastStep = k
	t.lastCommit = v.commit
	if err := t.persistStep(lines); err != nil {
		return err
	}
	t.trimRing()
	return nil
}

func nonNilFloats(f []float64) []any {
	out := make([]any, len(f))
	for i, x := range f {
		out[i] = x
	}
	return out
}

func opJSON(op klineOp) map[string]any {
	return map[string]any{"machine": op.machine,
		"region": map[string]any{"offset": op.region.offset, "length": op.region.length},
		"values": nonNilFloats(op.values)}
}

func (t *klineTracker) buildRecord(k *openKline, outcome string, reason any, closeAt stamp, difference any,
	subsumedBy string, sustainThrough int, ringAvailable bool) map[string]any {
	scope := []string{k.machine}
	contributors := []any{}
	truncated := false
	pairs := k.focalPairs
	activeBefore := k.focalActiveBefore
	if activeBefore == nil {
		activeBefore = []any{}
	}
	heldBefore := k.focalHeldBefore
	if heldBefore == nil {
		heldBefore = []any{}
	}
	activeAfter := []any{}
	shared := []any{}

	if ringAvailable {
		// Contributors through the recorded OSRE(m), hop by hop.
		type frontierItem struct {
			machine  string
			from, to int
		}
		type found struct {
			hops     int
			machine  string
			openStep int
			id       string
		}
		frontier := []frontierItem{{k.machine, k.open.step, closeAt.step}}
		seen := map[string]bool{k.id: true}
		var all []found
		for hop := 1; len(frontier) > 0; hop++ {
			var next []frontierItem
			for _, f := range frontier {
				any := t.recordFor(f.to)
				r := kRegion{}
				if f.machine == k.machine {
					r = k.input
				} else if any != nil {
					if rg, ok := any.regions[f.machine]; ok {
						r = rg.input
					}
				}
				for s := f.from; s <= f.to; s++ {
					prev := t.recordFor(s - 1)
					if prev == nil {
						if s > 0 {
							truncated = true // the ring no longer holds it
						}
						continue
					}
					for _, op := range prev.ops {
						if op.machine == f.machine || !overlaps(op.region, r) {
							continue
						}
						for _, sq := range op.sequenceIDs {
							a, ok := prev.asserted[[2]string{op.machine, sq}]
							if !ok || seen[a] {
								continue
							}
							if hop > t.controls.feedbackHops {
								truncated = true
								continue
							}
							seen[a] = true
							from, to := s-1, s-1
							if c, ok := t.closed[a]; ok {
								from, to = c.openStep, c.closeStep
							}
							all = append(all, found{hop, op.machine, from, a})
							next = append(next, frontierItem{op.machine, from, to})
						}
					}
				}
			}
			frontier = next
		}
		sort.Slice(all, func(i, j int) bool {
			a, b := all[i], all[j]
			if a.hops != b.hops {
				return a.hops < b.hops
			}
			if a.machine != b.machine {
				return a.machine < b.machine
			}
			if a.openStep != b.openStep {
				return a.openStep < b.openStep
			}
			return a.id < b.id
		})
		for _, f := range all {
			contributors = append(contributors, map[string]any{"kline": f.id, "machine": f.machine, "hops": f.hops})
			scope = append(scope, f.machine)
		}
		sort.Strings(scope)
		scope = dedupSorted(scope)

		// Regions of the scope, as they stood at close.
		var inputs, outputs []kRegion
		inScope := map[string]bool{}
		for _, s := range scope {
			inScope[s] = true
		}
		if last := t.recordFor(closeAt.step); last != nil {
			for _, name := range scope {
				rg, ok := last.regions[name]
				if !ok {
					continue
				}
				inputs = append(inputs, rg.input)
				if rg.output != nil {
					outputs = append(outputs, *rg.output)
				}
			}
			// Output cells shared with a machine outside the scope.
			cells := map[int]bool{}
			for _, o := range outputs {
				for name, rg := range last.regions {
					if inScope[name] || rg.output == nil {
						continue
					}
					x := *rg.output
					for c := max(o.offset, x.offset); c < min(o.offset+o.length, x.offset+x.length); c++ {
						cells[c] = true
					}
				}
			}
			list := make([]int, 0, len(cells))
			for c := range cells {
				list = append(list, c)
			}
			sort.Ints(list)
			for _, c := range list {
				shared = append(shared, c)
			}
		}
		var ps []any
		for s := k.open.step; s <= closeAt.step; s++ {
			r := t.recordFor(s)
			if r == nil {
				continue
			}
			var ops []klineOp
			for _, op := range r.ops {
				if inScope[op.machine] {
					ops = append(ops, op)
				}
			}
			sort.SliceStable(ops, func(i, j int) bool {
				if ops[i].region.offset != ops[j].region.offset {
					return ops[i].region.offset < ops[j].region.offset
				}
				return ops[i].machine < ops[j].machine
			})
			contribs := []any{}
			for _, op := range ops {
				contribs = append(contribs, opJSON(op))
			}
			ps = append(ps, map[string]any{"stepNumber": s, "isre": entryJSON(r.isre, inputs),
				"osre": entryJSON(r.osre, outputs), "contributions": contribs})
		}
		if len(ps) > 0 {
			pairs = ps
		}
		var before, after []activeEntry
		for _, name := range scope {
			before = append(before, t.activeAt(name, k.open.step-1)...)
			after = append(after, t.activeAt(name, closeAt.step)...)
		}
		activeBefore = activesJSON(before)
		activeAfter = activesJSON(after)
		heldScope := map[string]bool{}
		for _, name := range scope {
			heldScope[name] = true
		}
		heldBefore = t.heldAt(heldScope, k.open.step-1)
	} else {
		truncated = true // the ring did not survive: scope is the focal machine alone
	}
	if pairs == nil {
		pairs = []any{}
	}
	completed := outcome == "completed"
	through := closeAt.step
	if completed {
		through = sustainThrough
	}
	var subsumed any
	if subsumedBy != "" {
		subsumed = subsumedBy
	}
	scopeJSON := make([]any, len(scope))
	for i, s := range scope {
		scopeJSON[i] = s
	}
	openJ := k.open.json()
	reasonOf := k.reason
	if reasonOf == "" {
		reasonOf = "departure"
	}
	openJ["reason"] = reasonOf
	var continues any
	if k.continues != "" {
		continues = k.continues
	}
	var rest any
	if k.rest >= 0 {
		rest = k.rest
	}
	maxSpan := k.maxSpan
	if maxSpan == 0 {
		maxSpan = klineMaxSpanDefault // a re-kline-open/1 checkpoint's K-line
	}
	kind := k.kind
	if kind == "" {
		kind = "episode"
	}
	var focalSequence, quietSteps any = k.sequence, nil
	if kind == "flow" {
		focalSequence, quietSteps = nil, k.quietSteps
	}
	rec := map[string]any{
		"format":            "re-kline/4",
		"id":                k.id,
		"corpus":            map[string]any{"algorithm": "sha256/resident-declared-v1", "fingerprint": t.fingerprint},
		"focal":             map[string]any{"machine": k.machine, "sequence": focalSequence},
		"outcome":           outcome,
		"reason":            reason,
		"open":              openJ,
		"kind":              kind,
		"continues":         continues,
		"episodes":          stringsAny(k.episodes),
		"interest":          map[string]any{"rest": rest, "isre": histJSON(k.histIsre), "osre": histJSON(k.histOsre)},
		"window":            map[string]any{"maxSpan": maxSpan, "quietSteps": quietSteps},
		"close":             closeAt.json(),
		"path":              pathJSON(k.path),
		"difference":        difference,
		"subsumedBy":        subsumed,
		"sustain":           map[string]any{"through": through, "ended": !completed},
		"scope":             scopeJSON,
		"contributors":      contributors,
		"feedbackTruncated": truncated,
		"sharedCells":       shared,
		"activeBefore":      activeBefore,
		"heldBefore":        heldBefore,
		"activeAfter":       activeAfter,
		"pairs":             pairs,
		"outputs":           map[string]any{"outputVector": nil, "mergedOutputVector": nil},
	}
	foldRuns(rec)
	return rec
}

func histJSON(h map[int]int) []any {
	keys := make([]int, 0, len(h))
	for d := range h {
		keys = append(keys, d)
	}
	sort.Ints(keys)
	out := []any{}
	for _, d := range keys {
		out = append(out, []any{d, h[d]})
	}
	return out
}

// foldRuns is reading 7: the record's path and pairs with each run folded into
// its first step, `repeat` counting the further identical steps.
func foldRuns(record map[string]any) {
	without := func(v any, keys ...string) map[string]any {
		m, _ := v.(map[string]any)
		out := map[string]any{}
		for k, x := range m {
			out[k] = x
		}
		for _, k := range keys {
			delete(out, k)
		}
		return out
	}
	groups := map[int][]map[string]any{}
	var steps []int
	path, _ := record["path"].([]any)
	for _, e := range path {
		x := without(e, "repeat")
		st := int(num(x["step"]))
		if _, ok := groups[st]; !ok {
			steps = append(steps, st)
		}
		groups[st] = append(groups[st], x)
	}
	sort.Ints(steps)
	groupKey := func(st int) string {
		g := []any{}
		for _, x := range groups[st] {
			g = append(g, without(x, "step"))
		}
		return jcs(g)
	}
	pairKey := func(p any) string {
		q := without(p, "stepNumber", "repeat")
		for _, side := range []string{"isre", "osre"} {
			if _, ok := q[side].(map[string]any); ok {
				q[side] = without(q[side], "stepNumber")
			}
		}
		return jcs(q)
	}
	var pairsOut []any
	repeatOf := map[int]int{}
	folded := map[int]bool{}
	runStart, prevStep, prevKey, prevEmpty := -1, -2, "", true
	pairs, _ := record["pairs"].([]any)
	for _, p := range pairs {
		st := int(num(without(p)["stepNumber"]))
		_, has := groups[st]
		empty := !has
		key := groupKey(st) + "|" + pairKey(p)
		if runStart >= 0 && st == prevStep+1 && key == prevKey && empty == prevEmpty {
			repeatOf[runStart]++
			folded[st] = true
			pairsOut[len(pairsOut)-1].(map[string]any)["repeat"] = repeatOf[runStart]
		} else {
			runStart = st
			repeatOf[st] = 0
			q := without(p)
			q["repeat"] = 0
			pairsOut = append(pairsOut, q)
		}
		prevStep, prevKey, prevEmpty = st, key, empty
	}
	pathOut := []any{}
	for _, st := range steps {
		if folded[st] {
			continue
		}
		for _, x := range groups[st] {
			y := without(x)
			y["repeat"] = repeatOf[st]
			pathOut = append(pathOut, y)
		}
	}
	if pairsOut == nil {
		pairsOut = []any{}
	}
	record["pairs"] = pairsOut
	record["path"] = pathOut
}

func dedupSorted(s []string) []string {
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

func (t *klineTracker) sustainEnd(s *sustainKline) (map[string]any, error) {
	l, err := t.tick()
	if err != nil {
		return nil, err
	}
	return map[string]any{"format": "re-kline-event/1", "kline": s.id, "event": "sustain-end", "through": s.through,
		"at": t.stamp(l, max(t.lastStep, 0), t.lastCommit).json()}, nil
}

// onReset closes every open K-line interrupted ("reset") at the last
// committed step, and ends every sustain there.
func (t *klineTracker) onReset() error {
	if !t.controls.capture {
		return nil
	}
	var lines []map[string]any
	order := append([]*openKline{}, t.open...)
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.machine != b.machine {
			return a.machine < b.machine
		}
		if a.sequence != b.sequence {
			return a.sequence < b.sequence
		}
		return a.open.step < b.open.step
	})
	for _, kl := range order {
		l, err := t.tick()
		if err != nil {
			return err
		}
		closeAt := t.stamp(l, max(t.lastStep, 0), t.lastCommit)
		t.closed[kl.id] = closedKline{kl.open.step, closeAt.step}
		lines = append(lines, t.buildRecord(kl, "interrupted", "reset", closeAt, nil, "", closeAt.step, true))
		splices, err := t.spliceRecords(kl, "interrupted", closeAt)
		if err != nil {
			return err
		}
		lines = append(lines, splices...)
	}
	sustains := append([]*sustainKline{}, t.sustain...)
	sort.SliceStable(sustains, func(i, j int) bool {
		a, b := sustains[i], sustains[j]
		if a.machine != b.machine {
			return a.machine < b.machine
		}
		if a.sequence != b.sequence {
			return a.sequence < b.sequence
		}
		return a.id < b.id
	})
	for _, s := range sustains {
		line, err := t.sustainEnd(s)
		if err != nil {
			return err
		}
		lines = append(lines, line)
	}
	t.open, t.sustain = nil, nil
	t.carries = nil
	t.asserters = map[string]asserter{}
	t.rest = map[string]settledPair{} // every machine's rest is the zero pair again (reading 15)
	if err := t.persistStep(lines); err != nil {
		return err
	}
	t.ring = nil
	t.baseline = map[string][]activeEntry{}
	t.baselineHeld = nil
	t.current = map[string][]activeEntry{}
	t.baselineSet = false
	t.lastStep = -1
	return nil
}

// onMachineRemoved closes the machine's open K-lines interrupted
// ("machine-removed") and ends its sustains.
func (t *klineTracker) onMachineRemoved(name string) error {
	if !t.controls.capture {
		return nil
	}
	var lines []map[string]any
	var keep, gone []*openKline
	for _, kl := range t.open {
		if kl.machine == name {
			gone = append(gone, kl)
		} else {
			keep = append(keep, kl)
		}
	}
	sort.SliceStable(gone, func(i, j int) bool {
		if gone[i].sequence != gone[j].sequence {
			return gone[i].sequence < gone[j].sequence
		}
		return gone[i].open.step < gone[j].open.step
	})
	for _, kl := range gone {
		l, err := t.tick()
		if err != nil {
			return err
		}
		closeAt := t.stamp(l, max(t.lastStep, 0), t.lastCommit)
		t.closed[kl.id] = closedKline{kl.open.step, closeAt.step}
		lines = append(lines, t.buildRecord(kl, "interrupted", "machine-removed", closeAt, nil, "", closeAt.step, true))
		splices, err := t.spliceRecords(kl, "interrupted", closeAt)
		if err != nil {
			return err
		}
		lines = append(lines, splices...)
	}
	t.open = keep
	var sk []*sustainKline
	for _, s := range t.sustain {
		if s.machine != name {
			sk = append(sk, s)
			continue
		}
		line, err := t.sustainEnd(s)
		if err != nil {
			return err
		}
		lines = append(lines, line)
	}
	t.sustain = sk
	delete(t.rest, name)
	delete(t.current, name)
	return t.persistStep(lines)
}

// onMachineRedeployed: a re-deployment swapped in at the boundary after the
// last committed step (SURFACE_SPEC "Re-deployment", #972). The open K-lines
// of the changed sequences (changed or removed) close interrupted
// ("machine-redeployed") and their sustains end. A removed sequence's active
// events leave the active list; a changed one's stay, so an entry opens on
// them at the next step. Unchanged sequences' K-lines continue.
func (t *klineTracker) onMachineRedeployed(name string, changed, removed map[string]bool) error {
	if !t.controls.capture || len(changed) == 0 {
		return nil
	}
	hit := func(m, s string) bool { return m == name && changed[s] }
	var lines []map[string]any
	var keep, gone []*openKline
	for _, kl := range t.open {
		if hit(kl.machine, kl.sequence) {
			gone = append(gone, kl)
		} else {
			keep = append(keep, kl)
		}
	}
	sort.SliceStable(gone, func(i, j int) bool {
		if gone[i].sequence != gone[j].sequence {
			return gone[i].sequence < gone[j].sequence
		}
		return gone[i].open.step < gone[j].open.step
	})
	for _, kl := range gone {
		l, err := t.tick()
		if err != nil {
			return err
		}
		closeAt := t.stamp(l, max(t.lastStep, 0), t.lastCommit)
		t.closed[kl.id] = closedKline{kl.open.step, closeAt.step}
		lines = append(lines, t.buildRecord(kl, "interrupted", "machine-redeployed", closeAt, nil, "", closeAt.step, true))
		splices, err := t.spliceRecords(kl, "interrupted", closeAt)
		if err != nil {
			return err
		}
		lines = append(lines, splices...)
	}
	t.open = keep
	var sk []*sustainKline
	for _, s := range t.sustain {
		if !hit(s.machine, s.sequence) {
			sk = append(sk, s)
			continue
		}
		line, err := t.sustainEnd(s)
		if err != nil {
			return err
		}
		lines = append(lines, line)
	}
	t.sustain = sk
	var carries []*klineCarry
	for _, c := range t.carries {
		if !hit(c.machine, c.sequence) {
			carries = append(carries, c)
		}
	}
	t.carries = carries
	if list, ok := t.current[name]; ok {
		var kept []activeEntry
		for _, a := range list {
			if !removed[a.sequence] {
				kept = append(kept, a)
			}
		}
		t.current[name] = kept
	}
	return t.persistStep(lines)
}

func (t *klineTracker) checkpointJSON() map[string]any {
	open := []any{}
	for _, kl := range t.open {
		held := []any{}
		for _, e := range kl.heldIDs() {
			held = append(held, e)
		}
		before := kl.focalActiveBefore
		if before == nil {
			before = []any{}
		}
		heldBefore := kl.focalHeldBefore
		if heldBefore == nil {
			heldBefore = []any{}
		}
		pairs := kl.focalPairs
		if pairs == nil {
			pairs = []any{}
		}
		open = append(open, map[string]any{
			"id": kl.id, "machine": kl.machine, "sequence": kl.sequence, "activator": kl.activator,
			"open": kl.open.json(), "held": held, "path": pathJSON(kl.path), "refusedBy": kl.refusedBy,
			"focalPairs": pairs, "focalActiveBefore": before, "focalHeldBefore": heldBefore, "focalActiveAfter": activesJSON(t.current[kl.machine]),
			"input":  map[string]any{"offset": kl.input.offset, "length": kl.input.length},
			"output": map[string]any{"offset": kl.output.offset, "length": kl.output.length},
			"reason": kl.reason, "rank": kl.rank, "continues": kl.continues,
			"splices": splicesAny(kl.spliced), "maxSpan": kl.maxSpan, "rest": kl.rest,
			"restIn": cellsJSON(kl.restIn), "restOut": cellsJSON(kl.restOut),
			"histIsre": histJSON(kl.histIsre), "histOsre": histJSON(kl.histOsre),
			"kind": kindOf(kl), "quietSteps": kl.quietSteps, "quiet": kl.quiet, "episodes": stringsAny(kl.episodes),
		})
	}
	sustains := []any{}
	for _, s := range t.sustain {
		sustains = append(sustains, map[string]any{"id": s.id, "machine": s.machine, "sequence": s.sequence,
			"event": s.event, "through": s.through})
	}
	return map[string]any{"format": "re-kline-open/2", "step": t.lastStep, "commit": t.lastCommit,
		"fingerprint": t.fingerprint, "open": open, "sustain": sustains}
}

func kindOf(kl *openKline) string {
	if kl.kind == "" {
		return "episode"
	}
	return kl.kind
}

func splicesAny(s []map[string]any) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func stringsAny(s []string) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func cellsJSON(m map[int]float64) []any {
	keys := make([]int, 0, len(m))
	for i := range m {
		keys = append(keys, i)
	}
	sort.Ints(keys)
	out := []any{}
	for _, i := range keys {
		out = append(out, []any{i, m[i]})
	}
	return out
}

func (t *klineTracker) persistStep(lines []map[string]any) error {
	if err := t.store.append(lines, t.fingerprint, t.lastCommit); err != nil {
		return err
	}
	if err := t.store.checkpoint(t.checkpointJSON()); err != nil {
		return err
	}
	return t.store.enforceBudget(t.controls)
}

// recover closes every K-line in the checkpoint interrupted ("shutdown") at
// its step, and ends every sustain there.
func (t *klineTracker) recover() error {
	cp := t.store.readCheckpoint()
	if cp == nil {
		return nil
	}
	step := int(num(cp["step"]))
	commit := uint64(num(cp["commit"]))
	t.fingerprint, _ = cp["fingerprint"].(string)
	t.lastStep, t.lastCommit = step, commit
	var lines []map[string]any
	list, _ := cp["open"].([]any)
	for _, raw := range list {
		o, _ := raw.(map[string]any)
		str := func(k string) string { s, _ := o[k].(string); return s }
		kl := &openKline{id: str("id"), machine: str("machine"), sequence: str("sequence"), activator: str("activator"),
			open: stampFrom(o["open"]), held: map[string]bool{}}
		path, _ := o["path"].([]any)
		for _, p := range path {
			pm, _ := p.(map[string]any)
			ev, _ := pm["event"].(string)
			ms, _ := pm["milestone"].(bool)
			outs, _ := pm["outputs"].([]any)
			sq, _ := pm["sequence"].(string)
			kl.path = append(kl.path, pathEntry{ev, int(num(pm["step"])), ms, outs, sq})
		}
		kl.focalPairs, _ = o["focalPairs"].([]any)
		kl.focalActiveBefore, _ = o["focalActiveBefore"].([]any)
		kl.focalHeldBefore, _ = o["focalHeldBefore"].([]any) // none before re-kline/4 (#1134)
		// re-kline/2's window state; a re-kline-open/1 checkpoint has none.
		kl.reason, kl.continues = str("reason"), str("continues")
		if sps, ok := o["splices"].([]any); ok {
			for _, x := range sps {
				if sp, ok := x.(map[string]any); ok {
					kl.spliced = append(kl.spliced, sp)
				}
			}
		}
		kl.maxSpan, kl.rest = int(num(o["maxSpan"])), -1
		kl.kind, kl.quietSteps = str("kind"), int(num(o["quietSteps"]))
		if eps, ok := o["episodes"].([]any); ok {
			for _, e := range eps {
				if s, ok := e.(string); ok {
					kl.episodes = append(kl.episodes, s)
				}
			}
		}
		if r, ok := o["rest"]; ok {
			kl.rest = int(num(r))
		}
		kl.histIsre, kl.histOsre = map[int]int{}, map[int]int{}
		for _, pair := range []struct {
			key string
			h   map[int]int
		}{{"histIsre", kl.histIsre}, {"histOsre", kl.histOsre}} {
			list, _ := o[pair.key].([]any)
			for _, x := range list {
				if a, ok := x.([]any); ok && len(a) == 2 {
					pair.h[int(num(a[0]))] = int(num(a[1]))
				}
			}
		}
		l, err := t.tick()
		if err != nil {
			return err
		}
		closeAt := t.stamp(l, step, commit)
		rec := t.buildRecord(kl, "interrupted", "shutdown", closeAt, nil, "", step, false)
		rec["activeAfter"] = o["focalActiveAfter"]
		lines = append(lines, rec)
		splices, err := t.spliceRecords(kl, "interrupted", closeAt)
		if err != nil {
			return err
		}
		lines = append(lines, splices...)
	}
	sustains, _ := cp["sustain"].([]any)
	for _, raw := range sustains {
		s, _ := raw.(map[string]any)
		id, _ := s["id"].(string)
		if id == "" {
			continue
		}
		l, err := t.tick()
		if err != nil {
			return err
		}
		lines = append(lines, map[string]any{"format": "re-kline-event/1", "kline": id, "event": "sustain-end",
			"through": s["through"], "at": t.stamp(l, step, commit).json()})
	}
	t.open, t.sustain = nil, nil
	if err := t.persistStep(lines); err != nil {
		return err
	}
	t.lastStep = -1 // the engine's step count starts over
	return nil
}

// startCapture: capture starts afresh, first closing what the checkpoint
// holds, as at boot.
func (t *klineTracker) startCapture() error {
	t.clear()
	t.controls.capture = true
	return t.recover()
}

func (t *klineTracker) trimRing() {
	keepFrom := t.lastStep - max(1, t.ringDepth())
	for _, kl := range t.open {
		keepFrom = min(keepFrom, kl.open.step-1)
	}
	for len(t.ring) > 0 && t.ring[0].step < keepFrom {
		for name, list := range t.ring[0].changed {
			t.baseline[name] = list
		}
		t.baselineHeld = t.ring[0].held
		t.ring = t.ring[1:]
	}
	// Closed K-lines are needed while their span is in the ring.
	for id, c := range t.closed {
		if c.closeStep < keepFrom-1 {
			delete(t.closed, id)
		}
	}
}

// ── Routes' bodies ──────────────────────────────────────────────────────────

func (t *klineTracker) openJSON() map[string]any {
	list := append([]*openKline{}, t.open...)
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.machine != b.machine {
			return a.machine < b.machine
		}
		if a.sequence != b.sequence {
			return a.sequence < b.sequence
		}
		return a.open.step < b.open.step
	})
	out := []any{}
	for _, kl := range list {
		held := []any{}
		for _, e := range kl.heldIDs() {
			held = append(held, e)
		}
		var seq any = kl.sequence
		if kl.kind == "flow" {
			seq = nil
		}
		out = append(out, map[string]any{"id": kl.id, "kind": kindOf(kl), "focal": map[string]any{"machine": kl.machine, "sequence": seq},
			"open": kl.open.json(), "path": pathJSON(kl.path), "held": held})
	}
	return map[string]any{"commit": t.lastCommit, "open": out}
}

func (t *klineTracker) list(outcome, machineName, sequence *string, since uint64, limit int) map[string]any {
	return t.listFiltered(klineFilter{outcome: outcome, machine: machineName, sequence: sequence}, since, limit)
}

// klineFilter is GET /api/klines' filters (re-kline/2 adds kind and openReason).
type klineFilter struct {
	outcome, machine, sequence, kind, openReason *string
}

func (t *klineTracker) listFiltered(f klineFilter, since uint64, limit int) map[string]any {
	_ = t.store.ensureLoaded() // a failed load is reported in the warnings
	if limit <= 0 {
		limit = 100
	}
	limit = min(max(limit, 1), 1000)
	is := func(want *string, got string) bool { return want == nil || *want == got }
	var sel []klineMeta
	for _, m := range t.store.metas {
		if m.closeCommit < since || !is(f.outcome, m.outcome) || !is(f.machine, m.machine) || !is(f.sequence, m.sequence) ||
			!is(f.kind, m.kind) || !is(f.openReason, m.openReason) {
			continue
		}
		sel = append(sel, m)
	}
	// A page holds whole commits: it stops before the commit that would cross
	// limit, unless that commit is the page's first.
	out := []any{}
	var next any
	for i := 0; i < len(sel); {
		j := i
		for j < len(sel) && sel[j].closeCommit == sel[i].closeCommit {
			j++
		}
		if len(out) > 0 && len(out)+(j-i) > limit {
			next = sel[i].closeCommit
			break
		}
		for _, m := range sel[i:j] {
			out = append(out, t.store.recordAt(m))
		}
		i = j
		if len(out) >= limit && i < len(sel) {
			next = sel[i].closeCommit
			break
		}
	}
	return map[string]any{"klines": out, "next": next}
}

// exportBundle is a re-kline-bundle/2 (or /1 for stored /1 records): JSON Lines, header first. It marks the
// segments it covered as exported.
func (t *klineTracker) exportBundle(outcomes map[string]bool, since uint64, machines map[string]bool) (string, error) {
	if err := t.store.ensureLoaded(); err != nil {
		return "", err
	}
	var body strings.Builder
	count := 0
	segments := map[string]bool{}
	// One record format per bundle: an export that spans the format change
	// stops at it (reading 13), and the next carries on from there.
	format := ""
	for _, m := range t.store.metas {
		if m.closeCommit < since || (len(outcomes) > 0 && !outcomes[m.outcome]) || (len(machines) > 0 && !machines[m.machine]) {
			continue
		}
		if format == "" {
			format = m.format
		} else if m.format != format {
			break
		}
		body.WriteString(t.store.rawAt(m) + "\n")
		count++
		for _, e := range t.store.events[m.id] {
			body.WriteString(e.raw + "\n")
			count++
		}
		segments[m.segment] = true
	}
	controls := map[string]any{"klineCapture": t.controls.capture, "klineFeedbackHops": t.controls.feedbackHops,
		"klineStoreMaxBytes": t.controls.storeMaxBytes}
	bundle := "re-kline-bundle/1"
	if format != "re-kline/1" {
		bundle = "re-kline-bundle/4"
		switch format {
		case "re-kline/2":
			bundle = "re-kline-bundle/2"
		case "re-kline/3":
			bundle = "re-kline-bundle/3"
		}
		controls["klineMaxSpan"] = t.controls.maxSpan
		controls["klineFlowCapture"] = t.controls.flowCapture
		controls["klineQuietSteps"] = t.controls.quietSteps
	}
	header := map[string]any{
		"format":   bundle,
		"source":   map[string]any{"instance": t.instance},
		"corpus":   map[string]any{"algorithm": "sha256/resident-declared-v1", "fingerprint": t.fingerprint},
		"controls": controls,
		"count":    count,
		"sha256":   sha256Hex([]byte(body.String())),
	}
	if err := t.store.markExported(segments); err != nil {
		return "", err
	}
	return jcs(header) + "\n" + body.String(), nil
}
