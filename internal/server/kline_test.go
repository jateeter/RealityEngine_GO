package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const twoStep = `{"version": "1.0.0", "machine": {"name": "two-step",
  "perceptualMapping": {"input": {"offset": 0, "length": 1}, "output": {"offset": 1, "length": 1}},
  "sequences": [{"id": "sequence", "events": [
    {"id": "start", "isInitial": true, "elements": [{"value": 1, "comparatorType": "equals"}], "nextEventIds": ["finish"]},
    {"id": "finish", "elements": [{"value": 0, "comparatorType": "equals"}], "outputEvents": [{"id": "out", "vector": [1]}]}
  ]}]}}`

// K-lines (RealityEngine_CI#603, #17): off by default; with capture on, a
// departure on start and the final finish close one completed K-line with
// its path and sustain; an abandoned path names its first failed comparison;
// a reset closes what is open interrupted; an export is a bundle whose header
// hashes its record lines.
func TestKlinesAreCapturedAtTheirBoundaries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "TwoStep.json"), []byte(twoStep), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACHINES_DIR", dir)
	t.Setenv("SEMANTICS_MANIFEST", filepath.Join(dir, "no-manifest.json"))
	h := mustHandler(t, "RE")
	push := func(v string) { send(t, h, "POST", "/api/perceive", `{"vector": [`+v+`]}`) }

	// Uncaptured: a completed start-finish, then start again, so finish is
	// Active (passed by start) when capture turns on. A matched event keeps
	// nothing (RealityEngine_CI#1028), so only a path in flight leaves an event
	// Active for an entry K-line to open on.
	push("1")
	push("0")
	push("1")
	if _, body := send(t, h, "GET", "/api/klines", ""); len(body["klines"].([]any)) != 0 || body["next"] != nil {
		t.Fatalf("off: %v", body)
	}
	if code, _ := send(t, h, "PUT", "/api/engine/config/klineCapture", `{"value": true}`); code != 200 {
		t.Fatalf("capture on: %d", code)
	}
	push("1")
	if _, open := send(t, h, "GET", "/api/klines/open", ""); encodeJSON(open["open"].([]any)[0].(map[string]any)["held"]) != `["finish"]` {
		t.Fatalf("open: %v", open)
	}
	push("0")
	_, body := send(t, h, "GET", "/api/klines", "")
	klines := body["klines"].([]any)
	// Capture started with finish Active from the uncaptured drive and no
	// K-line holding it: an entry opens and is abandoned when start's value
	// fails it (SURFACE_SPEC "Windows", openings).
	if len(klines) != 2 {
		t.Fatalf("%v", body)
	}
	if e := klines[0].(map[string]any); e["open"].(map[string]any)["reason"] != "entry" || e["outcome"] != "abandoned" {
		t.Fatalf("entry: %v", e)
	}
	k := klines[1].(map[string]any)
	if k["outcome"] != "completed" || encodeJSON(k["focal"]) != `{"machine":"two-step","sequence":"sequence"}` {
		t.Fatalf("%v", k)
	}
	var path []string
	for _, p := range k["path"].([]any) {
		path = append(path, p.(map[string]any)["event"].(string))
	}
	if strings.Join(path, ",") != "start,finish" || encodeJSON(k["sustain"]) != `{"ended":false,"through":4}` {
		t.Fatalf("path %v sustain %v", path, k["sustain"])
	}
	id := k["id"].(string)
	if code, one := send(t, h, "GET", "/api/klines/"+id, ""); code != 200 || one["id"] != id {
		t.Fatalf("%d %v", code, one)
	}

	push("1")
	push("0.5")
	_, body = send(t, h, "GET", "/api/klines?outcome=abandoned&openReason=departure", "")
	d := body["klines"].([]any)[0].(map[string]any)["difference"].(map[string]any)
	if encodeJSON(d["expected"]) != `["finish"]` || d["comparator"] != "equals" || d["value"] != 0.5 {
		t.Fatalf("%v", d)
	}
	if _, one := send(t, h, "GET", "/api/klines/"+id, ""); one["sustain"].(map[string]any)["ended"] != true {
		t.Fatalf("sustain did not end: %v", one["sustain"])
	}

	push("1")
	send(t, h, "POST", "/api/engine/reset", `{}`)
	_, body = send(t, h, "GET", "/api/klines?outcome=interrupted", "")
	if body["klines"].([]any)[0].(map[string]any)["reason"] != "reset" {
		t.Fatalf("%v", body)
	}
	if _, stats := send(t, h, "GET", "/api/klines/stats", ""); encodeJSON(stats["byOutcome"]) != `{"abandoned":2,"completed":1,"interrupted":1}` ||
		encodeJSON(stats["byOpenReason"]) != `{"departure":3,"entry":1}` {
		t.Fatalf("%v", stats)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/klines/export", strings.NewReader("{}")))
	text := rec.Body.String()
	header, records, _ := strings.Cut(text, "\n")
	if !strings.Contains(header, `"format":"re-kline-bundle/4"`) || !strings.Contains(header, `"klineMaxSpan":256`) || !strings.Contains(header, `"sha256":"`+sha256Hex(records)+`"`) || !strings.HasSuffix(text, "\n") {
		t.Fatalf("bundle header %s", header)
	}
	if code, _ := send(t, h, "GET", "/api/klines?since=x", ""); code != 400 {
		t.Fatalf("since=x: %d", code)
	}
	if code, _ := send(t, h, "GET", "/api/klines/no-such", ""); code != 404 {
		t.Fatalf("no-such: %d", code)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func klEvent(id, values string, initial bool, next, out string) string {
	e := `{"id":"` + id + `","elements":[`
	for i, v := range strings.Split(values, ",") {
		if i > 0 {
			e += ","
		}
		if v == "-1" {
			e += `{"value":-1}` // a don't-care is bare: a threshold beside it is refused
		} else {
			e += `{"value":` + v + `,"threshold":0.5}`
		}
	}
	e += `],"isInitial":` + map[bool]string{true: "true", false: "false"}[initial]
	if next != "" {
		e += `,"nextEventIds":["` + strings.ReplaceAll(next, ",", `","`) + `"]`
	}
	if out != "" {
		e += `,"outputEvents":[{"id":"` + id + `-out","vector":[` + out + `]}]`
	}
	return e + "}"
}

func klMachine(name string, in, inLen, out, outLen int, events ...string) string {
	return fmt.Sprintf(`{"version":"1.0.0","machine":{"name":%q,"description":"kline test","arbiterRule":"PASSTHROUGH","matchAlgorithm":"gte",`+
		`"perceptualMapping":{"input":{"offset":%d,"length":%d},"output":{"offset":%d,"length":%d}},`+
		`"sequences":[{"id":"seq","name":"seq","events":[%s]}]}}`, name, in, inLen, out, outLen, strings.Join(events, ","))
}

// klRig is an RE handler with an empty corpus, the given machines POSTed and capture on.
func klRig(t *testing.T, machines ...string) http.Handler {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("MACHINES_DIR", dir)
	t.Setenv("SEMANTICS_MANIFEST", filepath.Join(dir, "no-manifest.json"))
	h := mustHandler(t, "RE")
	for _, m := range machines {
		if code, body := send(t, h, "POST", "/api/machines", m); code != 200 {
			t.Fatalf("POST %d %v", code, body)
		}
	}
	if code, _ := send(t, h, "PUT", "/api/engine/config/klineCapture", `{"value": true}`); code != 200 {
		t.Fatalf("capture on: %d", code)
	}
	return h
}

func klDrive(t *testing.T, h http.Handler, steps ...map[int]float64) {
	t.Helper()
	for _, cells := range steps {
		_, cfg := send(t, h, "GET", "/api/config", "")
		v := make([]float64, int(cfg["eventDimension"].(float64)))
		for i, x := range cells {
			v[i] = x
		}
		if code, body := send(t, h, "POST", "/api/perceive", `{"vector": `+encodeJSON(v)+`}`); code != 200 {
			t.Fatalf("perceive %d %v", code, body)
		}
	}
}

func klRecords(t *testing.T, h http.Handler) []map[string]any {
	_, body := send(t, h, "GET", "/api/klines?limit=1000", "")
	var out []map[string]any
	for _, k := range body["klines"].([]any) {
		out = append(out, k.(map[string]any))
	}
	return out
}

func klFind(recs []map[string]any, machine, key, value string, openStep float64) map[string]any {
	for _, r := range recs {
		open := r["open"].(map[string]any)
		got := r["outcome"]
		if key == "reason" {
			got = open["reason"]
		}
		if r["kind"] != "splice" && r["focal"].(map[string]any)["machine"] == machine && got == value && open["step"] == openStep {
			return r
		}
	}
	return nil
}

// klSplice is the splice from K-line from into K-line into (SURFACE_SPEC "Splices").
func klSplice(recs []map[string]any, from, into any) map[string]any {
	for _, r := range recs {
		if r["kind"] != "splice" {
			continue
		}
		sp := r["splice"].(map[string]any)
		if sp["from"].(map[string]any)["kline"] == from && sp["into"].(map[string]any)["kline"] == into {
			return r
		}
	}
	return nil
}

func klWord(r map[string]any) string {
	var out []string
	for _, p := range r["path"].([]any) {
		e := p.(map[string]any)
		w := fmt.Sprintf("%s@%v", e["event"], e["step"])
		if rep, _ := e["repeat"].(float64); rep > 0 {
			w += fmt.Sprintf("x%v", rep+1)
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

// SURFACE_SPEC "Windows", phase 1 (RealityEngine_CI#911): the cases C++
// tests/kline_tests.cpp covers.
func TestKlineWindowsPhaseOne(t *testing.T) {
	// A loop: a b b a c, one K-line, a re-entry into its initial event.
	h := klRig(t, klMachine("Loop", 0, 2, 2, 1, klEvent("a", "1,1", true, "b,c", ""),
		klEvent("b", "1,0", false, "b,a", ""), klEvent("c", "0,1", false, "", "1")))
	klDrive(t, h, map[int]float64{0: 1, 1: 1}, map[int]float64{0: 1}, map[int]float64{0: 1}, map[int]float64{0: 1, 1: 1}, map[int]float64{1: 1})
	recs := klRecords(t, h)
	c := klFind(recs, "Loop", "outcome", "completed", 0)
	if c == nil || klWord(c) != "a@0 b@1x2 a@3 c@4" || len(recs) != 1 || c["format"] != "re-kline/4" || c["chain"] != nil {
		t.Fatalf("loop: %v", recs)
	}
	if encodeJSON(c["window"]) != `{"maxSpan":256,"quietSteps":null}` || c["interest"].(map[string]any)["rest"] != nil {
		t.Fatalf("window/interest: %v %v", c["window"], c["interest"])
	}

	// A path longer than klineMaxSpan, the span changed mid-drive; then
	// capture turned on mid-drive opens an entry for the path in flight.
	long := klMachine("Long", 0, 2, 2, 1, klEvent("l1", "1,1", true, "l2", ""), klEvent("l2", "1,0", false, "l3", ""),
		klEvent("l3", "0,1", false, "l4", ""), klEvent("l4", "1,0", false, "l5", ""), klEvent("l5", "0,1", false, "l6", ""),
		klEvent("l6", "0,0", false, "", "1"))
	h = klRig(t, long)
	send(t, h, "PUT", "/api/engine/config/klineMaxSpan", `{"value": 3}`)
	klDrive(t, h, map[int]float64{0: 1, 1: 1})
	send(t, h, "PUT", "/api/engine/config/klineMaxSpan", `{"value": 100}`)
	klDrive(t, h, map[int]float64{0: 1}, map[int]float64{1: 1}, map[int]float64{0: 1}, map[int]float64{1: 1}, map[int]float64{})
	recs = klRecords(t, h)
	w := klFind(recs, "Long", "outcome", "windowed", 0)
	cont := klFind(recs, "Long", "reason", "continuation", 3)
	if w == nil || cont == nil || w["close"].(map[string]any)["step"] != 2.0 || cont["outcome"] != "completed" ||
		cont["continues"] != w["id"] || encodeJSON(cont["activeBefore"]) != encodeJSON(w["activeAfter"]) ||
		w["window"].(map[string]any)["maxSpan"] != 3.0 || cont["window"].(map[string]any)["maxSpan"] != 100.0 ||
		cont["interest"].(map[string]any)["rest"] != 2.0 {
		t.Fatalf("windowed: %v", recs)
	}
	send(t, h, "PUT", "/api/engine/config/klineCapture", `{"value": false}`)
	klDrive(t, h, map[int]float64{0: 1, 1: 1}, map[int]float64{0: 1})
	send(t, h, "PUT", "/api/engine/config/klineCapture", `{"value": true}`)
	klDrive(t, h, map[int]float64{1: 1}, map[int]float64{0: 1}, map[int]float64{1: 1}, map[int]float64{})
	found := false
	for _, r := range klRecords(t, h) {
		path, _ := r["path"].([]any)
		if r["open"].(map[string]any)["reason"] == "entry" && len(path) > 0 && path[0].(map[string]any)["event"] == "l3" && r["outcome"] == "completed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no entry K-line for the path in flight")
	}

	// Splices: RS1 into RS2, and RS2 back into RS1 (RealityEngine_CI#1103).
	h = klRig(t,
		klMachine("RS1", 0, 2, 2, 1, klEvent("a", "1,0", true, "b", ""), klEvent("b", "1,0", false, "b,c", "1"), klEvent("c", "0,1", false, "", "0")),
		klMachine("RS2", 2, 1, 1, 1, klEvent("a2", "1", true, "b2", ""), klEvent("b2", "1", false, "", "1")))
	klDrive(t, h,
		map[int]float64{0: 1},       // 0: RS1 departs (X)
		map[int]float64{0: 1},       // 1: X's milestone b writes cell 2 = 1
		map[int]float64{0: 1, 2: 1}, // 2: RS2 departs on a2 (Y): X splices into Y
		map[int]float64{0: 1, 2: 1}, // 3: Y completes on b2, writing cell 1 = 1
		map[int]float64{1: 1})       // 4: X's c reads cell 1: Y splices into X
	recs = klRecords(t, h)
	x := klFind(recs, "RS1", "outcome", "completed", 0)
	y := klFind(recs, "RS2", "outcome", "completed", 2)
	if x == nil || y == nil || x["close"].(map[string]any)["step"] != 4.0 || y["close"].(map[string]any)["step"] != 3.0 {
		t.Fatalf("splices: %v", recs)
	}
	for _, r := range recs {
		if r["outcome"] == "fed-back" || r["open"].(map[string]any)["reason"] == "feedback" {
			t.Fatalf("nothing closes fed-back or opens on feedback: %v", r)
		}
	}
	xy, yx := klSplice(recs, x["id"], y["id"]), klSplice(recs, y["id"], x["id"])
	if xy == nil || yx == nil {
		t.Fatalf("splices: %v", recs)
	}
	sp := xy["splice"].(map[string]any)
	if xy["format"] != "re-kline/4" || xy["outcome"] != "completed" || sp["step"] != 2.0 || encodeJSON(sp["cells"]) != "[[2,1]]" ||
		xy["open"].(map[string]any)["step"] != 0.0 || xy["open"].(map[string]any)["reason"] != "splice" ||
		xy["close"].(map[string]any)["step"] != 3.0 || klWord(xy) != "a@0 b@1 a2@2 b2@3" ||
		xy["focal"].(map[string]any)["machine"] != "RS2" || sp["change"] != "machine" ||
		sp["from"].(map[string]any)["machine"] != "RS1" || sp["into"].(map[string]any)["machine"] != "RS2" ||
		sp["from"].(map[string]any)["domain"] != nil || sp["into"].(map[string]any)["domain"] != nil {
		t.Fatalf("X into Y: %v", xy)
	}
	sp = yx["splice"].(map[string]any)
	if sp["step"] != 4.0 || encodeJSON(sp["cells"]) != "[[1,1]]" || klWord(yx) != "a2@2 b2@3 c@4" ||
		yx["open"].(map[string]any)["step"] != 2.0 || yx["close"].(map[string]any)["step"] != 4.0 {
		t.Fatalf("Y into X: %v", yx)
	}
	if _, ok := x["splice"]; ok || !strings.HasPrefix(klWord(x), "a@0 ") || !strings.HasSuffix(klWord(x), " c@4") {
		t.Fatalf("the splices mutated X: %v", x)
	}
	if _, ok := y["splice"]; ok {
		t.Fatalf("the splices mutated Y: %v", y)
	}

	// The machine change at the splice point (owner, 2026-12-20): sequence.
	two := `{"version":"1.0.0","machine":{"name":"Two","description":"kline test","metadata":{"domain":"alpha"},"arbiterRule":"PASSTHROUGH","matchAlgorithm":"gte",` +
		`"perceptualMapping":{"input":{"offset":10,"length":2},"output":{"offset":11,"length":1}},"sequences":[` +
		`{"id":"p","name":"p","events":[` + klEvent("p1", "1,-1", true, "p2", "") + `,` + klEvent("p2", "1,-1", false, "", "1") + `]},` +
		`{"id":"q","name":"q","events":[` + klEvent("q1", "-1,1", true, "q2", "") + `,` + klEvent("q2", "-1,1", false, "", "1") + `]}]}}`
	h = klRig(t, two)
	klDrive(t, h, map[int]float64{10: 1}, map[int]float64{10: 1}, map[int]float64{11: 1}, map[int]float64{11: 1})
	recs = klRecords(t, h)
	pk, qk := klFind(recs, "Two", "outcome", "completed", 0), klFind(recs, "Two", "outcome", "completed", 2)
	if pk == nil || qk == nil {
		t.Fatalf("two: %v", recs)
	}
	s := klSplice(recs, pk["id"], qk["id"])
	if s == nil {
		t.Fatalf("no splice between two CESs of one machine: %v", recs)
	}
	sp = s["splice"].(map[string]any)
	if sp["change"] != "sequence" || sp["from"].(map[string]any)["sequence"] != "p" || sp["into"].(map[string]any)["sequence"] != "q" ||
		sp["from"].(map[string]any)["domain"] != "alpha" || sp["into"].(map[string]any)["domain"] != "alpha" ||
		klWord(s) != "p1@0 p2@1 q1@2 q2@3" {
		t.Fatalf("sequence change: %v", s)
	}

	// Domain.
	withDomain := func(m, d string) string {
		return strings.Replace(m, `"description":"kline test",`, `"description":"kline test","metadata":{"domain":"`+d+`"},`, 1)
	}
	h = klRig(t,
		withDomain(klMachine("D1", 20, 1, 21, 1, klEvent("d1a", "1", true, "d1b", ""), klEvent("d1b", "1", false, "", "1")), "alpha"),
		withDomain(klMachine("D2", 21, 1, 22, 1, klEvent("d2a", "1", true, "d2b", ""), klEvent("d2b", "1", false, "", "1")), "beta"))
	klDrive(t, h, map[int]float64{20: 1}, map[int]float64{20: 1}, map[int]float64{21: 1}, map[int]float64{21: 1})
	recs = klRecords(t, h)
	a, b := klFind(recs, "D1", "outcome", "completed", 0), klFind(recs, "D2", "outcome", "completed", 2)
	if a == nil || b == nil {
		t.Fatalf("domains: %v", recs)
	}
	if s := klSplice(recs, a["id"], b["id"]); s == nil || s["splice"].(map[string]any)["change"] != "domain" ||
		s["splice"].(map[string]any)["from"].(map[string]any)["domain"] != "alpha" ||
		s["splice"].(map[string]any)["into"].(map[string]any)["domain"] != "beta" {
		t.Fatalf("domain change: %v", recs)
	}

	// Self-feed: one member, one run.
	h = klRig(t, klMachine("Self", 0, 2, 1, 1, klEvent("s1", "1,0", true, "s2", ""), klEvent("s2", "1,1", false, "s2,s3", "1"),
		klEvent("s3", "0,0", false, "", "0")))
	klDrive(t, h, map[int]float64{0: 1}, map[int]float64{0: 1, 1: 1}, map[int]float64{0: 1, 1: 1}, map[int]float64{0: 1, 1: 1}, map[int]float64{})
	recs = klRecords(t, h)
	if s := klFind(recs, "Self", "outcome", "completed", 0); s == nil || klWord(s) != "s1@0 s2@1x3 s3@4" || s["fedBy"] != nil || len(recs) != 1 {
		t.Fatalf("self-feed: %v", recs)
	}

	// CESs that are not disjoint: 422, nothing interned.
	bad := `{"version":"1.0.0","machine":{"name":"ND","perceptualMapping":{"input":{"offset":0,"length":1},"output":{"offset":1,"length":1}},` +
		`"sequences":[{"id":"one","events":[` + klEvent("x", "1", true, "y", "") + `]},{"id":"two","events":[` + klEvent("y", "1", true, "", "1") + `]}]}}`
	if code, body := send(t, h, "POST", "/api/machines", bad); code != 422 || encodeJSON(body) != `{"error":"CESs are not disjoint","events":["y"],"machine":"ND"}` {
		t.Fatalf("not disjoint: %d %v", code, body)
	}
}

// SURFACE_SPEC "Flow windows" (readings 14-21): the cases C++ covers.
func TestKlineFlowWindows(t *testing.T) {
	flow := klMachine("Flow", 0, 2, 2, 1, klEvent("f1", "1,1", true, "f2", ""), klEvent("f2", "1,0", false, "", "1"))
	h := klRig(t, flow)
	send(t, h, "PUT", "/api/engine/config/klineFlowCapture", `{"value": true}`)
	klDrive(t, h, map[int]float64{0: 1}, map[int]float64{}, map[int]float64{}, map[int]float64{}, map[int]float64{},
		map[int]float64{0: 1, 1: 1}, map[int]float64{0: 1}, map[int]float64{}, map[int]float64{}, map[int]float64{}, map[int]float64{})
	recs := klRecords(t, h)
	a := klFind(recs, "Flow", "outcome", "quiescent", 0)
	if a == nil || a["kind"] != "flow" || a["focal"].(map[string]any)["sequence"] != nil || a["close"].(map[string]any)["step"] != 4.0 ||
		encodeJSON(a["episodes"]) != "[]" || a["window"].(map[string]any)["quietSteps"] != 3.0 ||
		encodeJSON(a["interest"]) != `{"isre":[[0,4],[1,1]],"osre":[[0,5]],"rest":null}` {
		t.Fatalf("quiescent flow: %v", recs)
	}
	b := klFind(recs, "Flow", "outcome", "quiescent", 5)
	e := klFind(recs, "Flow", "outcome", "completed", 5)
	if b == nil || e == nil || b["close"].(map[string]any)["step"] != 10.0 || encodeJSON(b["episodes"]) != encodeJSON([]any{e["id"]}) ||
		klWord(b) != "f1@5 f2@6" || b["path"].([]any)[0].(map[string]any)["sequence"] != "seq" ||
		b["interest"].(map[string]any)["rest"] != 4.0 {
		t.Fatalf("flow with its episode: %v", recs)
	}

	h = klRig(t, flow)
	send(t, h, "PUT", "/api/engine/config/klineFlowCapture", `{"value": true}`)
	send(t, h, "PUT", "/api/engine/config/klineMaxSpan", `{"value": 2}`)
	klDrive(t, h, map[int]float64{0: 1}, map[int]float64{1: 1}, map[int]float64{0: 1})
	send(t, h, "PUT", "/api/engine/config/klineFlowCapture", `{"value": false}`)
	klDrive(t, h, map[int]float64{}, map[int]float64{}, map[int]float64{}, map[int]float64{})
	recs = klRecords(t, h)
	w := klFind(recs, "Flow", "outcome", "windowed", 0)
	c := klFind(recs, "Flow", "reason", "continuation", 2)
	if w == nil || c == nil || c["continues"] != w["id"] || c["kind"] != "flow" || encodeJSON(c["activeBefore"]) != encodeJSON(w["activeAfter"]) {
		t.Fatalf("windowed flow: %v", recs)
	}
}

// re-kline/4 (RealityEngine_CI#1134): a K-line records the held output regions
// before it opened, the cases C++ tests/kline_tests.cpp "heldBefore" covers.
func TestKlineHeldBefore(t *testing.T) {
	h := klRig(t, klMachine("One", 0, 2, 2, 1, klEvent("o0", "1,1", true, "", "1")))
	// 0: presents into [2,3), single-shot; 1: the region is held, its cell -1;
	// 2: a new K-line, opened over the held region.
	klDrive(t, h, map[int]float64{0: 1, 1: 1}, map[int]float64{}, map[int]float64{0: 1, 1: 1})
	recs := klRecords(t, h)
	first, second := klFind(recs, "One", "outcome", "completed", 0), klFind(recs, "One", "outcome", "completed", 2)
	if first == nil || encodeJSON(first["heldBefore"]) != `[]` {
		t.Fatalf("first: %v", recs)
	}
	if second == nil || encodeJSON(second["heldBefore"]) != `[{"latched":[],"machine":"One","region":{"length":1,"offset":2}}]` {
		t.Fatalf("second: %v", second)
	}
}
