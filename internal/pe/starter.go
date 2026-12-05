package pe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The frame starter (SURFACE_SPEC "Frame starter"; CONTINUATIONS_APPROVAL_CHAIN
// "Frames started by a Perception Engine"; RealityEngine_CI#972, C2/C4).
//
// The PE instigates and the lifecycle governs. After each push, off the push
// path and in step order, the starter opens a frame per opened K-line (POST
// {lifecycle}/klines/frames, keyed by re-frame-key/1), records a governed
// firing (resuming k0 at the frame's first), and closes the frame at the
// K-line's close. self holds its instance's sole-use key, oracle the shared
// key; a delegate holds none and sends the same facts to its oracle's PE,
// which records a concurrence or a divergence. A sandbox replica
// (PE_SANDBOX=1) accepts only off. As the voters.
type frameStarter struct {
	mu          sync.Mutex
	queue       chan map[string]any
	running     bool
	role        string
	oracle      string
	reInstance  string
	klineFrames map[string]string // kline id -> frame id (this PE's)
	keyFrames   map[string]string // shared key -> frame id (an oracle's)
	machineIDs  map[string]string // machine name -> id, from the RE
	pending     []map[string]any  // delegate requests for keys not opened yet
	// Which K-lines are framed (owner, 2026-12-04): none by default. A K-line
	// is framed when, at its open, its machine (and sequence, when named) is
	// selected; it keeps its frame to its close.
	selection []frameSelection
	delegated map[string]bool // a delegate's selected K-lines, open
	// frame id -> the key that opened it: a frame is followed to its close
	// with it, whatever the role or the selection does after (owner, 2026-12-04).
	frameKeys map[string]string
	busy      bool
	last      []map[string]any
	counts    map[string]int
}

var starterCounts = []string{"started", "resumed", "closed", "concurrences", "divergences", "undelivered", "errors"}

func newFrameStarter() *frameStarter {
	return &frameStarter{role: "off", queue: make(chan map[string]any, 4096), klineFrames: map[string]string{},
		keyFrames: map[string]string{}, machineIDs: map[string]string{}, counts: map[string]int{}, delegated: map[string]bool{}, frameKeys: map[string]string{}}
}

type frameSelection struct {
	machine, sequence string // sequence "" for any
}

// parseFrameSelect reads a frameSelect value, an array of {machine, sequence?}.
func parseFrameSelect(v any) ([]frameSelection, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]frameSelection, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, false
		}
		name, _ := m["machine"].(string)
		if name == "" {
			return nil, false
		}
		seq := ""
		if q, present := m["sequence"]; present && q != nil {
			if seq, ok = q.(string); !ok {
				return nil, false
			}
		}
		out = append(out, frameSelection{name, seq})
	}
	return out, true
}

// SetFrameSelect applies a frameSelect value (PATCH /api/config, PE_FRAME_SELECT).
func (p *PE) SetFrameSelect(v any) error {
	sel, ok := parseFrameSelect(v)
	if !ok {
		return &Error{400, "frameSelect requires an array of {machine, sequence?}"}
	}
	p.starter.mu.Lock()
	p.starter.selection = sel
	p.starter.mu.Unlock()
	return nil
}

func (p *PE) frameSelectJSON() []map[string]any {
	s := p.starter
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, 0, len(s.selection))
	for _, e := range s.selection {
		if e.sequence == "" {
			out = append(out, map[string]any{"machine": e.machine})
		} else {
			out = append(out, map[string]any{"machine": e.machine, "sequence": e.sequence})
		}
	}
	return out
}

func (p *PE) frameSelected(machine, sequence string) bool {
	s := p.starter
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.selection {
		if e.machine == machine && (e.sequence == "" || e.sequence == sequence) {
			return true
		}
	}
	return false
}

func starterSecretsDir() string {
	if d := os.Getenv("RE_SECRETS_DIR"); d != "" {
		return filepath.Join(d, "RealityEngine_CI")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".reality-engine", "secrets", "RealityEngine_CI")
}

func starterKey(name string) string {
	data, err := os.ReadFile(filepath.Join(starterSecretsDir(), name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
}

// starterLifecycleURL is LIFECYCLE_URL, else the address startUniverse.sh
// --assets writes beside the keys (lifecycle-starter.url), read at use: the
// stack starts after the PEs.
func starterLifecycleURL() string {
	url := os.Getenv("LIFECYCLE_URL")
	if url == "" {
		url = starterKey("lifecycle-starter.url")
	}
	return strings.TrimRight(url, "/")
}

func frameKey(fingerprint, machine, sequence string, step int64, reason string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("re-frame-key/1\n%s\n%s\n%s\n%d\n%s\n", fingerprint, machine, sequence, step, reason)))
	return hex.EncodeToString(sum[:])
}

// starterInstance is the RE's instance UUID, the K-lines' instance, which a
// sole-use key is bound to.
func (p *PE) starterInstance() string {
	s := p.starter
	s.mu.Lock()
	known := s.reInstance
	s.mu.Unlock()
	if known != "" {
		return known
	}
	data, err := p.getRE("/api/engine/clock")
	if err != nil {
		return ""
	}
	var clock map[string]any
	if json.Unmarshal(data, &clock) != nil {
		return ""
	}
	id, _ := clock["instance"].(string)
	s.mu.Lock()
	s.reInstance = id
	s.mu.Unlock()
	return id
}

// SetFrameStarter validates and applies a frameStarter / frameOracle change
// (PATCH /api/config and PE_FRAME_STARTER); a refusal changes nothing.
func (p *PE) SetFrameStarter(starter, oracle any, hasStarter, hasOracle bool) error {
	s := p.starter
	s.mu.Lock()
	role, current := s.role, s.oracle
	s.mu.Unlock()
	if hasStarter && starter != nil {
		r, ok := starter.(string)
		if !ok {
			return &Error{400, "frameStarter requires a string"}
		}
		role = r
	}
	oracleID := ""
	if o, ok := oracle.(string); ok && hasOracle {
		oracleID = o
	} else if role == "delegate" {
		oracleID = current
	}
	switch role {
	case "off", "self", "oracle", "delegate":
	default:
		return &Error{400, "frameStarter must be off, self, oracle or delegate"}
	}
	if v := os.Getenv("PE_SANDBOX"); (v == "1" || v == "true") && role != "off" {
		return &Error{409, "a sandbox replica starts no frames"}
	}
	if role == "delegate" && oracleID == "" {
		return &Error{409, "a delegate needs frameOracle"}
	}
	if role == "oracle" && starterKey("lifecycle-starter-shared.token") == "" {
		return &Error{409, "frameStarter oracle requires its key"}
	}
	if role == "self" {
		if id := p.starterInstance(); id == "" || starterKey("lifecycle-starter-"+id+".token") == "" {
			return &Error{409, "frameStarter self requires its key"}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.role = role
	s.oracle = ""
	if role == "delegate" {
		s.oracle = oracleID
	}
	if role != "off" && !s.running {
		s.running = true
		go p.starterLoop()
	}
	return nil
}

func (p *PE) starterConfig() (string, any) {
	s := p.starter
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.oracle == "" {
		return s.role, nil
	}
	return s.role, s.oracle
}

// enqueueStarterStep hands the step's K-line facts to the starter (#972).
// enqueueStarterStep queues the step's K-line facts with the role, the oracle
// and which opened K-lines are selected taken now: a K-line's frame is decided
// at its open, however late the queue reaches it. Off with nothing open,
// nothing is queued; open frames are followed to their close after a switch-off.
func (p *PE) enqueueStarterStep(step map[string]any) {
	s := p.starter
	s.mu.Lock()
	// Queued steps may still open frames, so a step is skipped only when
	// nothing is open and nothing is queued.
	if s.role == "off" && len(s.klineFrames) == 0 && len(s.delegated) == 0 && len(s.queue) == 0 && !s.busy {
		s.mu.Unlock()
		return
	}
	chosen := []any{}
	if s.role != "off" {
		klines, _ := step["klines"].(map[string]any)
		opened, _ := klines["opened"].([]any)
		for _, item := range opened {
			o, _ := item.(map[string]any)
			focal, _ := o["focal"].(map[string]any)
			m, q := jsonString(focal, "machine"), jsonString(focal, "sequence")
			for _, e := range s.selection {
				if e.machine == m && (e.sequence == "" || e.sequence == q) {
					chosen = append(chosen, o["id"])
					break
				}
			}
		}
	}
	facts := map[string]any{"stepNumber": step["stepNumber"], "corpus": step["corpus"],
		"klines": step["klines"], "mergeBatch": step["mergeBatch"], "role": s.role, "oracle": s.oracle, "selected": chosen}
	s.mu.Unlock()
	s.queue <- facts
}

func (p *PE) starterLoop() {
	s := p.starter
	for step := range s.queue {
		s.mu.Lock()
		s.busy = true
		s.mu.Unlock()
		if err := p.starterStep(step); err != nil {
			p.starterCount("errors")
			log.Printf("frame starter: %v", err)
		}
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}
}

// starterRefused counts and logs a lifecycle refusal of a firing, resume or close.
func (p *PE) starterRefused(what, fid string, answer map[string]any) {
	text, _ := json.Marshal(answer)
	if len(text) > 300 {
		text = text[:300]
	}
	log.Printf("frame starter: %s %s refused: %s", what, fid, text)
	p.starterCount("errors")
}

func (p *PE) starterCount(name string) {
	s := p.starter
	s.mu.Lock()
	s.counts[name]++
	s.mu.Unlock()
}

func (p *PE) starterMachineID(name string) string {
	s := p.starter
	s.mu.Lock()
	id, ok := s.machineIDs[name]
	s.mu.Unlock()
	if ok {
		return id
	}
	data, _, err := p.getREAny("/api/machines/" + url.PathEscape(name) + "/prepared")
	if err != nil {
		return ""
	}
	var prepared map[string]any
	if json.Unmarshal(data, &prepared) != nil {
		return ""
	}
	id, _ = prepared["id"].(string)
	if id != "" {
		s.mu.Lock()
		s.machineIDs[name] = id
		s.mu.Unlock()
	}
	return id
}

func (p *PE) starterPost(url string, body any, key string) (map[string]any, int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out, resp.StatusCode, nil
}

func (p *PE) lifecycle(path string, body any, key string) map[string]any {
	out, _, err := p.starterPost(starterLifecycleURL()+path, body, key)
	if err != nil {
		return nil
	}
	return out
}

func jsonString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func jsonInt(m map[string]any, key string) int64 {
	v, _ := m[key].(float64)
	return int64(v)
}

func (p *PE) starterStep(step map[string]any) error {
	role, _ := step["role"].(string)
	oracleID, _ := step["oracle"].(string)
	chosen := map[string]bool{}
	sel, _ := step["selected"].([]any)
	for _, id := range sel {
		if v, ok := id.(string); ok {
			chosen[v] = true
		}
	}
	klines, ok := step["klines"].(map[string]any)
	if !ok {
		return nil
	}
	instanceID := p.starterInstance()
	corpus, _ := step["corpus"].(map[string]any)
	fingerprint := jsonString(corpus, "fingerprint")
	key := ""
	switch role {
	case "oracle":
		key = starterKey("lifecycle-starter-shared.token")
	case "self":
		key = starterKey("lifecycle-starter-" + instanceID + ".token")
	}
	n := jsonInt(step, "stepNumber")
	s := p.starter
	// New frames: only K-lines selected at their open, and only while on.
	opened, _ := klines["opened"].([]any)
	for _, item := range opened {
		o, _ := item.(map[string]any)
		id := jsonString(o, "id")
		if role == "off" || !chosen[id] {
			continue
		}
		focal, _ := o["focal"].(map[string]any)
		open, _ := o["open"].(map[string]any)
		machine, sequence := jsonString(focal, "machine"), jsonString(focal, "sequence")
		reason := jsonString(open, "reason")
		if reason == "" {
			reason = "departure"
		}
		fk := frameKey(fingerprint, machine, sequence, jsonInt(open, "step"), reason)
		if role == "delegate" {
			s.mu.Lock()
			s.delegated[id] = true
			s.mu.Unlock()
			p.starterDelegate("opened", fk, id, n, oracleID, machine, sequence)
			continue
		}
		kline := map[string]any{"id": id, "instance": instanceID,
			"focal": map[string]any{"machine": machine, "machineId": p.starterMachineID(machine), "sequence": sequence},
			"open":  open, "chain": o["chain"], "continues": o["continues"], "fedBy": o["fedBy"]}
		f := p.lifecycle("/klines/frames", map[string]any{"key": fk, "kline": kline, "corpus": step["corpus"]}, key)
		fid := jsonString(f, "frameId")
		s.mu.Lock()
		if fid == "" {
			s.counts["errors"]++
		} else {
			s.klineFrames[id] = fid
			s.frameKeys[fid] = key
			if role == "oracle" {
				s.keyFrames[fk] = fid
			}
			s.counts["started"]++
			s.last = append(s.last, map[string]any{"kline": id, "key": fk, "frameId": fid, "step": n})
			if len(s.last) > 64 {
				s.last = s.last[len(s.last)-64:]
			}
		}
		s.mu.Unlock()
	}
	if role == "oracle" {
		p.settlePending()
	}
	// A governed firing of a K-line this PE follows: recorded, and k0 resumed
	// at the frame's first, with the key that opened it.
	batch, _ := step["mergeBatch"].([]any)
	for _, item := range batch {
		op, _ := item.(map[string]any)
		if _, governed := op["governance"].(map[string]any); !governed {
			continue
		}
		ids, _ := op["klines"].([]any)
		for _, k := range ids {
			kid, _ := k.(string)
			s.mu.Lock()
			delegated := s.delegated[kid]
			fid, framed := s.klineFrames[kid]
			fkey := s.frameKeys[fid]
			s.mu.Unlock()
			if delegated {
				if role == "delegate" {
					p.starterDelegate("firing", "", kid, n, oracleID, "", "")
				}
				continue
			}
			if !framed {
				continue
			}
			fired := p.lifecycle("/klines/frames/"+fid+"/firings", map[string]any{"step": n, "op": op}, fkey)
			if jsonString(fired, "revision") == "" {
				p.starterRefused("firing", fid, fired)
				continue
			}
			// k0 is resumed once, at the frame's first firing; later firings are recorded only.
			frame, _ := fired["frame"].(map[string]any)
			if jsonInt(frame, "firings") != 1 {
				continue
			}
			if r := p.lifecycle("/frames/"+fid+"/continuations/k0/resume", map[string]any{"generation": 1}, fkey); jsonString(r, "outcome") != "" {
				p.starterCount("resumed")
			} else {
				p.starterRefused("resume", fid, r)
			}
		}
	}
	// A close of a K-line this PE follows, whatever the role is now.
	closed, _ := klines["closed"].([]any)
	for _, item := range closed {
		c, _ := item.(map[string]any)
		id := jsonString(c, "id")
		s.mu.Lock()
		if s.delegated[id] {
			delete(s.delegated, id)
			s.mu.Unlock()
			continue
		}
		fid, ok := s.klineFrames[id]
		delete(s.klineFrames, id)
		fkey := s.frameKeys[fid]
		delete(s.frameKeys, fid)
		s.mu.Unlock()
		if !ok {
			continue
		}
		closeAt, _ := c["close"].(map[string]any)
		body := map[string]any{"outcome": c["outcome"], "reason": c["reason"], "step": closeAt["step"],
			"difference": c["difference"], "subsumedBy": c["subsumedBy"]}
		if r := p.lifecycle("/klines/frames/"+fid+"/close", body, fkey); jsonString(r, "outcome") != "" {
			p.starterCount("closed")
		} else {
			p.starterRefused("close", fid, r)
		}
	}
	return nil
}

// starterDelegate sends a delegate's request to its oracle's PE, resolved
// through the instance registry. Undeliverable: counted, and nothing starts.
func (p *PE) starterDelegate(event, fk, kline string, step int64, oracleID, machine, sequence string) {
	peURL := ""
	if reg := os.Getenv("RE_REGISTRY_URL"); reg != "" {
		if resp, err := p.client.Get(reg); err == nil {
			var registry struct {
				Instances []map[string]any `json:"instances"`
			}
			if json.NewDecoder(resp.Body).Decode(&registry) == nil {
				for _, i := range registry.Instances {
					if jsonString(i, "id") == oracleID {
						peURL = strings.TrimRight(jsonString(i, "pe_url"), "/")
					}
				}
			}
			resp.Body.Close()
		}
	}
	if peURL != "" {
		body := map[string]any{"key": fk, "kline": kline, "instance": p.starterInstance(), "step": step, "event": event,
			"machine": nil, "sequence": nil}
		if machine != "" {
			body["machine"], body["sequence"] = machine, sequence
		}
		if _, status, err := p.starterPost(peURL+"/api/frames/requests", body, ""); err == nil && status < 300 {
			return
		}
	}
	p.starterCount("undelivered")
}

func (p *PE) recordConcurrence(fid string, request map[string]any) map[string]any {
	r := p.lifecycle("/frames/"+fid+"/concurrences",
		map[string]any{"instance": request["instance"], "kline": request["kline"], "key": request["key"]},
		starterKey("lifecycle-starter-shared.token"))
	verdict := jsonString(r, "verdict")
	if verdict == "" {
		verdict = "pending"
	}
	switch verdict {
	case "concurrence":
		p.starterCount("concurrences")
	case "divergence":
		p.starterCount("divergences")
	}
	return map[string]any{"success": true, "frame": fid, "verdict": verdict}
}

// FrameRequest is POST /api/frames/requests, served by an oracle.
func (p *PE) FrameRequest(body map[string]any) (int, map[string]any) {
	s := p.starter
	pending := map[string]any{"success": true, "frame": nil, "verdict": "pending"}
	// A K-line outside this oracle's own selection is untracked here, answered
	// at once and never held as pending.
	if machine, ok := body["machine"].(string); ok && jsonString(body, "event") == "opened" && !p.frameSelected(machine, jsonString(body, "sequence")) {
		s.mu.Lock()
		oracle := s.role == "oracle"
		s.mu.Unlock()
		if oracle {
			return http.StatusOK, map[string]any{"success": true, "frame": nil, "verdict": "untracked"}
		}
	}
	s.mu.Lock()
	if s.role != "oracle" {
		s.mu.Unlock()
		return http.StatusConflict, map[string]any{"error": "this PE is not an oracle"}
	}
	if jsonString(body, "event") != "opened" {
		s.mu.Unlock()
		return http.StatusOK, pending
	}
	fid, ok := s.keyFrames[jsonString(body, "key")]
	if !ok {
		s.pending = append(s.pending, body)
		s.mu.Unlock()
		return http.StatusOK, pending
	}
	s.mu.Unlock()
	return http.StatusOK, p.recordConcurrence(fid, body)
}

// settlePending records the delegate requests whose key the oracle has now opened.
func (p *PE) settlePending() {
	s := p.starter
	type ready struct {
		fid     string
		request map[string]any
	}
	var now []ready
	s.mu.Lock()
	keep := s.pending[:0]
	for _, r := range s.pending {
		if fid, ok := s.keyFrames[jsonString(r, "key")]; ok {
			now = append(now, ready{fid, r})
		} else {
			keep = append(keep, r)
		}
	}
	s.pending = keep
	s.mu.Unlock()
	for _, r := range now {
		p.recordConcurrence(r.fid, r.request)
	}
}

// FramesStarted is GET /api/frames/started.
func (p *PE) FramesStarted() map[string]any {
	s := p.starter
	s.mu.Lock()
	defer s.mu.Unlock()
	sel := make([]map[string]any, 0, len(s.selection))
	for _, e := range s.selection {
		if e.sequence == "" {
			sel = append(sel, map[string]any{"machine": e.machine})
		} else {
			sel = append(sel, map[string]any{"machine": e.machine, "sequence": e.sequence})
		}
	}
	queued := len(s.queue)
	if s.busy {
		queued++
	}
	out := map[string]any{"role": s.role, "oracle": nil, "select": sel, "pending": len(s.pending), "queued": queued,
		"open": len(s.klineFrames), "last": append([]map[string]any{}, s.last...)}
	if s.oracle != "" {
		out["oracle"] = s.oracle
	}
	for _, k := range starterCounts {
		out[k] = s.counts[k]
	}
	return out
}
