package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// Re-deployment (SURFACE_SPEC "Re-deployment", RealityEngine_CI#972): a
// mutation is prepared off the step path and held under its digest, then
// swapped in between steps with its activity taken from the live machine.

// preparedForm is a re-deployment held under its digest.
type preparedForm struct {
	digest string
	m      *machine.Machine
}

// declaredDigest is the machine's line hash in sha256/resident-declared-v1.
func declaredDigest(m *machine.Machine) string {
	declared := map[string]any{"name": m.Name}
	if m.Declared != nil {
		declared = m.Declared
	}
	sum := sha256.Sum256([]byte(jcs(declared)))
	return hex.EncodeToString(sum[:])
}

// sequenceForms is a machine's declared sequences by id, in JCS.
func sequenceForms(m *machine.Machine) map[string]string {
	out := map[string]string{}
	seqs, _ := m.Declared["sequences"].([]any)
	for _, sv := range seqs {
		if s, ok := sv.(map[string]any); ok {
			id, _ := s["id"].(string)
			out[id] = jcs(s)
		}
	}
	return out
}

// resolve finds a machine by id or corpus name. The caller holds e.mu.
func (e *Engine) resolve(key string) (string, bool) {
	if _, ok := e.machines[key]; ok {
		return key, true
	}
	for id, m := range e.machines {
		if m.Name == key {
			return id, true
		}
	}
	return "", false
}

// Prepare is POST /api/machines/:id/prepare.
func (e *Engine) Prepare(key string, body map[string]any) (map[string]any, error) {
	form, ok := body["form"].(map[string]any)
	if !ok {
		return nil, &machine.Error{Status: http.StatusBadRequest, Message: "body needs a form"}
	}
	data, err := json.Marshal(form)
	if err != nil {
		return nil, &machine.Error{Status: http.StatusBadRequest, Message: err.Error()}
	}
	next, err := machine.Parse(data)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	id, ok := e.resolve(key)
	if !ok {
		return nil, machine.NotFound("Machine not found")
	}
	live := e.machines[id]
	if err := e.refuseClone(id); err != nil {
		return nil, err
	}
	if next.Name != live.Name {
		return nil, &machine.Error{Status: http.StatusUnprocessableEntity, Message: "a re-deployment keeps the machine's name"}
	}
	if _, _, ok := next.Regions(); !ok {
		return nil, &machine.Error{Status: http.StatusBadRequest, Message: "a re-deployed machine needs a perceptualMapping"}
	}
	next.ID = id
	digest := declaredDigest(next)
	// The same notification cell as the live machine: the name is unchanged.
	e.addNotification(next)
	held := false
	for _, p := range e.prepared[id] {
		held = held || p.digest == digest
	}
	if !held {
		e.prepared[id] = append(e.prepared[id], preparedForm{digest, next})
	}
	return map[string]any{"success": true, "machine": live.Name, "from": declaredDigest(live), "digest": digest}, nil
}

// Prepared is GET /api/machines/:id/prepared.
func (e *Engine) Prepared(key string) (map[string]any, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	id, ok := e.resolve(key)
	if !ok {
		return nil, machine.NotFound("Machine not found")
	}
	live := e.machines[id]
	var cell any
	if r, ok := live.Buses[live.NotificationBus]; ok && live.NotificationBus != "" {
		cell = r.In.Offset
	}
	digests := []string{}
	for _, p := range e.prepared[id] {
		digests = append(digests, p.digest)
	}
	return map[string]any{"machine": live.Name, "id": id, "notificationCell": cell, "live": declaredDigest(live),
		"prepared": digests}, nil
}

// Swap is POST /api/machines/:id/swap, under the engine lock, so between two
// steps: each event takes its activity from the live machine by sequence and
// event id (new ones at rest), the changed CESs' K-lines close, and the
// machine is replaced in one assignment.
func (e *Engine) Swap(key string, body map[string]any) (map[string]any, error) {
	digest, _ := body["digest"].(string)
	e.mu.Lock()
	defer e.mu.Unlock()
	id, ok := e.resolve(key)
	if !ok {
		return nil, machine.NotFound("Machine not found")
	}
	if digest == "" {
		return nil, &machine.Error{Status: http.StatusBadRequest, Message: "body needs a digest"}
	}
	at := -1
	for i, p := range e.prepared[id] {
		if p.digest == digest {
			at = i
		}
	}
	if at < 0 {
		return nil, &machine.Error{Status: http.StatusConflict, Message: "no prepared form " + digest}
	}
	next := e.prepared[id][at].m
	e.prepared[id] = append(e.prepared[id][:at], e.prepared[id][at+1:]...)
	if len(e.prepared[id]) == 0 {
		delete(e.prepared, id)
	}
	live := e.machines[id]
	liveForms, nextForms := sequenceForms(live), sequenceForms(next)
	changed, removed := map[string]bool{}, map[string]bool{}
	for sid := range liveForms {
		if _, ok := nextForms[sid]; !ok {
			changed[sid], removed[sid] = true, true
		}
	}
	for sid, f := range nextForms {
		if old, ok := liveForms[sid]; ok && old != f {
			changed[sid] = true
		}
	}
	for sid, seq := range next.Sequences {
		old := live.Sequences[sid]
		for eid, ev := range seq.Events {
			var o *machine.Event
			if old != nil {
				o = old.Events[eid]
			}
			if o != nil {
				ev.Active, ev.WasJustMatched = o.Active, o.WasJustMatched
				ev.PredecessorChain = append([]string(nil), o.PredecessorChain...)
			} else {
				ev.Active, ev.WasJustMatched, ev.PredecessorChain = ev.Initial, false, nil
			}
		}
	}
	next.TransitionsInhibited, next.SourceFile = live.TransitionsInhibited, live.SourceFile
	from, to := declaredDigest(live), declaredDigest(next)
	if err := e.klines.onMachineRedeployed(live.Name, changed, removed); err != nil {
		e.klineFailed(err)
	}
	e.admit(next) // the pointer swap: one assignment under the engine lock
	e.pendingRedeployed = append(e.pendingRedeployed, map[string]any{"machine": next.Name, "from": from, "to": to})
	return map[string]any{"success": true, "machine": next.Name, "from": from, "to": to}, nil
}

// loadNotificationAllocation reads <machinesDir>/../domains/mutation-bus-
// allocation.json, each machine's notification cell (SURFACE_SPEC
// "Re-deployment", #972).
func (e *Engine) loadNotificationAllocation(machinesDir string) {
	data, err := os.ReadFile(filepath.Join(machinesDir, "..", "domains", "mutation-bus-allocation.json"))
	if err != nil {
		return
	}
	var alloc struct {
		Band  struct{ Offset, Length int } `json:"band"`
		Cells map[string]int               `json:"cells"`
	}
	if json.Unmarshal(data, &alloc) != nil || alloc.Band.Length <= 0 {
		log.Printf("reality-engine: notification allocation unreadable, none added")
		return
	}
	e.notificationOffset, e.notificationLength, e.notificationCells = alloc.Band.Offset, alloc.Band.Length, alloc.Cells
	if e.notificationCells == nil {
		e.notificationCells = map[string]int{}
	}
	log.Printf("reality-engine: %d notification cells allocated", len(e.notificationCells))
}

// addNotification adds the machine's notification edge and its clearer CES,
// R = a -> !a, from the corpus allocation (owner, 2026-12-04; #972). A
// machine that declares its own notification edge, or a clone, gets nothing.
// Never in the declared form.
func (e *Engine) addNotification(m *machine.Machine) {
	if e.notificationLength == 0 || m.CloneOf != "" || m.NotificationBus != "" {
		return
	}
	cell, ok := e.notificationCells[m.Name]
	if !ok {
		used := map[int]bool{}
		for _, c := range e.notificationCells {
			used[c] = true
		}
		cell = -1
		for c := e.notificationOffset; c < e.notificationOffset+e.notificationLength; c++ {
			if !used[c] {
				cell = c
				break
			}
		}
		if cell < 0 {
			return
		}
		e.notificationCells[m.Name] = cell
	}
	bus := "mutation/" + m.Name
	region := machine.Region{Offset: cell, Length: 1}
	if m.Buses == nil {
		m.Buses = map[string]machine.BusRegions{}
	}
	m.Buses[bus] = machine.BusRegions{In: region, Out: region}
	m.NotificationBus = bus
	meta, ok := m.Raw["metadata"].(map[string]any)
	if !ok {
		meta = map[string]any{}
		m.Raw["metadata"] = meta
	}
	ics, _ := meta["interconnections"].([]any)
	r := map[string]any{"offset": cell, "length": 1}
	meta["interconnections"] = append(append([]any{}, ics...), map[string]any{"id": bus, "type": "mutation-bus",
		"role": "notification", "busInputRegion": r, "busOutputRegion": r, "synthesized": true})
	threshold := 0.5
	m.Sequences["mutation-notify-clear"] = &machine.Sequence{
		ID: "mutation-notify-clear", Name: "R = a -> !a", Metadata: map[string]any{"synthesized": true}, Bus: bus,
		Events: map[string]*machine.Event{"mutation-notify-a": {
			ID: "mutation-notify-a", Initial: true, Active: true,
			Elements: []machine.Element{{Value: 1, Threshold: &threshold}},
			Outputs:  []machine.Output{{ID: "mutation-notify-not-a", Vector: []float64{0}, Metadata: map[string]any{}}},
			Metadata: map[string]any{},
		}},
	}
}
