package pe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// The machines' mutation Sources (SURFACE_SPEC "Re-deployment",
// RealityEngine_CI#972): POST /api/machines/:id/mutation hands the body to the
// RE to prepare, unread, and the machine's Source announces it at the next
// step: after the RE answers step k it asks for the swaps, drops the machine's
// binding cache entry, and presents 1.0 once on the machine's notification
// cell in ISRE(k+1). It never writes 0.0: the machine's clearer ends the
// notice. As C++ inject_mutations.

type mutationSource struct {
	id, machineID string
	cell          int
	queue         []string
	presenting    bool
	swapsRefused  int
}

func mutationSourceID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "mutation-" + hex.EncodeToString(sum[:])[:16]
}

// refusalStatus is the status a refusal the RE answered names.
func refusalStatus(answer map[string]any) int {
	e, _ := answer["error"].(string)
	switch {
	case e == "Machine not found":
		return http.StatusNotFound
	case strings.HasPrefix(e, "a clone"), strings.HasPrefix(e, "no prepared form"):
		return http.StatusConflict
	case strings.Contains(e, "not disjoint"), strings.Contains(e, "keeps the machine's name"):
		return http.StatusUnprocessableEntity
	}
	return http.StatusBadRequest
}

// AcceptMutation is POST /api/machines/:id/mutation.
func (p *PE) AcceptMutation(key string, body []byte) (int, map[string]any) {
	seg := url.PathEscape(key)
	data, _, err := p.getREAny("/api/machines/" + seg + "/prepared")
	if err != nil {
		return http.StatusBadGateway, map[string]any{"error": err.Error()}
	}
	var named map[string]any
	_ = json.Unmarshal(data, &named)
	name, ok := named["machine"].(string)
	if !ok {
		return http.StatusNotFound, map[string]any{"error": "Machine not found"}
	}
	cell, ok := named["notificationCell"].(float64)
	if !ok {
		return http.StatusConflict, map[string]any{"error": "machine declares no notification cell"}
	}
	data, _, err = p.postREAny("/api/machines/"+seg+"/prepare", body)
	if err != nil {
		return http.StatusBadGateway, map[string]any{"error": err.Error()}
	}
	var answer map[string]any
	_ = json.Unmarshal(data, &answer)
	digest, ok := answer["digest"].(string)
	if !ok {
		return refusalStatus(answer), answer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	src := p.mutations[name]
	if src == nil {
		src = &mutationSource{id: mutationSourceID(name)}
		p.mutations[name] = src
	}
	src.machineID, _ = named["id"].(string)
	src.cell = int(cell)
	src.queue = append(src.queue, digest)
	return http.StatusAccepted, map[string]any{"success": true, "machine": name, "digest": digest, "source": src.id}
}

// injectMutations runs once per push, after the RE answered step k and before
// ISRE(k+1) is presented.
func (p *PE) injectMutations() {
	type work struct {
		name  string
		queue []string
	}
	var todo []work
	p.mu.Lock()
	names := make([]string, 0, len(p.mutations))
	for name := range p.mutations {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		src := p.mutations[name]
		if src.presenting {
			p.removeSource(src.id)
			src.presenting = false
		}
		if len(src.queue) > 0 {
			todo = append(todo, work{name, src.queue})
			src.queue = nil
		}
	}
	p.mu.Unlock()
	for _, w := range todo {
		swapped, refused := false, 0
		for _, digest := range w.queue {
			body, _ := json.Marshal(map[string]any{"digest": digest})
			data, _, err := p.postREAny("/api/machines/"+url.PathEscape(w.name)+"/swap", body)
			var answer map[string]any
			if err == nil && json.Unmarshal(data, &answer) == nil && answer["success"] == true {
				swapped = true
			} else {
				refused++
			}
		}
		p.mu.Lock()
		src := p.mutations[w.name]
		src.swapsRefused += refused
		if swapped {
			delete(p.catalog, src.machineID)
			p.removeSource(src.id)
			now := nowMS()
			p.addSource(&Source{ID: src.id, Name: "mutation: " + w.name, Region: Region{int64(src.cell), 1}, Active: true,
				sensor: &sensorDetail{sensorID: src.id, lastValue: []float64{1}, lastUpdated: &now, ttlMS: 86400000,
					origin: "mutation"}})
			src.presenting = true
		}
		p.mu.Unlock()
	}
}
