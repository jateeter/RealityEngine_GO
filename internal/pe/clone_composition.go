package pe

import (
	"fmt"
	"math"
	"net/url"
)

type cloneAllocation struct {
	ID, Envelope                                                                      string
	Generation, Block, Input, InputLength, Output, OutputLength, Fanout, FanoutLength int
	Rules                                                                             []cloneRule
}
type cloneRule struct {
	Element int
	Op      string
	Value   float64
}
type cloneFault struct {
	status  int
	message string
}

func (e *cloneFault) Error() string             { return e.message }
func cloneErr(status int, message string) error { return &cloneFault{status, message} }
func cloneWhole(v any) (int, bool) {
	n, ok := v.(float64)
	return int(n), ok && !math.IsInf(n, 0) && !math.IsNaN(n) && n >= 0 && n <= 9007199254740991 && math.Trunc(n) == n
}
func cloneAllocations(body any) ([]cloneAllocation, error) {
	b, ok := body.(map[string]any)
	if !ok {
		return nil, cloneErr(502, "invalid clone allocation response")
	}
	list, ok := b["clones"].([]any)
	if !ok {
		return nil, cloneErr(502, "invalid clone allocation response")
	}
	out := []cloneAllocation{}
	seen := map[string]bool{}
	for _, v := range list {
		c, ok := v.(map[string]any)
		if !ok {
			return nil, cloneErr(502, "invalid clone allocation")
		}
		id, _ := c["cloneId"].(string)
		g, ok := cloneWhole(c["generation"])
		if !ok || id == "" || seen[id] {
			return nil, cloneErr(502, "invalid clone allocation")
		}
		seen[id] = true
		block, _ := c["block"].(map[string]any)
		o, ok := cloneWhole(block["offset"])
		if !ok || o < 20480 || o >= 86016 || (o-20480)%64 != 0 || num(block["length"], 0) != 64 {
			return nil, cloneErr(502, "invalid clone block")
		}
		a := cloneAllocation{ID: id, Envelope: str(c["envelopeId"], ""), Generation: g, Block: o}
		for i, role := range []string{"input", "output", "fanout"} {
			r, _ := c[role].(map[string]any)
			off, ok := cloneWhole(r["offset"])
			l, valid := cloneWhole(r["length"])
			if !ok || !valid || l > 16 || off != o+i*16 {
				return nil, cloneErr(502, "invalid clone region")
			}
			switch i {
			case 0:
				a.Input, a.InputLength = off, l
			case 1:
				a.Output, a.OutputLength = off, l
			case 2:
				a.Fanout, a.FanoutLength = off, l
			}
		}
		out = append(out, a)
	}
	return out, nil
}
func (a cloneAllocation) identity() string { return fmt.Sprintf("%s/%d", a.ID, a.Generation) }
func cloneSnapshot(a []cloneAllocation) map[string]any {
	out := map[string]any{}
	for _, c := range a {
		out[c.ID] = c.Generation
	}
	return out
}
func (p *PE) readClones(definitions bool) ([]cloneAllocation, error) {
	b, err := p.fetchJSON(p.reURL+"/api/engine/clones", nil)
	if err != nil {
		return nil, err
	}
	cs, err := cloneAllocations(b)
	if err != nil {
		return nil, err
	}
	if definitions {
		live := map[string]bool{}
		for _, c := range cs {
			live[c.identity()] = true
		}
		p.mu.Lock()
		for key := range p.cloneDefinitions {
			if !live[key] {
				delete(p.cloneDefinitions, key)
			}
		}
		p.mu.Unlock()
		for i := range cs {
			p.mu.RLock()
			cached, present := p.cloneDefinitions[cs[i].identity()]
			p.mu.RUnlock()
			if present {
				cs[i].Rules = cached
				continue
			}
			b, err := p.fetchJSON(p.reURL+"/api/machines/"+url.PathEscape(cs[i].ID)+"/export", nil)
			if err != nil {
				return nil, err
			}
			m, _ := b.(map[string]any)
			if x, ok := m["machine"].(map[string]any); ok {
				m = x
			}
			md, _ := m["metadata"].(map[string]any)
			edges, _ := md["interconnections"].([]any)
			for _, raw := range edges {
				e, _ := raw.(map[string]any)
				if str(e["type"], "") != "published-domain-bus-producer" {
					continue
				}
				targets, tok := e["targetInputElements"].([]any)
				rules, rok := e["fanoutNormalization"].([]any)
				if !tok || !rok || len(targets) != len(rules) {
					return nil, cloneErr(422, "missing or invalid fanoutNormalization")
				}
				for _, rv := range rules {
					r, _ := rv.(map[string]any)
					n, ok := cloneWhole(r["outputElement"])
					op := str(r["op"], "")
					v, vok := r["value"].(float64)
					if !ok || n >= cs[i].OutputLength {
						return nil, cloneErr(422, "invalid fanout normalization rule")
					}
					switch op {
					case "copy":
					case "eq", "ne", "lt", "lte", "gt", "gte":
						if !vok || math.IsNaN(v) || math.IsInf(v, 0) {
							return nil, cloneErr(422, "invalid fanout normalization rule")
						}
					default:
						return nil, cloneErr(422, "invalid fanout normalization rule")
					}
					cs[i].Rules = append(cs[i].Rules, cloneRule{n, op, v})
				}
			}
			if len(cs[i].Rules) != cs[i].FanoutLength {
				return nil, cloneErr(422, "fanout normalization width mismatch")
			}
			p.mu.Lock()
			if p.cloneDefinitions == nil {
				p.cloneDefinitions = map[string][]cloneRule{}
			}
			p.cloneDefinitions[cs[i].identity()] = cs[i].Rules
			p.mu.Unlock()
		}

	}
	return cs, nil
}
func cloneFold(space []float64, cs []cloneAllocation) []float64 {
	for _, c := range cs {
		if c.FanoutLength == 0 {
			continue
		}
		if len(space) < c.Fanout+c.FanoutLength {
			space = append(space, make([]float64, c.Fanout+c.FanoutLength-len(space))...)
		}
		for i, r := range c.Rules {
			x := 0.0
			if c.Output+r.Element < len(space) {
				x = space[c.Output+r.Element]
			}
			v := x
			if r.Op != "copy" {
				b := false
				switch r.Op {
				case "eq":
					b = x == r.Value
				case "ne":
					b = x != r.Value
				case "lt":
					b = x < r.Value
				case "lte":
					b = x <= r.Value
				case "gt":
					b = x > r.Value
				case "gte":
					b = x >= r.Value
				}
				v = 0
				if b {
					v = 1
				}
			}
			space[c.Fanout+i] = v
		}
	}
	return space
}
func (p *PE) prepareClones(cs []cloneAllocation) {
	live := map[string]bool{}
	prior := map[string]bool{}
	for _, c := range cs {
		live[c.identity()] = true
	}
	for _, c := range p.clonePrevious {
		prior[c.identity()] = true
	}
	for id, source := range p.sources {
		if source.sensor != nil {
			sid := source.sensor.sensorID
			const prefix = "clone-completion:"
			if len(sid) >= len(prefix) && sid[:len(prefix)] == prefix && !live[sid[len(prefix):]] {
				p.removeSource(id)
			}
		}
	}
	for _, group := range [][]cloneAllocation{p.clonePrevious, cs} {
		for _, c := range group {
			if live[c.identity()] && prior[c.identity()] {
				continue
			}
			for i := c.Block; i < c.Block+64 && i < len(p.persistent); i++ {
				p.persistent[i] = 0
			}
			for i := c.Block; i < c.Block+64; i++ {
				delete(p.osreFold, int64(i))
			}
		}
	}
}
func (p *PE) routeCloneCompletion(body map[string]any) (map[string]any, error) {
	_, hasID := body["cloneId"]
	_, hasG := body["generation"]
	if !hasID && !hasG {
		return body, nil
	}
	id, _ := body["cloneId"].(string)
	g, ok := cloneWhole(body["generation"])
	if id == "" || !ok {
		return nil, cloneErr(400, "cloneId and generation are required")
	}
	cs, err := p.readClones(false)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.ID != id {
			continue
		}
		if c.Generation != g {
			return nil, cloneErr(409, "stale clone generation")
		}
		if v, ok := body["envelopeId"]; ok && v != c.Envelope {
			return nil, cloneErr(409, "clone envelope mismatch")
		}
		if v, ok := body["region"]; ok {
			r, _ := v.(map[string]any)
			if num(r["offset"], -1) != float64(c.Input) || num(r["length"], -1) != float64(c.InputLength) {
				return nil, cloneErr(409, "clone input region mismatch")
			}
		}
		values, ok := body["values"].([]any)
		if !ok || len(values) != c.InputLength {
			return nil, cloneErr(400, "clone completion width or values invalid")
		}
		for _, x := range values {
			v, ok := x.(float64)
			if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, cloneErr(400, "clone completion width or values invalid")
			}
		}
		out := map[string]any{}
		for k, v := range body {
			out[k] = v
		}
		sid := "clone-completion:" + c.identity()
		out["sensorId"], out["region"], out["triggerPush"], out["active"] = sid, map[string]any{"offset": float64(c.Input), "length": float64(c.InputLength)}, false, true
		return out, nil
	}
	return nil, cloneErr(404, "no live clone")
}
