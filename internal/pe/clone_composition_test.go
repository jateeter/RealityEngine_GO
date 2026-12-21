package pe

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCloneCompletionRegionAndRecycledSource(t *testing.T) {
	var generation atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/engine/clones" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"clones": []any{map[string]any{"cloneId": "probe.go-1.env", "envelopeId": "env", "generation": float64(generation.Load()), "block": map[string]any{"offset": 20480, "length": 64}, "input": map[string]any{"offset": 20480, "length": 2}, "output": map[string]any{"offset": 20496, "length": 4}, "fanout": map[string]any{"offset": 20512, "length": 0}}}})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	p := New(256, srv.URL)
	p.client = srv.Client()
	code, reply := p.Completion(map[string]any{"cloneId": "probe.go-1.env", "generation": 0.0, "values": []any{1.0, 0.0}, "sourceMapping": map[string]any{"region": map[string]any{"offset": 0.0, "length": 2.0}}})
	if code != 200 {
		t.Fatalf("completion: %d %v", code, reply)
	}
	source := reply["signal"].(map[string]any)["source"].(map[string]any)
	r := source["region"].(map[string]any)
	encoded, _ := json.Marshal(r)
	var wire map[string]float64
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["offset"] != 20480 || wire["length"] != 2 {
		t.Fatalf("clone region lost in in-process signal decoder: %v", r)
	}
	generation.Store(1)
	clones, err := p.readClones(false)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.prepareClones(clones)
	remaining := len(p.sources)
	p.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("recycled allocation kept %d completion sources", remaining)
	}
	code, _ = p.Completion(map[string]any{"cloneId": "probe.go-1.env", "generation": 0.0, "values": []any{1.0, 0.0}})
	if code != 409 {
		t.Fatalf("late completion: got %d, want 409", code)
	}
}
