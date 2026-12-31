package pe

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// A completion the PE commits itself, from its own Ollama or OpenAI dispatch,
// is caused by the dispatch record it completes (RealityEngine_CI#916). The
// commit carried dispatchId only inside metadata, so Completion found no
// record and reported causedBy null.
func TestInPECommitIsCausedByTheDispatch(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		switch r.URL.Path {
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"created_at": "2026-12-30T00:00:00Z",
				"message":    map[string]any{"role": "assistant", "content": `{"risk": 3}`},
			})
		case "/v1/responses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "resp_1", "status": "completed",
				"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": `{"risk": 8}`}}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	p := New(4, "http://127.0.0.1:1")
	p.integrations.sourceMappings["risk"] = map[string]any{
		"sensorId": "agent.nurse.completion",
		"region":   map[string]any{"offset": 0, "length": 1},
		"extract":  map[string]any{"type": "json", "pointers": []any{"/risk"}},
	}
	p.integrations.ollamaBaseURL = provider.URL
	p.integrations.openaiBaseURL = provider.URL + "/v1"
	p.integrations.ollamaMap, p.integrations.openaiMap = "risk", "risk"
	clock := p.clock.Event()
	p.dispatch.store(map[string]any{"id": "dispatch-1", "status": "recorded", "target": "nurse",
		"correlationId": "c-1", "envelopeId": "e-1", "attempts": 0, "envelope": map[string]any{}, "clock": clock})

	for name, dispatch := range map[string]func(map[string]any) (int, map[string]any){
		"ollama": p.OllamaDispatch, "openai": p.OpenAIDispatch,
	} {
		status, reply := dispatch(map[string]any{"dispatchId": "dispatch-1", "values": []any{0.5}})
		if status != http.StatusOK {
			t.Fatalf("%s: HTTP %d %v", name, status, reply)
		}
		outer, _ := reply["completion"].(map[string]any)
		completion, _ := outer["completion"].(map[string]any)
		if completion == nil {
			t.Fatalf("%s: no committed completion in %v", name, reply)
		}
		got, _ := json.Marshal(completion["causedBy"])
		want, _ := json.Marshal(clock)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: causedBy %s, want the record's clock %s", name, got, want)
		}
	}
}
