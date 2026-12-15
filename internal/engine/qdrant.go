package engine

// The Qdrant snapshot store's client (RealityEngine_CI#900, SURFACE_SPEC "The
// Qdrant store"): https only, the lane CA alone and this instance's
// certificate when the lane is on, the system's roots otherwise. Qdrant is not
// a clock participant, so a call carries no RE-Clock and never moves the
// engine's clock.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jateeter/RealityEngine_GO/internal/lanetls"
)

type qdrantClient struct {
	url        string // https://host:port[/prefix], no trailing slash
	collection string
	instance   string
	ready      atomic.Bool

	once   sync.Once
	client *http.Client
	err    error
}

// newQdrant is nil unless url is https.
func newQdrant(url, collection, instance string) *qdrantClient {
	url = strings.TrimRight(url, "/")
	if !strings.HasPrefix(url, "https://") || len(url) == len("https://") {
		return nil
	}
	return &qdrantClient{url: url, collection: collection, instance: instance}
}

func (q *qdrantClient) httpClient() (*http.Client, error) {
	q.once.Do(func() {
		config := &tls.Config{MinVersion: tls.VersionTLS13}
		material, err := lanetls.FromEnvironment()
		if err != nil {
			q.err = err
			return
		}
		if material != nil {
			if config, err = material.Client(); err != nil {
				q.err = err
				return
			}
		}
		transport := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: false}
		if material != nil {
			// On the lane, through the egress relay (RealityEngine_GO#76).
			if err := lanetls.UseEgress(transport); err != nil {
				q.err = err
				return
			}
		}
		q.client = &http.Client{Timeout: 30 * time.Second, Transport: transport}
	})
	return q.client, q.err
}

// call is one call: Qdrant's result, or why there is none.
func (q *qdrantClient) call(method, path string, body any) (any, error) {
	client, err := q.httpClient()
	if err != nil {
		return nil, fmt.Errorf("Qdrant: %v", err)
	}
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, q.url+path, payload)
	if err != nil {
		return nil, fmt.Errorf("Qdrant: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Qdrant: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("Qdrant: %v", err)
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return nil, fmt.Errorf("Qdrant answered something that is not JSON")
	}
	if doc["status"] != "ok" {
		why := "an error"
		if st, ok := doc["status"].(map[string]any); ok {
			if e, ok := st["error"].(string); ok && e != "" {
				why = e
			}
		}
		return nil, fmt.Errorf("Qdrant: %s", why)
	}
	return doc["result"], nil
}

// ensureCollection creates the collection on first use when absent; an
// existing one is used as it is. Nothing happens at boot.
func (q *qdrantClient) ensureCollection() error {
	if q.ready.Load() {
		return nil
	}
	res, err := q.call("GET", "/collections/"+q.collection+"/exists", nil)
	if err != nil {
		return err
	}
	if m, _ := res.(map[string]any); m["exists"] != true {
		if _, err := q.call("PUT", "/collections/"+q.collection,
			map[string]any{"sparse_vectors": map[string]any{"isre": map[string]any{}}}); err != nil {
			return err
		}
		if _, err := q.call("PUT", "/collections/"+q.collection+"/index?wait=true",
			map[string]any{"field_name": "instance", "field_schema": "keyword"}); err != nil {
			return err
		}
	}
	q.ready.Store(true)
	return nil
}

// pointID is the UUID formed from the first 16 bytes of
// sha256(<instance uuid>:<snapshot id>).
func (q *qdrantClient) pointID(id string) string {
	h := sha256Hex([]byte(q.instance + ":" + id))
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// instanceFilter: every read and delete is this instance's points only.
func (q *qdrantClient) instanceFilter() map[string]any {
	return map[string]any{"must": []any{map[string]any{"key": "instance",
		"match": map[string]any{"value": q.instance}}}}
}

// sparseVector is a state as Qdrant's sparse vector, cells ascending.
func sparseVector(state map[int]float64) map[string]any {
	cells := make([]int, 0, len(state))
	for c := range state {
		cells = append(cells, c)
	}
	sort.Ints(cells)
	indices, values := []any{}, []any{}
	for _, c := range cells {
		indices = append(indices, c)
		values = append(values, state[c])
	}
	return map[string]any{"indices": indices, "values": values}
}

// bodiesOf reads the snapshot bodies out of a list of points' payloads.
func bodiesOf(points any) []map[string]any {
	var out []map[string]any
	list, _ := points.([]any)
	for _, raw := range list {
		p, _ := raw.(map[string]any)
		payload, _ := p["payload"].(map[string]any)
		text, _ := payload["body"].(string)
		var b map[string]any
		if json.Unmarshal([]byte(text), &b) == nil {
			out = append(out, b)
		}
	}
	return out
}
