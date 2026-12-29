// Package pe is the Perception Engine (RealityEngine_GO#8): it holds sources,
// assembles the universal Reality Event from the active ones, and drives its
// Reality Engine with it. SURFACE_SPEC.md's PE sections are the contract; C++
// perception_engine_server.cpp is the concrete form, and Rust's src/pe prior
// art.
//
//   - GET /api/state is the sources in (name, id) order and the vector they
//     assemble now.
//   - POST /api/reset is layer-local (SURFACE_SPEC "Reset is layer-local"): it
//     clears this PE's run state, revalidates each source's activity, and
//     never touches the RE or the source set.
//   - At boot the PE interns its RE's machines as test sources unless
//     PE_SOURCE_BOOTSTRAP says not to (SURFACE_SPEC "Machine ingestion").
package pe

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
	"github.com/jateeter/RealityEngine_GO/internal/instance"
	"github.com/jateeter/RealityEngine_GO/internal/lanetls"
	"github.com/jateeter/RealityEngine_GO/internal/stream"
)

// Error is a refused request: its status and message.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

const autoIntervalMS = 1000

type contention struct {
	transition uint64
	cells      []any
	folds      []any
	counters   map[string][2]uint64 // source id -> (contended, suppressed)
}

func newContention() contention {
	return contention{cells: []any{}, folds: []any{}, counters: map[string][2]uint64{}}
}

// PE is the Perception Engine's state, under one lock.
type PE struct {
	clonePrevious      []cloneAllocation
	cloneDefinitions   map[string][]cloneRule
	mu                 sync.RWMutex
	dimension          int
	globalStep         uint64
	persistent         []float64
	retiredSourceCells map[int64]bool
	matchAlgorithm     string
	lastPush           any
	reURL              string
	sources            map[string]*Source
	testStep           map[string]int
	contention         contention
	mergeOnly          bool
	rng                uint64
	walk               map[string][]float64
	autoRunning        bool
	autoIntervalMS     int
	client             *http.Client
	// clock is the PE's participant clock (RealityEngine_CI#600): its own UUID
	// (PE_INSTANCE_UUID), lock and marks. Every request a receive, every
	// response and call to an internal peer a send; a completed push its commit.
	clock *instance.Clock
	// lastPushClock is (lamport, commit) at the newest completed push.
	lastPushClock [2]uint64
	// osreFold is the last push's mergeBatch cells: writing machine name and
	// its outputMergeTransformation.
	osreFold map[int64][2]string
	registry engine.Registry
	catalog  map[string]map[string]any
	hub      *stream.Hub
	pushes   *pushes
	// catalogLoaded is false until the binding cache's first fill (option A,
	// RealityEngine_CI#972: the cache holds the machines governed entries
	// needed, filled on demand and kept until invalidated per machine).
	// catalogFailed names the machines whose fill failed this step.
	catalogLoaded      bool
	catalogRefreshedAt int64
	catalogFailed      map[string]bool
	// The machines' mutation Sources by machine name (#972).
	mutations    map[string]*mutationSource
	starter      *frameStarter
	dispatch     dispatchState
	localAIBase  string
	integrations *Integrations
	localAI      *localAILedger
	mqttMu       sync.Mutex
	mqtt         *mqttBridge
	// isre is the PE half of K-lines (RealityEngine_CI#603): one ISRE
	// composition record per completed push, in this PE's store.
	isre *isreRecorder
	a2a  *a2aService
}

func nowMS() int64 { return time.Now().UnixMilli() }

// New is a PE of the given dimension driving the RE at reURL.
func New(dimension int, reURL string) *PE {
	p := &PE{
		dimension: dimension, persistent: make([]float64, dimension), matchAlgorithm: "gte",
		reURL: strings.TrimSuffix(reURL, "/"), sources: map[string]*Source{}, testStep: map[string]int{},
		contention: newContention(), mergeOnly: true, rng: uint64(nowMS()) | 1, walk: map[string][]float64{},
		autoIntervalMS: autoIntervalMS, client: &http.Client{Timeout: 120 * time.Second}, clock: instance.Minted(),
		osreFold: map[int64][2]string{}, catalog: map[string]map[string]any{}, catalogFailed: map[string]bool{}, mutations: map[string]*mutationSource{}, starter: newFrameStarter(), hub: stream.NewHub(), pushes: newPushes(),
	}
	p.integrations = integrationsFromEnvironment()
	p.localAI = &localAILedger{}
	p.localAIBase = strings.TrimSuffix(p.integrations.localAIBaseURL, "/")
	p.dispatch = newDispatch(p.localAIBase)
	p.client.Transport = &instance.Transport{Clock: p.clock}
	memory, _ := engine.OpenRecordStore("", "isreStoreMaxBytes")
	p.isre = newIsreRecorder("", memory, nil)
	p.a2a = newA2AServiceFromEnv(p.clock.Instance(), 5850)
	return p
}

// Clock is the PE's participant clock, for the request middleware.
func (p *PE) Clock() *instance.Clock { return p.clock }

// ClockJSON is GET /api/clock: {instance, lamport, commit, step} at the newest
// completed push (commit counting completed pushes, step the globalStep), and
// headers, the inbound RE-Clock headers since boot.
func (p *PE) ClockJSON() map[string]any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]any{
		"instance": p.clock.Instance(), "lamport": p.lastPushClock[0], "commit": p.lastPushClock[1],
		"step": p.globalStep, "headers": p.clock.Headers(),
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// flagOn reads PE_SOURCE_BOOTSTRAP / PE_SOURCE_MERGE: on unless off, 0,
// false or no.
func flagOn(v string, set bool) bool {
	if !set {
		return true
	}
	switch v {
	case "off", "OFF", "0", "false", "FALSE", "no", "NO":
		return false
	}
	return true
}

// FromEnvironment is the PE VECTOR_DIMENSION (default 7680) and RE_URL
// (default http://localhost:5851, the Go RE's reserved port) describe,
// bootstrapped from its RE unless PE_SOURCE_BOOTSTRAP is off. clientTLS, when
// the lane is on (RE_TLS_*), is every outbound HTTPS call's configuration: the
// instance certificate, the lane CA and its CRL.
func FromEnvironment(clientTLS *tls.Config) (*PE, error) {
	// The PE's own clock, booted before it calls anyone (#600).
	clock, err := instance.BootVar("PE_INSTANCE_UUID")
	if err != nil {
		return nil, err
	}
	log.Printf("perception-engine: participant %s, lamport %d, commit %d", clock.Instance(), clock.Lamport(), clock.Commit())
	dimension := 7680
	if v, err := strconv.Atoi(os.Getenv("VECTOR_DIMENSION")); err == nil && v >= 0 {
		dimension = v
	}
	reURL := os.Getenv("RE_URL")
	if reURL == "" {
		reURL = "http://localhost:5851"
	}
	p := New(dimension, reURL)
	p.clock = clock
	// The PE half of K-lines (#603): the store opens whatever capture says.
	if p.isre, err = isreRecorderFromEnvironment(clock.Instance(), instance.Dir()); err != nil {
		return nil, err
	}
	p.lastPushClock = [2]uint64{clock.Lamport(), clock.Commit()}
	a2aPort, _ := strconv.Atoi(envOr("PERCEPTION_ENGINE_PORT", "5850"))
	if a2aPort <= 0 {
		a2aPort = 5850
	}
	p.a2a = newA2AServiceFromEnv(clock.Instance(), a2aPort)
	clocked := &instance.Transport{Clock: clock}
	if clientTLS != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = clientTLS
		// On the lane, through the egress relay (RealityEngine_GO#76).
		if err := lanetls.UseEgress(transport); err != nil {
			return nil, err
		}
		clocked.Base = transport
	}
	p.client.Transport = clocked
	// The frame starter's role at boot (PE_FRAME_STARTER, PE_FRAME_ORACLE); off
	// unless configured (#972).
	if sel := os.Getenv("PE_FRAME_SELECT"); sel != "" {
		var v any
		if err := json.Unmarshal([]byte(sel), &v); err != nil || p.SetFrameSelect(v) != nil {
			log.Printf("frame starter: PE_FRAME_SELECT refused: an array of {machine, sequence?} is required")
		}
	}
	if role := os.Getenv("PE_FRAME_STARTER"); role != "" {
		oracle, hasOracle := any(nil), false
		if o := os.Getenv("PE_FRAME_ORACLE"); o != "" {
			oracle, hasOracle = o, true
		}
		if err := p.SetFrameStarter(role, oracle, true, hasOracle); err != nil {
			log.Printf("frame starter: PE_FRAME_STARTER=%s refused: %v", role, err)
		}
	}
	machinesDir := os.Getenv("MACHINES_DIR")
	if machinesDir == "" {
		machinesDir = "../RealityEngine_Machines/machines"
	}
	// The fold applies a cell's declared rule, so the PE loads the registry
	// the RE loads.
	p.registry = engine.LoadRegistry(machinesDir)
	if v, ok := os.LookupEnv("PE_SOURCE_MERGE"); ok {
		p.mergeOnly = flagOn(v, true)
	}
	log.Printf("perception-engine: perceptionDimension %d, RE %s", dimension, p.reURL)
	// No machine catalog is copied (#972): dispatch fills its cache on demand.
	v, set := os.LookupEnv("PE_SOURCE_BOOTSTRAP")
	if flagOn(v, set) {
		summary := p.BootstrapFromRE()
		data, _ := json.Marshal(summary)
		log.Printf("perception-engine: boot bootstrap %s", data)
	}
	p.startMQTTFromEnvironment()
	return p, nil
}

// getRE reads a route of this PE's RE.
// getREAny is a GET to this PE's RE answering the body whatever the status;
// err only when nothing answered.
func (p *PE) getREAny(path string) ([]byte, int, error) {
	url := p.reURL + path
	resp, err := p.client.Get(url)
	if err != nil {
		return nil, 0, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, fmt.Errorf("GET %s: %w", url, err)
	}
	return body, resp.StatusCode, nil
}

// postREAny is postRE answering the body whatever the status.
func (p *PE) postREAny(path string, body []byte) ([]byte, int, error) {
	url := p.reURL + path
	resp, err := p.client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, fmt.Errorf("POST %s: %w", url, err)
	}
	return out, resp.StatusCode, nil
}

func (p *PE) getRE(path string) ([]byte, error) {
	url := p.reURL + path
	resp, err := p.client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("GET %s: HTTP %s", url, resp.Status)
	}
	return body, nil
}

// State is GET /api/state.
func (p *PE) State() map[string]any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]any{
		"sources": p.sourcesJSON(), "assembledVector": p.assemble(), "globalStep": p.globalStep,
		"auto":     map[string]any{"running": p.autoRunning, "intervalMs": p.autoIntervalMS},
		"lastPush": p.lastPush, "matchAlgorithm": p.matchAlgorithm, "perceptionDimension": p.dimension,
	}
}

// Configure is PATCH /api/config: matchAlgorithm gte or equals.
func (p *PE) Configure(body map[string]any) (map[string]any, error) {
	// The frame starter (#972), applied first and outside p.mu: its self check
	// asks the RE for its instance. A refusal changes nothing.
	if sel, has := body["frameSelect"]; has && sel != nil {
		if err := p.SetFrameSelect(sel); err != nil {
			return nil, err
		}
	}
	starter, hasStarter := body["frameStarter"]
	oracle, hasOracle := body["frameOracle"]
	if (hasStarter && starter != nil) || (hasOracle && oracle != nil) {
		if err := p.SetFrameStarter(starter, oracle, hasStarter, hasOracle); err != nil {
			return nil, err
		}
	}
	role, oracleNow := p.starterConfig()
	p.mu.Lock()
	defer p.mu.Unlock()
	// The ISRE composition controls (RealityEngine_CI#603): validated before
	// anything changes, so a refused request changes nothing.
	capture, hasCapture := body["isreCapture"]
	maxBytes, hasMax := body["isreStoreMaxBytes"]
	if hasCapture && capture != nil {
		if _, ok := capture.(bool); !ok {
			return nil, &Error{400, "isreCapture requires a boolean"}
		}
	}
	if hasMax && maxBytes != nil {
		f, ok := maxBytes.(float64)
		if !ok || f < 0 || f > isreStoreMaxMax || f != float64(int64(f)) {
			return nil, &Error{400, fmt.Sprintf("isreStoreMaxBytes requires a whole number in [0, %d]", int64(isreStoreMaxMax))}
		}
	}
	if on, _ := capture.(bool); on && p.isre.taxonomy == nil {
		return nil, &Error{409, fmt.Sprintf("isreCapture requires re-source-kinds/%d in the corpus", taxonomyVersion)}
	}
	if name, ok := body["matchAlgorithm"].(string); ok {
		if name != "gte" && name != "equals" {
			return nil, &Error{500, "Unknown match algorithm: " + name}
		}
		p.matchAlgorithm = name
	}
	if on, ok := capture.(bool); ok {
		p.isre.capture = on
	}
	if f, ok := maxBytes.(float64); ok {
		p.isre.storeMaxBytes = uint64(f)
		p.isre.refreshBudget()
	}
	return map[string]any{"success": true, "matchAlgorithm": p.matchAlgorithm,
		"isreCapture": p.isre.capture, "isreStoreMaxBytes": p.isre.storeMaxBytes,
		"frameStarter": role, "frameOracle": oracleNow, "frameSelect": p.frameSelectJSON()}, nil
}

// Reset is POST /api/reset: this PE's run state only. When clearAudit is true,
// the dispatch and localAI invocation ledgers are also emptied
// (SURFACE_SPEC.md; RealityEngine_CI#1025).
func (p *PE) Reset(clearAudit bool) map[string]any {
	p.mu.Lock()
	p.globalStep = 0
	p.persistent = make([]float64, p.dimension)
	p.lastPush = nil
	p.resetSources()
	if clearAudit {
		p.dispatch.records = map[string]map[string]any{}
		p.dispatch.order = nil
	}
	p.mu.Unlock()
	if clearAudit {
		p.localAI.mu.Lock()
		p.localAI.records = nil
		p.localAI.mu.Unlock()
	}
	return map[string]any{"success": true, "auditCleared": clearAudit}
}

// Sources is GET /api/sources.
func (p *PE) Sources() map[string]any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]any{"sources": p.sourcesJSON()}
}

// CreateSource is POST /api/sources.
func (p *PE) CreateSource(body map[string]any) (map[string]any, error) {
	s, err := sourceFrom(body)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	added := p.addSource(s)
	if b, ok := body["active"].(bool); ok && !b {
		added.Active = false
	}
	return map[string]any{"source": added.json(nowMS())}, nil
}

// UpdateSource is PATCH /api/sources/:id.
func (p *PE) UpdateSource(id string, body map[string]any) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	existing, ok := p.sources[id]
	if !ok {
		return nil, &Error{404, "Source not found"}
	}
	if expected, found := body["reconcileExpired"]; found {
		if len(body) != 1 || !p.reconcileExpiredSource(id, expected) {
			return nil, &Error{409, "Source reconciliation precondition failed"}
		}
		return map[string]any{"source": existing.json(nowMS()), "reconciliation": map[string]any{
			"version": 1, "scope": "SOURCE_REGION", "cacheFence": true, "sensorWritesReplayed": 0}}, nil
	}
	updated, err := existing.patched(body)
	if err != nil {
		return nil, err
	}
	updated.ID = id
	added := p.addSource(updated)
	if b, ok := body["active"].(bool); ok && !b {
		added.Active = false
	}
	return map[string]any{"source": added.json(nowMS())}, nil
}

// DeleteSource is DELETE /api/sources/:id.
func (p *PE) DeleteSource(id string) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.removeSource(id) {
		return nil, &Error{404, "Source not found"}
	}
	return map[string]any{"success": true}, nil
}

// Contention is GET /api/sources/contention: what the last push recorded.
func (p *PE) Contention() map[string]any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.contentionJSON()
}

// Sensor is POST /api/sensors/:sensorId.
func (p *PE) Sensor(sensorID string, body map[string]any) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.updateSensor(sensorID, numbers(body["values"])) {
		return nil, &Error{404, fmt.Sprintf("No sensor source with sensorId %q", sensorID)}
	}
	return map[string]any{"success": true, "sensorId": sensorID, "timestamp": nowMS()}, nil
}

// BootstrapFromRE is POST /api/sources/bootstrap-from-machines: the RE's
// machines interned as test sources.
func (p *PE) BootstrapFromRE() map[string]any {
	data, err := p.getRE("/api/machines")
	if err != nil {
		return bootstrapFailed(err)
	}
	var listing map[string]any
	if err := json.Unmarshal(data, &listing); err != nil {
		return bootstrapFailed(err)
	}
	p.mu.Lock()
	summary := p.bootstrap(listing)
	p.mu.Unlock()
	p.BroadcastState()
	return summary
}

// Machines is GET /api/machines: the RE's listing, passed through as it came.
func (p *PE) Machines() ([]byte, error) {
	data, err := p.getRE("/api/machines")
	if err != nil {
		return nil, &Error{502, err.Error()}
	}
	// A plain pass-through: no catalog copy (#972).
	return data, nil
}
