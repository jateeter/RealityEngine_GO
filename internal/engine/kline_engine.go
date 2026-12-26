package engine

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jateeter/RealityEngine_GO/internal/instance"
	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// klineTrackerFor is the tracker and store for this instance:
// <INSTANCE_KLINE_DIR>/<uuid>/, else the clock directory's sibling klines/.
// A minted UUID keeps its K-lines in memory. RE_KLINE_CAPTURE=1 turns capture
// on at boot.
func klineTrackerFor(c *instance.Clock) (*klineTracker, error) {
	uuid := strings.ToLower(os.Getenv("INSTANCE_UUID"))
	dir := ""
	if uuid != "" && uuid == c.Instance() {
		parent := os.Getenv("INSTANCE_KLINE_DIR")
		if parent == "" {
			parent = filepath.Join(filepath.Dir(instance.Dir()), "klines")
		}
		dir = filepath.Join(parent, uuid)
	}
	store, err := openKlineStore(dir)
	if err != nil {
		return nil, err
	}
	t := newKlineTracker(c, store)
	if v := os.Getenv("RE_KLINE_CAPTURE"); v == "1" || v == "true" {
		where := dir
		if where == "" {
			where = "in memory"
		}
		log.Printf("reality-engine: K-line capture on, store %s", where)
		if err := t.startCapture(); err != nil {
			return nil, err
		}
	}
	// Boot reads no segment (SURFACE_SPEC "The K-line store",
	// RealityEngine_CI#1160): the store is read on its first use, as on C++,
	// so the budget is not refreshed here.
	return t, nil
}

// klineFailed: a store that cannot be written stops capture rather than the
// engine, and says so; the steps themselves are unaffected.
func (e *Engine) klineFailed(err error) {
	log.Printf("reality-engine: K-line capture stopped: %v", err)
	e.klines.controls.capture = false
}

// machineRemoved closes the machine's open K-lines interrupted
// ("machine-removed"). The caller holds the write lock.
func (e *Engine) machineRemoved(id string) {
	m, ok := e.machines[id]
	if !ok || !e.klines.controls.capture {
		return
	}
	if err := e.klines.onMachineRemoved(m.Name); err != nil {
		e.klineFailed(err)
	}
}

// refreshCorpusFacts recomputes the resident corpus's fingerprint and longest
// initial-to-final path when machines were added or removed.
func (e *Engine) refreshCorpusFacts() {
	if e.fingerprintVersion == e.mappingVersion {
		return
	}
	var declared [][2]any
	longest := 1
	var walk func(events map[string]*machine.Event, id string, seen map[string]bool) int
	walk = func(events map[string]*machine.Event, id string, seen map[string]bool) int {
		ev, ok := events[id]
		if !ok {
			return 0
		}
		seen[id] = true
		best := 0
		for _, n := range ev.NextIDs {
			if !seen[n] {
				best = max(best, walk(events, n, seen))
			}
		}
		delete(seen, id)
		return best + 1
	}
	for _, m := range e.machines {
		var body any = map[string]any{"name": m.Name}
		if m.Declared != nil {
			body = m.Declared
		}
		declared = append(declared, [2]any{m.Name, body})
		for _, seq := range m.Sequences {
			for id, ev := range seq.Events {
				if ev.Initial {
					longest = max(longest, walk(seq.Events, id, map[string]bool{}))
				}
			}
		}
	}
	e.corpusFingerprint = corpusFingerprint(declared)
	e.klines.longestPath = longest
	e.fingerprintVersion = e.mappingVersion
}

// captureKlines hands a committed step to the tracker. The caller holds the
// write lock.
func (e *Engine) captureKlines(n int, commit uint64, results map[string]map[string]any, isre, osre trajectoryEntry, ops []klineOp) {
	// The step reports its corpus whatever capture says (#972), and the
	// re-deployments swapped in before it.
	e.refreshCorpusFacts()
	swaps := e.pendingRedeployed
	e.pendingRedeployed = nil
	sort.SliceStable(swaps, func(i, j int) bool {
		return swaps[i]["machine"].(string) < swaps[j]["machine"].(string)
	})
	e.redeployedStep, e.redeployedAtStep = n, swaps
	if !e.klines.controls.capture {
		return
	}
	view := stepView{step: n, commit: commit, machines: e.machines, results: results, isre: isre, osre: osre,
		ops: ops, held: e.heldSnapshotOf(), fingerprint: e.corpusFingerprint}
	if err := e.klines.onStep(view); err != nil {
		e.klineFailed(err)
	}
}

// applyStepFacts adds what a step reports beside its clock (SURFACE_SPEC
// 1.3.0, RealityEngine_CI#972): the corpus it ran under, its K-line delta
// (null with capture off), what was re-deployed before it, and on each merge
// entry the K-lines that asserted it.
func (e *Engine) applyStepFacts(out map[string]any, step int) {
	capture := e.klines.controls.capture
	var delta *stepDelta
	if capture && e.klines.delta.step == step {
		delta = &e.klines.delta
	}
	out["corpus"] = map[string]any{"algorithm": "sha256/resident-declared-v1", "fingerprint": e.corpusFingerprint}
	if capture {
		k := map[string]any{"opened": []any{}, "closed": []any{}, "sustainEnded": []any{}}
		if delta != nil {
			k["opened"], k["closed"], k["sustainEnded"] = delta.opened, delta.closed, delta.sustainEnded
		}
		out["klines"] = k
	} else {
		out["klines"] = nil
	}
	redeployed := []any{}
	if e.redeployedStep == step {
		for _, r := range e.redeployedAtStep {
			redeployed = append(redeployed, r)
		}
	}
	out["redeployed"] = redeployed
	batch, _ := out["mergeBatch"].([]any)
	for _, entry := range batch {
		op, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := op["machineName"].(string)
		seen := map[string]bool{}
		ids := []string{}
		if delta != nil {
			seqs, _ := op["sequenceIds"].([]string)
			for _, s := range seqs {
				if id, ok := delta.asserted[[2]string{name, s}]; ok && !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
		sort.Strings(ids)
		op["klines"] = ids
	}
}

// klineOps is a step's mergeBatch, by corpus name.
func klineOps(merges []mergeOperation) []klineOp {
	// A hold entry asserts nothing (SURFACE_SPEC 1.6.3).
	ops := make([]klineOp, 0, len(merges))
	for _, m := range merges {
		if !m.hold {
			ops = append(ops, klineOp{m.machineName, kRegion{m.offset, m.length}, m.values, m.sequenceIDs})
		}
	}
	return ops
}

// Klines is GET /api/klines.
func (e *Engine) Klines(outcome, machineName, sequence *string, since uint64, limit int) map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.klines.list(outcome, machineName, sequence, since, limit)
}

// KlinesFiltered is GET /api/klines with re-kline/2's filters (kind, openReason).
func (e *Engine) KlinesFiltered(outcome, machineName, sequence, kind, openReason *string, since uint64, limit int) map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.klines.listFiltered(klineFilter{outcome, machineName, sequence, kind, openReason}, since, limit)
}

// KlinesOpen is GET /api/klines/open.
func (e *Engine) KlinesOpen() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.klines.openJSON()
}

// KlinesStats is GET /api/klines/stats.
func (e *Engine) KlinesStats() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.klines.store.stats(e.klines.controls)
}

// Kline is GET /api/klines/:id.
func (e *Engine) Kline(id string) (map[string]any, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if rec, ok := e.klines.store.record(id); ok {
		return rec, nil
	}
	return nil, machine.NotFound("no K-line %s", id)
}

// ExportKlines is POST /api/klines/export: a re-kline-bundle/1.
func (e *Engine) ExportKlines(outcomes map[string]bool, since uint64, machines map[string]bool) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.klines.exportBundle(outcomes, since, machines)
}

// KlineWarnings are the store's budget warnings for /api/health, read without
// the engine's lock: health never waits on a step.
func (e *Engine) KlineWarnings() []string {
	return e.klines.store.cachedWarnings()
}
