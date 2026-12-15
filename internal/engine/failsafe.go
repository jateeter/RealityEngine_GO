package engine

import (
	"fmt"
	"math"
	"sort"
	"strconv"

	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// failSafeState implements the domain fail-safe vector (s_safe, GOV-R25;
// SURFACE_SPEC.md "GET|PUT /api/engine/failsafe"). When active, configured
// failSafeVector cells override normal machine outputs into both the live
// space and OSRE(n) after L2 arbitration.
type failSafeState struct {
	vector          map[int]float64
	triggerCells    []int
	active          bool
	reason          string
	activatedAtStep *int
}

func newFailSafeState() failSafeState {
	return failSafeState{vector: map[int]float64{}, triggerCells: []int{}}
}

func (fs *failSafeState) configured() bool {
	return len(fs.vector) > 0
}

func (fs *failSafeState) maxCell() int {
	m := 0
	for c := range fs.vector {
		if c+1 > m {
			m = c + 1
		}
	}
	return m
}

func (fs *failSafeState) resetActive() {
	fs.active = false
	fs.reason = ""
	fs.activatedAtStep = nil
}

func (fs *failSafeState) json() map[string]any {
	vec := map[string]float64{}
	for c, v := range fs.vector {
		vec[strconv.Itoa(c)] = v
	}
	triggers := make([]int, len(fs.triggerCells))
	copy(triggers, fs.triggerCells)
	var reason any
	if fs.active && fs.reason != "" {
		reason = fs.reason
	}
	var atStep any
	if fs.active && fs.activatedAtStep != nil {
		atStep = *fs.activatedAtStep
	}
	configured := fs.configured()
	return map[string]any{
		"configured":                   configured,
		"active":                       fs.active,
		"reason":                       reason,
		"triggerCells":                 triggers,
		"failSafeVector":               vec,
		"activatedAtStep":              atStep,
		"engineFailSafeVectorAsserted": fs.active && configured,
	}
}

// applyOnCommit runs at step phase 4 (post-L2 arbitration, pre-OSRE capture).
func (fs *failSafeState) applyOnCommit(stepNum int, space *[]float64, osreCells []cellValue) []cellValue {
	if !fs.configured() {
		return osreCells
	}
	osreMap := make(map[int]float64, len(osreCells)+len(fs.vector))
	for _, c := range osreCells {
		osreMap[c.index] = c.value
	}
	if !fs.active && len(fs.triggerCells) > 0 {
		for _, tc := range fs.triggerCells {
			if osreMap[tc] > 0.0 {
				fs.active = true
				fs.reason = fmt.Sprintf("trigger-cell:%d", tc)
				s := stepNum
				fs.activatedAtStep = &s
				break
			}
		}
	}
	if !fs.active {
		return osreCells
	}
	if need := fs.maxCell(); need > len(*space) {
		grown := make([]float64, need)
		copy(grown, *space)
		*space = grown
	}
	keys := make([]int, 0, len(fs.vector))
	for c := range fs.vector {
		keys = append(keys, c)
	}
	sort.Ints(keys)
	for _, c := range keys {
		v := fs.vector[c]
		(*space)[c] = v
		if v != 0.0 {
			osreMap[c] = v
		} else {
			delete(osreMap, c)
		}
	}
	out := make([]cellValue, 0, len(osreMap))
	for c, v := range osreMap {
		if v != 0.0 {
			out = append(out, cellValue{c, v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].index < out[j].index })
	return out
}

func parseNonNegIntKey(s string) (int, error) {
	if len(s) == 0 {
		return 0, fmt.Errorf("cell index must be a non-negative integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid cell index %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid cell index %q", s)
	}
	return n, nil
}

// FailSafe returns the current s_safe configuration and state (GET /api/engine/failsafe).
func (e *Engine) FailSafe() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.steps.failsafe.json()
}

// SetFailSafe configures or clears the domain fail-safe vector (PUT /api/engine/failsafe).
func (e *Engine) SetFailSafe(body map[string]any) (map[string]any, error) {
	rawVec, hasVec := body["failSafeVector"]
	if !hasVec {
		return nil, &machine.Error{Status: 400, Message: "failSafeVector object is required"}
	}
	vecObj, ok := rawVec.(map[string]any)
	if !ok {
		return nil, &machine.Error{Status: 400, Message: "failSafeVector must be a JSON object"}
	}
	parsedVec := make(map[int]float64, len(vecObj))
	for k, rv := range vecObj {
		cell, err := parseNonNegIntKey(k)
		if err != nil {
			return nil, &machine.Error{Status: 400, Message: err.Error()}
		}
		v, ok := rv.(float64)
		if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, &machine.Error{Status: 400, Message: fmt.Sprintf("failSafeVector[%q] must be a finite number", k)}
		}
		parsedVec[cell] = v
	}
	triggerSet := map[int]bool{}
	if rawTrig, hasTrig := body["triggerCells"]; hasTrig && rawTrig != nil {
		arr, ok := rawTrig.([]any)
		if !ok {
			return nil, &machine.Error{Status: 400, Message: "triggerCells must be an array of non-negative integers"}
		}
		for _, item := range arr {
			f, ok := item.(float64)
			if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f != math.Trunc(f) {
				return nil, &machine.Error{Status: 400, Message: "triggerCells entries must be non-negative integers"}
			}
			triggerSet[int(f)] = true
		}
	}
	triggers := make([]int, 0, len(triggerSet))
	for c := range triggerSet {
		triggers = append(triggers, c)
	}
	sort.Ints(triggers)

	e.mu.Lock()
	defer e.mu.Unlock()
	e.steps.failsafe.vector = parsedVec
	e.steps.failsafe.triggerCells = triggers
	if len(parsedVec) == 0 {
		e.steps.failsafe.resetActive()
	} else if need := e.steps.failsafe.maxCell(); need > len(e.steps.space) {
		grown := make([]float64, need)
		copy(grown, e.steps.space)
		e.steps.space = grown
	}
	return e.steps.failsafe.json(), nil
}

// ActivateFailSafe explicitly asserts s_safe containment (POST /api/engine/failsafe/activate).
func (e *Engine) ActivateFailSafe(body map[string]any) (map[string]any, error) {
	reason := "manual"
	if body != nil {
		if r, ok := body["reason"].(string); ok && len(r) > 0 {
			reason = r
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.steps.failsafe.configured() {
		return nil, &machine.Error{Status: 409, Message: "failSafeVector is not configured"}
	}
	e.steps.failsafe.active = true
	e.steps.failsafe.reason = reason
	stepNum := e.steps.nextStep
	e.steps.failsafe.activatedAtStep = &stepNum
	if need := e.steps.failsafe.maxCell(); need > len(e.steps.space) {
		grown := make([]float64, need)
		copy(grown, e.steps.space)
		e.steps.space = grown
	}
	for c, v := range e.steps.failsafe.vector {
		e.steps.space[c] = v
	}
	return e.steps.failsafe.json(), nil
}

// ReleaseFailSafe deactivates s_safe containment while preserving configuration.
func (e *Engine) ReleaseFailSafe() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.steps.failsafe.resetActive()
	return e.steps.failsafe.json()
}
