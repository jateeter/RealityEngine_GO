package engine

import (
	"sort"
	"strings"

	"github.com/jateeter/RealityEngine_GO/internal/machine"
)

// The semantic audit trail: re:SequenceObservation records the RE emits as
// machines process input, served by GET /api/audit/semantics
// (RealityEngine_CI docs/SEMANTIC_AUDIT_CONTRACT.md, milestone M5;
// RealityEngine_GO#66).
//
// As C++'s SemanticAuditLog does: one record per matched step of each
// sequence, recorded on the step beside CES coverage, in a ring buffer of 1000
// that a reset keeps unless clearAudit asks. IRIs are not stored: SemanticAudit
// joins the corpus semantics manifest at read time by machine name, so a
// machine the manifest does not define reads with null IRIs and its ids intact.

const (
	auditCapacity     = 1000
	auditDefaultLimit = 100
)

type observation struct {
	at                                     int64
	machineID, machineName                 string
	sequenceID, stepID                     string
	completed                              bool
	determinationID, actionCode, ragStatus string // "" when absent
}

type semanticAudit struct {
	records []observation
}

// record adds the observations in one transition result of m. The caller
// holds the write lock.
func (a *semanticAudit) record(m *machine.Machine, result map[string]any) {
	seqs, _ := result["sequenceResults"].(map[string]any)
	ids := make([]string, 0, len(seqs))
	for id := range seqs {
		ids = append(ids, id)
	}
	sort.Strings(ids) // map order is random; the trail should not be
	at := clock.NowMS()
	for _, seqID := range ids {
		r, _ := seqs[seqID].(map[string]any)
		matched, _ := r["matchedEvents"].([]string)
		if len(matched) == 0 {
			continue
		}
		var determination, action, rag string
		outs, _ := r["assertedOutputs"].([]any)
		completed := len(outs) > 0
		if completed {
			first, _ := outs[0].(map[string]any)
			determination, _ = first["id"].(string)
			meta, _ := first["metadata"].(map[string]any)
			action, _ = meta["action"].(string)
			rag, _ = meta["ragStatusCode"].(string)
		}
		for _, step := range matched {
			a.records = append(a.records, observation{at: at, machineID: m.ID, machineName: m.Name,
				sequenceID: seqID, stepID: step, completed: completed,
				determinationID: determination, actionCode: action, ragStatus: rag})
		}
	}
	if over := len(a.records) - auditCapacity; over > 0 {
		a.records = append([]observation(nil), a.records[over:]...)
	}
}

// recent is the newest limit records, oldest first.
func (a *semanticAudit) recent(limit int) []observation {
	if limit > len(a.records) {
		limit = len(a.records)
	}
	return append([]observation(nil), a.records[len(a.records)-limit:]...)
}

// sanitizeLocalName is the ABox generator's sanitize(): [^A-Za-z0-9_-] -> _.
func sanitizeLocalName(local string) string {
	var b strings.Builder
	for _, c := range local {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

// auditBases maps machine name -> ABox base IRI (the manifest iri up to '#').
func auditBases(machines map[string]any) map[string]string {
	bases := map[string]string{}
	for _, v := range machines {
		entry, _ := v.(map[string]any)
		name, _ := entry["name"].(string)
		iri, _ := entry["iri"].(string)
		if base, _, ok := strings.Cut(iri, "#"); ok && name != "" {
			bases[name] = base
		}
	}
	return bases
}

func (o observation) json(bases map[string]string) map[string]any {
	base, known := bases[o.machineName]
	iri := func(prefix, local string) any {
		if !known {
			return nil
		}
		return base + "#" + prefix + "-" + sanitizeLocalName(local)
	}
	orNil := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	var machineIRI, determination any
	if known {
		machineIRI = base + "#machine"
	}
	if o.determinationID != "" {
		determination = iri("out", o.determinationID)
	}
	return map[string]any{
		"type": "re:SequenceObservation", "at": o.at,
		"machineId": o.machineID, "machineName": o.machineName, "machineIri": machineIRI,
		"sequenceId": o.sequenceID, "sequenceIri": iri("seq", o.sequenceID),
		"stepId": o.stepID, "stepIri": iri("step", o.stepID),
		"completed": o.completed, "determinationIri": determination,
		"actionCode": orNil(o.actionCode), "ragStatus": orNil(o.ragStatus),
	}
}

// SemanticAudit is GET /api/audit/semantics: the newest limit records (100
// when the caller gives none, negative reads as 0, at most the buffer), oldest
// first. An empty trail is {"records": [], "count": 0}, never a 404.
func (e *Engine) SemanticAudit(limit int, given bool) map[string]any {
	if !given {
		limit = auditDefaultLimit
	}
	limit = min(max(limit, 0), auditCapacity)
	e.mu.RLock()
	observations := e.audit.recent(limit)
	dir := e.machinesDir
	e.mu.RUnlock()
	bases := auditBases(semanticsManifest(dir))
	records := make([]any, 0, len(observations))
	for _, o := range observations {
		records = append(records, o.json(bases))
	}
	return map[string]any{"records": records, "count": len(records)}
}
