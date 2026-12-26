// Package acsvote is the ACS Guardian vote on POST /api/engine/process
// (SURFACE_SPEC 1.7.0, RealityEngine_CI#1175): a body with `acsVote` is decided
// by the instance's per-call policy (a K7 decision table,
// A2A_FRAMEWORK_SPEC § 7.1) and answered with a CI#929 verdict signed by the
// instance's own key. A vote commits nothing: no step, no clock tick, no
// history record. RealityEngine_CI's config/acs-vote-golden.json holds the
// vectors every voter is held to.
package acsvote

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
)

const policyVersion = "re-a2a-policy-v0.1"

var forbidden = map[string]bool{"triggerConfig": true, "severity": true, "paging": true, "runbook": true, "sla": true, "slaSeconds": true}
var ops = map[string]bool{"eq": true, "ne": true, "in": true, "notIn": true, "prefix": true, "exists": true, "absent": true}
var dispositions = map[string]bool{"allow": true, "deny": true, "ask": true}

// Hooks a per-call policy may name: A2A_FRAMEWORK_SPEC § 7's table.
var hooks = map[string]bool{
	"steps/sessionStart": true, "steps/agentTrigger": true, "steps/userMessage": true, "steps/turnStart": true,
	"steps/toolCallRequest": true, "steps/toolCallResult": true, "steps/agentResponse": true, "steps/memoryStore": true,
	"steps/turnEnd": true, "steps/sessionEnd": true,
	"protocols/MCP/initialize": true, "protocols/MCP/notifications/initialized": true, "protocols/MCP/ping": true,
	"protocols/MCP/tools/list": true, "protocols/MCP/resources/list": true, "protocols/MCP/prompts/list": true,
	"protocols/MCP/tools/call": true, "protocols/MCP/resources/read": true, "protocols/MCP/prompts/get": true,
	"protocols/MCP/notifications/resources/updated": true, "protocols/MCP/notifications/progress": true,
}

// Voter is an instance that can vote: its policy, the policy's digest, its key
// and its instance UUID.
type Voter struct {
	policy       map[string]any
	digest       string
	key          []byte
	instanceUUID func() string
}

// Error is a request the route refuses (400) or an instance that cannot vote (503).
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// FromEnv reads RE_ACS_POLICY_PATH and INSTANCE_ACS_KEY_FILE once, at boot;
// instanceUUID is the instance's own (its clock's). The error says why the
// instance cannot vote; the route answers 503 with it.
func FromEnv(instanceUUID func() string) (*Voter, error) {
	path := strings.TrimSpace(os.Getenv("RE_ACS_POLICY_PATH"))
	keyFile := strings.TrimSpace(os.Getenv("INSTANCE_ACS_KEY_FILE"))
	if path == "" {
		return nil, fmt.Errorf("RE_ACS_POLICY_PATH is not set")
	}
	if keyFile == "" {
		return nil, fmt.Errorf("INSTANCE_ACS_KEY_FILE is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("RE_ACS_POLICY_PATH: %v", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("RE_ACS_POLICY_PATH: %v", err)
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("INSTANCE_ACS_KEY_FILE: %v", err)
	}
	return NewFunc(doc, strings.TrimSpace(string(raw)), instanceUUID)
}

// New is a voter for a policy document, a hex key and a fixed instance UUID.
func New(doc any, keyHex, instanceUUID string) (*Voter, error) {
	if strings.TrimSpace(instanceUUID) == "" {
		return nil, fmt.Errorf("the instance has no UUID")
	}
	return NewFunc(doc, keyHex, func() string { return instanceUUID })
}

// NewFunc is New with the instance UUID read at each vote.
func NewFunc(doc any, keyHex string, instanceUUID func() string) (*Voter, error) {
	if errs := PolicyErrors(doc); len(errs) > 0 {
		return nil, fmt.Errorf("the ACS policy is refused: %s", strings.Join(errs, "; "))
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("the ACS key must be 32 bytes as 64 hex characters")
	}
	return &Voter{policy: doc.(map[string]any), digest: sha256Hex(engine.JCS(doc)), key: key, instanceUUID: instanceUUID}, nil
}

func sha256Hex(s string) string { return engine.SHA256Hex([]byte(s)) }

func predErrors(node any, path string) []string {
	m, ok := node.(map[string]any)
	if !ok || len(m) == 0 {
		return []string{path + ": predicate must be a non-empty object"}
	}
	for _, k := range []string{"all", "any"} {
		if v, has := m[k]; has {
			l, ok := v.([]any)
			if !ok {
				return []string{fmt.Sprintf("%s.%s: must be a list", path, k)}
			}
			var errs []string
			for i, ch := range l {
				errs = append(errs, predErrors(ch, fmt.Sprintf("%s.%s[%d]", path, k, i))...)
			}
			return errs
		}
	}
	if v, has := m["not"]; has {
		return predErrors(v, path+".not")
	}
	var errs []string
	field, _ := m["field"].(string)
	if field == "" {
		errs = append(errs, path+".field: missing string field")
	} else if forbidden[strings.SplitN(field, ".", 2)[0]] {
		errs = append(errs, fmt.Sprintf("%s: forbidden policy field '%s'", path, field))
	}
	if op, _ := m["op"].(string); !ops[op] {
		errs = append(errs, fmt.Sprintf("%s.op: invalid operator %v", path, m["op"]))
	}
	return errs
}

// PolicyErrors is every reason the document is refused at boot; none when it loads.
func PolicyErrors(doc any) []string {
	m, ok := doc.(map[string]any)
	if !ok {
		return []string{"policy document must be a JSON object"}
	}
	var errs []string
	if m["policyVersion"] != policyVersion {
		errs = append(errs, "policyVersion must equal '"+policyVersion+"'")
	}
	if d, ok := m["default"].(map[string]any); !ok || (d["disposition"] != "allow" && d["disposition"] != "deny") {
		errs = append(errs, "default.disposition must be 'allow' or 'deny'")
	}
	rules, ok := m["rules"].([]any)
	if !ok {
		return append(errs, "'rules' must be a list")
	}
	for i, r := range rules {
		rule, ok := r.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("rules[%d]: rule must be an object", i))
			continue
		}
		if h, _ := rule["hook"].(string); !hooks[h] {
			errs = append(errs, fmt.Sprintf("rules[%d].hook: unknown hook %v", i, rule["hook"]))
		}
		errs = append(errs, predErrors(rule["when"], fmt.Sprintf("rules[%d].when", i))...)
		then, ok := rule["then"].(map[string]any)
		if d, _ := then["disposition"].(string); !ok || !dispositions[d] {
			errs = append(errs, fmt.Sprintf("rules[%d].then.disposition must be one of allow, deny, ask", i))
		}
	}
	return errs
}

func lookup(ctx any, dotted string) (any, bool) {
	cur := ctx
	for _, part := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func holds(pred map[string]any, ctx map[string]any) bool {
	if l, ok := pred["all"].([]any); ok {
		for _, c := range l {
			if !holds(c.(map[string]any), ctx) {
				return false
			}
		}
		return true
	}
	if l, ok := pred["any"].([]any); ok {
		for _, c := range l {
			if holds(c.(map[string]any), ctx) {
				return true
			}
		}
		return false
	}
	if n, ok := pred["not"].(map[string]any); ok {
		return !holds(n, ctx)
	}
	op, _ := pred["op"].(string)
	field, _ := pred["field"].(string)
	val, found := lookup(ctx, field)
	switch op {
	case "exists":
		return found
	case "absent":
		return !found
	}
	if !found {
		return false
	}
	target := pred["value"]
	switch op {
	case "eq":
		return engine.JCS(val) == engine.JCS(target)
	case "ne":
		return engine.JCS(val) != engine.JCS(target)
	case "in", "notIn":
		l, ok := target.([]any)
		if !ok {
			return false
		}
		in := false
		for _, t := range l {
			if engine.JCS(t) == engine.JCS(val) {
				in = true
				break
			}
		}
		return in == (op == "in")
	case "prefix":
		s, ok1 := val.(string)
		p, ok2 := target.(string)
		return ok1 && ok2 && strings.HasPrefix(s, p)
	}
	return false
}

func str(m map[string]any, k, fallback string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return fallback
}

// decide is § 7.1: the first rule whose hook matches and whose when holds, else default.
func (v *Voter) decide(hook string, ctx map[string]any) (disposition, ruleID, reason string) {
	for _, r := range v.policy["rules"].([]any) {
		rule := r.(map[string]any)
		if rule["hook"] == hook && holds(rule["when"].(map[string]any), ctx) {
			then := rule["then"].(map[string]any)
			id := str(rule, "id", "")
			return then["disposition"].(string), id, str(then, "reason", id)
		}
	}
	d := v.policy["default"].(map[string]any)
	return d["disposition"].(string), "", str(d, "reason", "default")
}

// Vote answers one acsVote body with its signed acsVerdict.
func (v *Voter) Vote(acsVote any) (map[string]any, error) {
	in, ok := acsVote.(map[string]any)
	if !ok {
		return nil, &Error{Status: 400, Message: "acsVote must be an object"}
	}
	voteID, _ := in["voteId"].(string)
	hook, _ := in["hook"].(string)
	if voteID == "" || hook == "" {
		return nil, &Error{Status: 400, Message: "acsVote.voteId and acsVote.hook must be non-empty strings"}
	}
	obj := func(k string) map[string]any {
		if m, ok := in[k].(map[string]any); ok {
			return m
		}
		return map[string]any{}
	}
	ctx := map[string]any{"hook": hook, "request": obj("request"), "metadata": obj("metadata"), "caller": obj("caller")}
	uuid := v.instanceUUID()
	if uuid == "" {
		return nil, &Error{Status: 503, Message: "the instance has no UUID"}
	}
	disposition, ruleID, reason := v.decide(hook, ctx)
	verdict := "deny"
	if disposition == "allow" {
		verdict = "allow"
	}
	signed := map[string]any{
		"voteId":        voteID,
		"instanceUuid":  uuid,
		"corpusDigest":  v.digest,
		"contextDigest": sha256Hex(engine.JCS(ctx)),
		"verdict":       verdict,
		"chainHash":     sha256Hex(engine.JCS(map[string]any{"voteId": voteID, "hook": hook, "disposition": disposition, "ruleId": ruleID})),
	}
	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(engine.JCS(signed)))
	out := make(map[string]any, len(signed)+4)
	for k, val := range signed {
		out[k] = val
	}
	out["signature"] = hex.EncodeToString(mac.Sum(nil))
	out["disposition"] = disposition
	out["ruleId"] = ruleID
	out["reason"] = reason
	return out, nil
}
