package pe

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
	"github.com/jateeter/RealityEngine_GO/internal/lanetls"
)

const (
	ReA2aVersion    = "re-a2a-v0.1"
	A2aVersion      = "1.0.1"
	AcsVersion      = "0.1.5"
	PolicyVersion   = "re-a2a-policy-v0.1"
	ReExtensionURI  = "https://github.com/jateeter/RealityEngine_CI/blob/re-a2a-v0.1/docs/A2A_FRAMEWORK_SPEC.md"
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

var forbiddenPolicyFields = map[string]bool{
	"triggerConfig": true,
	"severity":      true,
	"paging":        true,
	"runbook":       true,
	"sla":           true,
	"slaSeconds":    true,
}

var validPolicyOps = map[string]bool{
	"eq": true, "ne": true, "in": true, "notIn": true, "prefix": true, "exists": true, "absent": true,
}

var hookAllowedDispositions = map[string]map[string]bool{
	"steps/sessionStart":                            {"allow": true, "deny": true},
	"steps/agentTrigger":                            {"allow": true, "deny": true, "ask": true, "defer": true},
	"steps/userMessage":                             {"allow": true, "deny": true, "modify": true, "ask": true},
	"steps/turnStart":                               {"allow": true, "deny": true, "ask": true, "defer": true},
	"steps/toolCallRequest":                         {"allow": true, "deny": true, "modify": true, "ask": true, "defer": true},
	"steps/toolCallResult":                          {"allow": true, "deny": true},
	"steps/agentResponse":                           {"allow": true, "deny": true},
	"steps/memoryStore":                             {"allow": true, "deny": true},
	"steps/turnEnd":                                 {"allow": true},
	"steps/sessionEnd":                              {"allow": true},
	"protocols/MCP/initialize":                      {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/resources/list":                  {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/resources/read":                  {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/prompts/list":                    {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/prompts/get":                     {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/notifications/resources/updated": {"allow": true, "deny": true, "ask": true},
	"protocols/MCP/notifications/progress":          {"allow": true, "deny": true, "ask": true},
}

var immutableModifyPrefixes = map[string]bool{
	"values": true, "sourceMappingId": true, "region": true, "ttl": true, "ttlMs": true, "target": true, "extension": true,
}

var mutableModifyPrefixes = map[string]bool{
	"prompt": true, "metadata": true, "toolArgs": true,
}

// ── K8 Crypto & Audit Chain ─────────────────────────────────────────────────

func SHA256JCS(v any) string {
	return engine.SHA256Hex([]byte(engine.JCS(v)))
}

func hmacSHA256Raw(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func HMACSHA256JCS(key []byte, v any) string {
	return hex.EncodeToString(hmacSHA256Raw(key, []byte(engine.JCS(v))))
}

func ConstantTimeHexEqual(a, b string) bool {
	al := []byte(strings.ToLower(a))
	bl := []byte(strings.ToLower(b))
	return len(al) == len(bl) && subtle.ConstantTimeCompare(al, bl) == 1
}

func HKDFSHA256(ikm, info []byte, length int, salt []byte) []byte {
	actualSalt := salt
	if len(actualSalt) == 0 {
		actualSalt = make([]byte, 32)
	}
	prk := hmacSHA256Raw(actualSalt, ikm)
	var okm, prev []byte
	for counter := byte(1); len(okm) < length; counter++ {
		input := make([]byte, 0, len(prev)+len(info)+1)
		input = append(input, prev...)
		input = append(input, info...)
		input = append(input, counter)
		prev = hmacSHA256Raw(prk, input)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

func DeriveA2ASessionKey(masterKey []byte, sessionID string) []byte {
	info := []byte(ReA2aVersion + ":session:" + sessionID)
	return HKDFSHA256(masterKey, info, 32, nil)
}

func SignInstanceVerdict(instanceKey []byte, votePayload map[string]any) string {
	canonical := map[string]any{
		"voteId":        votePayload["voteId"],
		"instanceUuid":  votePayload["instanceUuid"],
		"corpusDigest":  votePayload["corpusDigest"],
		"contextDigest": votePayload["contextDigest"],
		"verdict":       votePayload["verdict"],
		"chainHash":     votePayload["chainHash"],
	}
	return HMACSHA256JCS(instanceKey, canonical)
}

func VerifyInstanceVerdict(instanceKey []byte, votePayload map[string]any, sigHex string) bool {
	return ConstantTimeHexEqual(SignInstanceVerdict(instanceKey, votePayload), sigHex)
}

func BuildA2AAuditChain(steps []map[string]any, sessionKey []byte) []map[string]any {
	prev := GenesisPrevHash
	chain := make([]map[string]any, 0, len(steps))
	for seq, step := range steps {
		reqPayload := step["requestPayload"]
		if reqPayload == nil {
			reqPayload = map[string]any{}
		}
		reqHash := SHA256JCS(reqPayload)
		entryVal, ok := step["entry"].(map[string]any)
		if !ok {
			entryVal = map[string]any{}
		}
		reason, _ := step["reason"].(string)
		record := map[string]any{
			"seq":          seq,
			"prevHash":     prev,
			"requestHash":  reqHash,
			"hook":         step["hook"],
			"disposition":  step["disposition"],
			"reason":       reason,
			"policyDigest": step["policyDigest"],
			"klineRef":     step["klineRef"],
			"clock":        step["clock"],
			"entry":        entryVal,
		}
		chainHash := SHA256JCS(record)
		full := make(map[string]any, len(record)+2)
		for k, v := range record {
			full[k] = v
		}
		full["chainHash"] = chainHash
		if len(sessionKey) > 0 {
			full["signature"] = HMACSHA256JCS(sessionKey, record)
		}
		chain = append(chain, full)
		prev = chainHash
	}
	return chain
}

func VerifyA2AAuditChain(entries []map[string]any, sessionKey []byte) []string {
	var errors []string
	expectedPrev := GenesisPrevHash
	coreKeys := []string{
		"seq", "prevHash", "requestHash", "hook", "disposition",
		"reason", "policyDigest", "klineRef", "clock", "entry",
	}
	for idx, item := range entries {
		seqVal, ok := toInt64(item["seq"])
		if !ok || seqVal != int64(idx) {
			errors = append(errors, fmt.Sprintf("entry[%d]: seq mismatch", idx))
		}
		if s, _ := item["prevHash"].(string); s != expectedPrev {
			errors = append(errors, fmt.Sprintf("entry[%d]: prevHash mismatch", idx))
		}
		core := map[string]any{}
		for _, k := range coreKeys {
			if v, exists := item[k]; exists {
				core[k] = v
			}
		}
		computed := SHA256JCS(core)
		if s, _ := item["chainHash"].(string); s != computed {
			errors = append(errors, fmt.Sprintf("entry[%d]: chainHash mismatch", idx))
		}
		if len(sessionKey) > 0 {
			sig, _ := item["signature"].(string)
			if !ConstantTimeHexEqual(sig, HMACSHA256JCS(sessionKey, core)) {
				errors = append(errors, fmt.Sprintf("entry[%d]: invalid HMAC signature", idx))
			}
		}
		expectedPrev = computed
	}
	return errors
}

// ── K7 Governance Policy Evaluator ──────────────────────────────────────────

type A2AReplayCache struct {
	requestIds map[string]bool
	nonces     map[string]bool
}

func NewA2AReplayCache() *A2AReplayCache {
	return &A2AReplayCache{
		requestIds: map[string]bool{},
		nonces:     map[string]bool{},
	}
}

func rootSegment(dotted string) string {
	if idx := strings.IndexByte(dotted, '.'); idx >= 0 {
		return dotted[:idx]
	}
	return dotted
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	}
	return 0, false
}

func toAnySlice(v any) ([]any, bool) {
	switch arr := v.(type) {
	case []any:
		return arr, true
	case []string:
		out := make([]any, len(arr))
		for i, s := range arr {
			out[i] = s
		}
		return out, true
	case []map[string]any:
		out := make([]any, len(arr))
		for i, m := range arr {
			out[i] = m
		}
		return out, true
	}
	return nil, false
}

func deepCloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCloneAny(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCloneAny(val)
		}
		return out
	default:
		return v
	}
}

func validatePredicate(node any, path string, errors *[]string) {
	obj, ok := node.(map[string]any)
	if !ok || len(obj) == 0 {
		*errors = append(*errors, path+": predicate must be a non-empty object")
		return
	}
	if allNode, has := obj["all"]; has {
		arr, ok := toAnySlice(allNode)
		if !ok {
			*errors = append(*errors, path+".all: must be a list")
		} else {
			for i, ch := range arr {
				validatePredicate(ch, fmt.Sprintf("%s.all[%d]", path, i), errors)
			}
		}
		return
	}
	if anyNode, has := obj["any"]; has {
		arr, ok := toAnySlice(anyNode)
		if !ok {
			*errors = append(*errors, path+".any: must be a list")
		} else {
			for i, ch := range arr {
				validatePredicate(ch, fmt.Sprintf("%s.any[%d]", path, i), errors)
			}
		}
		return
	}
	if notNode, has := obj["not"]; has {
		validatePredicate(notNode, path+".not", errors)
		return
	}
	field, _ := obj["field"].(string)
	op, _ := obj["op"].(string)
	if field == "" {
		*errors = append(*errors, path+".field: missing string field")
		return
	}
	if forbiddenPolicyFields[rootSegment(field)] {
		*errors = append(*errors, fmt.Sprintf("%s: forbidden policy field '%s'", path, field))
	}
	if !validPolicyOps[op] {
		*errors = append(*errors, fmt.Sprintf("%s.op: invalid operator '%s'", path, op))
	}
}

func ValidateA2APolicy(policy any, allowRuntimeModifyCheck bool) []string {
	var errors []string
	obj, ok := policy.(map[string]any)
	if !ok || obj == nil {
		return []string{"policy document must be a JSON object"}
	}
	if pv, _ := obj["policyVersion"].(string); pv != PolicyVersion {
		errors = append(errors, fmt.Sprintf("policyVersion must equal '%s'", PolicyVersion))
	}
	def, ok := obj["default"].(map[string]any)
	if !ok {
		errors = append(errors, "missing mandatory 'default' block")
	} else {
		disp, _ := def["disposition"].(string)
		if disp != "allow" && disp != "deny" {
			errors = append(errors, "default.disposition must be 'allow' or 'deny'")
		}
	}
	rulesRaw, ok := toAnySlice(obj["rules"])
	if !ok {
		errors = append(errors, "'rules' must be a list")
		return errors
	}
	for idx, rRaw := range rulesRaw {
		prefix := fmt.Sprintf("rules[%d]", idx)
		rule, ok := rRaw.(map[string]any)
		if !ok {
			errors = append(errors, prefix+": rule must be an object")
			continue
		}
		hook, _ := rule["hook"].(string)
		allowed := hookAllowedDispositions[hook]
		if allowed == nil {
			errors = append(errors, fmt.Sprintf("%s.hook: unknown hook '%s'", prefix, hook))
		}
		validatePredicate(rule["when"], prefix+".when", &errors)
		then, ok := rule["then"].(map[string]any)
		if !ok {
			errors = append(errors, prefix+".then: must be an object")
			continue
		}
		disp, _ := then["disposition"].(string)
		if allowed != nil && !allowed[disp] {
			if !(allowRuntimeModifyCheck && disp == "modify") {
				errors = append(errors, fmt.Sprintf("%s.then.disposition: '%s' not allowed on '%s'", prefix, disp, hook))
			}
		}
		if disp == "modify" && !allowRuntimeModifyCheck {
			if redacts, ok := toAnySlice(then["redact"]); ok {
				for _, rpRaw := range redacts {
					rp, _ := rpRaw.(string)
					root := rootSegment(rp)
					if immutableModifyPrefixes[root] || !mutableModifyPrefixes[root] {
						errors = append(errors, fmt.Sprintf("%s.then.redact: path '%s' violates modify invariance", prefix, rp))
					}
				}
			}
		}
	}
	return errors
}

func PolicyDigest(policy any) string {
	return SHA256JCS(policy)
}

func lookupPath(payload any, dotted string) (any, bool) {
	cur := payload
	for _, part := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func evalPredicate(pred any, payload any) (bool, error) {
	obj, ok := pred.(map[string]any)
	if !ok {
		return false, fmt.Errorf("predicate must be object")
	}
	if allRaw, has := obj["all"]; has {
		arr, ok := toAnySlice(allRaw)
		if !ok {
			return false, fmt.Errorf("all must be list")
		}
		for _, ch := range arr {
			ok, err := evalPredicate(ch, payload)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	if anyRaw, has := obj["any"]; has {
		arr, ok := toAnySlice(anyRaw)
		if !ok {
			return false, fmt.Errorf("any must be list")
		}
		for _, ch := range arr {
			ok, err := evalPredicate(ch, payload)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	}
	if notRaw, has := obj["not"]; has {
		ok, err := evalPredicate(notRaw, payload)
		return !ok, err
	}
	field, _ := obj["field"].(string)
	if forbiddenPolicyFields[rootSegment(field)] {
		return false, fmt.Errorf("forbidden field %s", field)
	}
	op, _ := obj["op"].(string)
	val, found := lookupPath(payload, field)
	if op == "exists" {
		return found, nil
	}
	if op == "absent" {
		return !found, nil
	}
	if !found {
		return false, nil
	}
	target := obj["value"]
	switch op {
	case "eq":
		return engine.JCS(val) == engine.JCS(target), nil
	case "ne":
		return engine.JCS(val) != engine.JCS(target), nil
	case "in":
		arr, ok := toAnySlice(target)
		if !ok {
			return false, nil
		}
		cv := engine.JCS(val)
		for _, it := range arr {
			if engine.JCS(it) == cv {
				return true, nil
			}
		}
		return false, nil
	case "notIn":
		arr, ok := toAnySlice(target)
		if !ok {
			return false, nil
		}
		cv := engine.JCS(val)
		for _, it := range arr {
			if engine.JCS(it) == cv {
				return false, nil
			}
		}
		return true, nil
	case "prefix":
		vs, ok1 := val.(string)
		ts, ok2 := target.(string)
		return ok1 && ok2 && strings.HasPrefix(vs, ts), nil
	default:
		return false, fmt.Errorf("unsupported op %s", op)
	}
}

func redactPath(payload map[string]any, dotted string) {
	parts := strings.Split(dotted, ".")
	cur := payload
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur[parts[i]].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	last := parts[len(parts)-1]
	if _, exists := cur[last]; exists {
		cur[last] = "[REDACTED]"
	}
}

func makeDenyRecord(hook, reason, digest, requestID, sessionID string, clock map[string]any) map[string]any {
	return map[string]any{
		"hook":         hook,
		"disposition":  "deny",
		"reason":       reason,
		"policyDigest": digest,
		"requestId":    requestID,
		"sessionId":    sessionID,
		"clock":        clock,
	}
}

func nonEmptyString(m map[string]any, key, fallback string) string {
	if s, ok := m[key].(string); ok && s != "" {
		return s
	}
	return fallback
}

func EvaluateA2APolicy(
	policy map[string]any,
	hook string,
	payload map[string]any,
	clock map[string]any,
	replayCache *A2AReplayCache,
	nowMillis *int64,
	skewMS int64,
	deferMaxMS int64,
	simulateError string,
) (map[string]any, map[string]any) {
	if clock == nil {
		clock = map[string]any{"instance": "test-instance", "lamport": 1, "step": 0}
	}
	if skewMS <= 0 {
		skewMS = 30000
	}
	if deferMaxMS <= 0 {
		deferMaxMS = 86400000
	}
	reqObj, _ := payload["request"].(map[string]any)
	reqSrc := reqObj
	if len(reqSrc) == 0 {
		reqSrc = payload
	}
	requestID := nonEmptyString(reqSrc, "requestId", nonEmptyString(payload, "requestId", "missing-request-id"))
	sessionID := nonEmptyString(reqSrc, "sessionId", nonEmptyString(payload, "sessionId", "missing-session-id"))
	effPayload, _ := deepCloneAny(payload).(map[string]any)
	if effPayload == nil {
		effPayload = map[string]any{}
	}

	if policy == nil {
		return makeDenyRecord(hook, "missing_policy_fail_closed", GenesisPrevHash, requestID, sessionID, clock), effPayload
	}
	digest := PolicyDigest(policy)
	if simulateError != "" {
		return makeDenyRecord(hook, simulateError, digest, requestID, sessionID, clock), effPayload
	}
	if len(ValidateA2APolicy(policy, true)) > 0 {
		return makeDenyRecord(hook, "invalid_policy_fail_closed", digest, requestID, sessionID, clock), effPayload
	}

	if replayCache != nil {
		nonce, _ := reqSrc["nonce"].(string)
		if nowMillis != nil {
			if ts, ok := toInt64(reqSrc["timestampMs"]); ok {
				diff := *nowMillis - ts
				if diff < 0 {
					diff = -diff
				}
				if diff > skewMS {
					return makeDenyRecord(hook, "clock_skew", digest, requestID, sessionID, clock), effPayload
				}
			}
		}
		reqKey := sessionID + ":" + requestID
		nonceKey := sessionID + ":" + nonce
		if replayCache.requestIds[reqKey] || (nonce != "" && replayCache.nonces[nonceKey]) {
			return makeDenyRecord(hook, "replay_detected", digest, requestID, sessionID, clock), effPayload
		}
		replayCache.requestIds[reqKey] = true
		if nonce != "" {
			replayCache.nonces[nonceKey] = true
		}
	}

	var matchedThen map[string]any
	rulesRaw, _ := toAnySlice(policy["rules"])
	for _, rRaw := range rulesRaw {
		rule, ok := rRaw.(map[string]any)
		if !ok {
			continue
		}
		if rh, _ := rule["hook"].(string); rh != hook {
			continue
		}
		matched, err := evalPredicate(rule["when"], effPayload)
		if err != nil {
			return makeDenyRecord(hook, "evaluation_error_fail_closed", digest, requestID, sessionID, clock), effPayload
		}
		if matched {
			matchedThen, _ = rule["then"].(map[string]any)
			break
		}
	}

	decisionSrc := matchedThen
	if decisionSrc == nil {
		decisionSrc, _ = policy["default"].(map[string]any)
	}
	disp, _ := decisionSrc["disposition"].(string)
	reason, _ := decisionSrc["reason"].(string)

	allowed := hookAllowedDispositions[hook]
	if disp == "modify" {
		if allowed == nil || !allowed["modify"] {
			return makeDenyRecord(hook, "modify_unsupported", digest, requestID, sessionID, clock), effPayload
		}
		if redacts, ok := toAnySlice(decisionSrc["redact"]); ok {
			for _, rpRaw := range redacts {
				rp, _ := rpRaw.(string)
				root := rootSegment(rp)
				if immutableModifyPrefixes[root] || !mutableModifyPrefixes[root] {
					return makeDenyRecord(hook, "modify_immutable_field_refused", digest, requestID, sessionID, clock), effPayload
				}
				redactPath(effPayload, rp)
			}
		}
	}

	rec := map[string]any{
		"hook":         hook,
		"disposition":  disp,
		"reason":       reason,
		"policyDigest": digest,
		"requestId":    requestID,
		"sessionId":    sessionID,
		"clock":        clock,
	}
	if disp == "defer" {
		rawDefer := deferMaxMS
		if d, ok := toInt64(decisionSrc["deferMs"]); ok {
			rawDefer = d
		}
		if rawDefer > deferMaxMS {
			rawDefer = deferMaxMS
		}
		rec["deferMs"] = rawDefer
	}
	return rec, effPayload
}

// ── In-Process K2 A2A Service ───────────────────────────────────────────────

type originAttribution struct {
	foreignOrigin  bool
	originInstance string
	originUUID     string
	agentSub       string
	errMsg         string
}

type a2aService struct {
	mu                  sync.Mutex
	instanceUUID        string
	listenPort          int
	enabled             bool
	directoryPath       string
	directoryCount      int
	directoryAgents     map[string]map[string]any
	policy              map[string]any
	policyError         string
	policyDigest        string
	masterKey           []byte
	replayCache         *A2AReplayCache
	sessionChains       map[string][]map[string]any
	asks                map[string]map[string]any
	askOrder            []string
	tasks               map[string]map[string]any
	taskOrder           []string
	inboundFrames       map[string]map[string]any
	inboundFrameOrder   []string
	seqCounter          int64
	dispatchesTotal     int64
	dispatchesDelivered int64
	dispatchesParked    int64
	dispatchesFailed    int64
	ingressTotal        int64
	ingressCommitted    int64
	commitsAllowed      int64
	commitsDenied       int64
	decisionsAllow      int64
	decisionsAsk        int64
	decisionsDeny       int64
	mcpCallsTotal       int64
}

func defaultA2APolicy() map[string]any {
	return map[string]any{
		"policyVersion": PolicyVersion,
		"default":       map[string]any{"disposition": "allow", "reason": "default-allow"},
		"rules": []any{
			map[string]any{
				"id":   "ask-trigger-approval",
				"hook": "steps/agentTrigger",
				"when": map[string]any{
					"field": "extension.dispatch.requiresApproval",
					"op":    "eq",
					"value": true,
				},
				"then": map[string]any{
					"disposition": "ask",
					"reason":      "requires-distinct-approver",
				},
			},
			map[string]any{
				"id":   "ask-explicit-approval",
				"hook": "steps/userMessage",
				"when": map[string]any{
					"field": "extension.dispatch.requiresApproval",
					"op":    "eq",
					"value": true,
				},
				"then": map[string]any{
					"disposition": "ask",
					"reason":      "requires-distinct-approver",
				},
			},
			map[string]any{
				"id":   "ask-explicit-tool-approval",
				"hook": "steps/toolCallRequest",
				"when": map[string]any{
					"field": "extension.dispatch.requiresApproval",
					"op":    "eq",
					"value": true,
				},
				"then": map[string]any{
					"disposition": "ask",
					"reason":      "requires-distinct-approver",
				},
			},
		},
	}
}

func newA2AServiceFromEnv(instanceUUID string, port int) *a2aService {
	s := &a2aService{
		instanceUUID:    instanceUUID,
		listenPort:      port,
		enabled:         true,
		replayCache:     NewA2AReplayCache(),
		directoryAgents: map[string]map[string]any{},
		sessionChains:   map[string][]map[string]any{},
		asks:            map[string]map[string]any{},
		tasks:           map[string]map[string]any{},
		inboundFrames:   map[string]map[string]any{},
	}
	en := strings.ToLower(os.Getenv("RE_A2A_ENABLED"))
	if en == "false" || en == "0" || en == "off" || en == "no" {
		s.enabled = false
	}
	if keyPath := os.Getenv("RE_A2A_SIGNING_KEY_FILE"); keyPath != "" {
		if raw, err := os.ReadFile(keyPath); err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if len(trimmed) == 64 {
				if decoded, err := hex.DecodeString(trimmed); err == nil {
					s.masterKey = decoded
				}
			}
			if len(s.masterKey) == 0 && len(raw) > 0 {
				sum := sha256.Sum256(raw)
				s.masterKey = sum[:]
			}
		}
	}
	if len(s.masterKey) == 0 {
		s.masterKey = make([]byte, 32)
		_, _ = rand.Read(s.masterKey)
	}
	if polPath := os.Getenv("RE_A2A_POLICY_PATH"); polPath != "" {
		if raw, err := os.ReadFile(polPath); err != nil {
			s.policyError = err.Error()
		} else {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				s.policyError = err.Error()
			} else if errs := ValidateA2APolicy(doc, false); len(errs) > 0 {
				s.policyError = errs[0]
			} else {
				s.policy = doc
				s.policyDigest = PolicyDigest(doc)
			}
		}
	} else {
		def := defaultA2APolicy()
		s.policy = def
		s.policyDigest = PolicyDigest(def)
	}
	s.loadDirectory()
	return s
}

func (s *a2aService) loadDirectory() {
	s.loadDirectoryFromPath("")
}

func (s *a2aService) loadDirectoryFromPath(overridePath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if overridePath != "" {
		s.directoryPath = overridePath
	} else {
		s.directoryPath = envOr("RE_A2A_DIRECTORY_PATH", envOr("INTEGRATIONS_CONFIG", "config/integrations.json"))
	}
	s.directoryAgents = map[string]map[string]any{}
	s.directoryCount = 0
	raw, err := os.ReadFile(s.directoryPath)
	if err != nil {
		return
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	if a2aSec, ok := doc["a2a"].(map[string]any); ok {
		if agents, ok := a2aSec["agents"].(map[string]any); ok {
			for k, v := range agents {
				if vm, ok := v.(map[string]any); ok && k != "" {
					s.directoryAgents[k] = vm
				}
			}
		}
	}
	if agents, ok := doc["a2aAgents"].(map[string]any); ok {
		for k, v := range agents {
			if vm, ok := v.(map[string]any); ok && k != "" {
				if _, exists := s.directoryAgents[k]; !exists {
					s.directoryAgents[k] = vm
				}
			}
		}
	} else if arr, ok := toAnySlice(doc["a2aAgents"]); ok {
		for _, item := range arr {
			if em, ok := item.(map[string]any); ok {
				key := nonEmptyString(em, "agentId", nonEmptyString(em, "id", nonEmptyString(em, "name", "")))
				if key != "" {
					if _, exists := s.directoryAgents[key]; !exists {
						s.directoryAgents[key] = em
					}
				}
			}
		}
	}
	if arr, ok := toAnySlice(doc["integrations"]); ok {
		for _, item := range arr {
			if em, ok := item.(map[string]any); ok {
				typ, _ := em["type"].(string)
				proto, _ := em["protocol"].(string)
				a2aBlock, hasA2aBlock := em["a2a"].(map[string]any)
				key := nonEmptyString(em, "a2aAgentId", nonEmptyString(em, "agentId", nonEmptyString(em, "id", nonEmptyString(em, "name", ""))))
				if key != "" && (typ == "a2a" || proto == "a2a" || hasA2aBlock) {
					if _, exists := s.directoryAgents[key]; !exists {
						if hasA2aBlock {
							s.directoryAgents[key] = a2aBlock
						} else {
							s.directoryAgents[key] = em
						}
					}
				}
			}
		}
	}
	s.directoryCount = len(s.directoryAgents)
}

func (s *a2aService) resolveAgent(agentID string) (map[string]any, bool) {
	if agentID == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.directoryAgents[agentID]
	if !ok {
		return nil, false
	}
	cloned, _ := deepCloneAny(v).(map[string]any)
	return cloned, true
}

func (s *a2aService) agentCard(baseURL string) map[string]any {
	url := baseURL
	if url == "" {
		url = fmt.Sprintf("https://127.0.0.1:%d", s.listenPort)
	}
	return map[string]any{
		"name":            "RealityEngine Perception Engine (Go)",
		"description":     "Governed RealityEngine A2A v1.0.1 / OWASP ACS 0.1.5 perception endpoint",
		"url":             url,
		"version":         A2aVersion,
		"protocolVersion": "1.0",
		"instanceUuid":    s.instanceUUID,
		"capabilities": map[string]any{
			"streaming":         false,
			"pushNotifications": false,
			"extensions": []any{
				map[string]any{
					"uri":         ReExtensionURI,
					"description": "RealityEngine re-a2a-v0.1 frame, governance, and audit extension",
					"required":    true,
				},
			},
		},
		"defaultInputModes":  []any{"application/json"},
		"defaultOutputModes": []any{"application/json"},
		"skills": []any{
			map[string]any{
				"id":          "perception-dispatch",
				"name":        "Perception Dispatch & Ingress",
				"description": "Governed A2A dispatch and completion ingress",
			},
		},
	}
}

// recordDispositionLocked counts one policy evaluation by its disposition
// (SURFACE_SPEC "A2A Framework Surface", telemetry; #1226). defer and modify
// count in none of the three. The caller holds s.mu.
func (s *a2aService) recordDispositionLocked(decision map[string]any) {
	switch decision["disposition"] {
	case "allow":
		s.decisionsAllow++
	case "ask":
		s.decisionsAsk++
	case "deny":
		s.decisionsDeny++
	}
}

func (s *a2aService) statusJSON() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	part := "active"
	if !s.enabled {
		part = "not-active"
	}
	var pd any
	if s.policyDigest != "" {
		pd = s.policyDigest
	}
	agentNames := make([]string, 0, len(s.directoryAgents))
	for k := range s.directoryAgents {
		agentNames = append(agentNames, k)
	}
	sort.Strings(agentNames)
	out := map[string]any{
		"participation": part,
		"enabled":       s.enabled,
		"reA2aVersion":  ReA2aVersion,
		"a2aVersion":    A2aVersion,
		"acsVersion":    AcsVersion,
		"policyDigest":  pd,
		"directory": map[string]any{
			"path":       s.directoryPath,
			"agentCount": s.directoryCount,
			"agents":     agentNames,
		},
		"openSessions": len(s.sessionChains),
		"telemetry": map[string]any{
			"dispatchesTotal":     s.dispatchesTotal,
			"dispatchesDelivered": s.dispatchesDelivered,
			"dispatchesParked":    s.dispatchesParked,
			"dispatchesFailed":    s.dispatchesFailed,
			"ingressTotal":        s.ingressTotal,
			"ingressCommitted":    s.ingressCommitted,
			"mcpCallsTotal":       s.mcpCallsTotal,
			"commitsAllowed":      s.commitsAllowed,
			"commitsDenied":       s.commitsDenied,
			"decisionsAllow":      s.decisionsAllow,
			"decisionsAsk":        s.decisionsAsk,
			"decisionsDeny":       s.decisionsDeny,
		},
		"agbom": map[string]any{
			"reA2aVersion": ReA2aVersion,
			"a2aVersion":   A2aVersion,
			"acsVersion":   AcsVersion,
			"mcpWrapped":   true,
			"tlsProfile":   "TLSv1.3",
			// The transport profile id, beside the negotiated protocol above.
			"boundaryTlsProfile": "re-transport-2026.11",
			"directoryAgents":    agentNames,
			"policyDigest":       pd,
		},
		"instanceUuid": s.instanceUUID,
	}
	// Present only when a configured policy failed to load, never null (#1226).
	if s.policyError != "" {
		out["policyError"] = s.policyError
	}
	return out
}

func (s *a2aService) listAsks(statusFilter string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := make([]any, 0, len(s.askOrder))
	for _, id := range s.askOrder {
		ask, ok := s.asks[id]
		if !ok {
			continue
		}
		if statusFilter != "" {
			if st, _ := ask["status"].(string); st != statusFilter {
				continue
			}
		}
		items = append(items, deepCloneAny(ask))
	}
	return map[string]any{"asks": items}
}

func (s *a2aService) appendSessionAuditLocked(
	sessionID, hook string,
	reqPayload any,
	decision map[string]any,
	clock map[string]any,
) map[string]any {
	chain := s.sessionChains[sessionID]
	seq := len(chain)
	prevHash := GenesisPrevHash
	if seq > 0 {
		if ph, ok := chain[seq-1]["chainHash"].(string); ok && ph != "" {
			prevHash = ph
		}
	}
	reqHash := SHA256JCS(reqPayload)
	pd, _ := decision["policyDigest"].(string)
	if pd == "" {
		pd = GenesisPrevHash
	}
	reason, _ := decision["reason"].(string)
	record := map[string]any{
		"seq":          seq,
		"prevHash":     prevHash,
		"requestHash":  reqHash,
		"hook":         hook,
		"disposition":  decision["disposition"],
		"reason":       reason,
		"policyDigest": pd,
		"klineRef":     nil,
		"clock":        clock,
		"entry":        map[string]any{"requestId": decision["requestId"]},
	}
	chainHash := SHA256JCS(record)
	sessionKey := DeriveA2ASessionKey(s.masterKey, sessionID)
	full, _ := deepCloneAny(record).(map[string]any)
	full["chainHash"] = chainHash
	full["signature"] = HMACSHA256JCS(sessionKey, record)
	s.sessionChains[sessionID] = append(chain, full)
	return full
}

var forbiddenExtensionKeys = map[string]struct{}{
	"token": {}, "bearertoken": {}, "bearer_token": {}, "bearer-token": {},
	"accesstoken": {}, "access_token": {}, "access-token": {}, "authorization": {},
	"aauthtoken": {}, "aauth_token": {}, "aauth-token": {},
	"aauthaccess": {}, "aauth_access": {}, "aauth-access": {},
	"signature-key": {}, "signaturekey": {}, "signature_key": {},
	"signature-input": {}, "signatureinput": {}, "signature_input": {},
	"privatekey": {}, "private_key": {},
}

func isWordASCII(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isB64uASCII(b byte) bool {
	return isWordASCII(b) || b == '-'
}

func containsCompactJWT(s string) bool {
	n := len(s)
	for i := 0; i+7 < n; i++ {
		if s[i] != 'e' || s[i+1] != 'y' || s[i+2] != 'J' {
			continue
		}
		if i > 0 && isWordASCII(s[i-1]) {
			continue
		}
		p := i + 3
		p1 := p
		for p < n && isB64uASCII(s[p]) {
			p++
		}
		if p == p1 || p >= n || s[p] != '.' {
			continue
		}
		p++
		p2 := p
		for p < n && isB64uASCII(s[p]) {
			p++
		}
		if p == p2 || p >= n || s[p] != '.' {
			continue
		}
		p++
		p3 := p
		for p < n && isB64uASCII(s[p]) {
			p++
		}
		if p == p3 {
			continue
		}
		if p == n || !isB64uASCII(s[p]) {
			return true
		}
	}
	return false
}

// lowerASCII folds ASCII A-Z to a-z only; non-ASCII UTF-8 bytes are untouched (CI#1270).
func lowerASCII(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

func containsForbiddenTokenKey(node any) bool {
	if s, ok := node.(string); ok {
		if containsCompactJWT(s) {
			return true
		}
		low := lowerASCII(s)
		return strings.Contains(low, "bearer ") || strings.Contains(low, "sig=jwt;")
	}
	if arr, ok := toAnySlice(node); ok {
		for _, it := range arr {
			if containsForbiddenTokenKey(it) {
				return true
			}
		}
		return false
	}
	m, ok := node.(map[string]any)
	if !ok {
		return false
	}
	if _, hasKty := m["kty"]; hasKty {
		if _, hasD := m["d"]; hasD {
			return true
		}
	}
	for k, v := range m {
		if _, forbidden := forbiddenExtensionKeys[lowerASCII(k)]; forbidden {
			return true
		}
		if containsForbiddenTokenKey(v) {
			return true
		}
	}
	return false
}

func jsonRPCError(id any, code int, msg string, data map[string]any) map[string]any {
	errObj := map[string]any{"code": code, "message": msg}
	if data != nil {
		errObj["data"] = data
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": errObj}
}

func jsonRPCOK(id any, res map[string]any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": res}
}

func (s *a2aService) resolveAsk(askID string, body map[string]any, onDispatch func(string, string)) (int, map[string]any) {
	if body == nil {
		return 400, map[string]any{"error": "ask resolution body must be a JSON object"}
	}
	decision, _ := body["decision"].(string)
	approver, _ := body["approver"].(string)
	resReason, _ := body["reason"].(string)
	if (decision != "approve" && decision != "deny") || approver == "" {
		return 400, map[string]any{"error": "decision ('approve'|'deny') and non-empty approver are required"}
	}

	var updated map[string]any
	var dispatchID string
	s.mu.Lock()
	ask, ok := s.asks[askID]
	if !ok {
		s.mu.Unlock()
		return 404, map[string]any{"error": "Ask not found"}
	}
	if st, _ := ask["status"].(string); st != "pending" {
		s.mu.Unlock()
		return 409, map[string]any{"error": "Ask already resolved"}
	}
	if prep, _ := ask["preparer"].(string); approver == prep {
		s.mu.Unlock()
		return 403, map[string]any{"error": "approver must differ from preparer"}
	}
	nextStatus := "denied"
	auditDisp := "deny"
	if decision == "approve" {
		nextStatus = "approved"
		auditDisp = "allow"
	}
	ask["status"] = nextStatus
	ask["approver"] = approver
	ask["resolvedAt"] = nowMS()
	if resReason != "" {
		ask["resolutionReason"] = resReason
	}
	sessionID, _ := ask["sessionId"].(string)
	dispatchID, _ = ask["dispatchId"].(string)
	s.seqCounter++
	seq := s.seqCounter
	clock := map[string]any{"instance": s.instanceUUID, "lamport": seq, "step": seq}
	reasonStr := resReason
	if reasonStr == "" {
		reasonStr = decision
	}
	pd := s.policyDigest
	if pd == "" {
		pd = GenesisPrevHash
	}
	s.appendSessionAuditLocked(sessionID, "steps/askResolution", body, map[string]any{
		"hook": "steps/askResolution", "disposition": auditDisp, "reason": reasonStr,
		"policyDigest": pd, "requestId": askID, "sessionId": sessionID, "clock": clock,
	}, clock)
	updated, _ = deepCloneAny(ask).(map[string]any)
	s.mu.Unlock()

	if onDispatch != nil && dispatchID != "" {
		st := "failed"
		if decision == "approve" {
			st = "unparked"
		}
		onDispatch(dispatchID, st)
	}
	return 200, map[string]any{"success": true, "ask": updated}
}

func validateFrameProfile(ext map[string]any) string {
	profileVal, hasProfile := ext["profile"]
	hasFrameProfile := false
	if ps, ok := profileVal.(string); ok && ps == "frame" {
		hasFrameProfile = true
	} else if arr, ok := toAnySlice(profileVal); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && s == "frame" {
				hasFrameProfile = true
				break
			}
		}
	}
	frameRaw, hasFrameObj := ext["frame"]
	if !hasProfile && !hasFrameObj {
		return ""
	}
	if !hasFrameProfile && !hasFrameObj {
		return ""
	}
	frame, ok := frameRaw.(map[string]any)
	if !ok {
		return "frame extension profile requires extension.frame object"
	}
	assetID, _ := frame["assetId"].(string)
	cont, _ := frame["continuation"].(map[string]any)
	contID, _ := cont["continuationId"].(string)
	if assetID == "" || contID == "" {
		return "frame extension profile requires frame.assetId and frame.continuation.continuationId"
	}
	return ""
}

func extractCommitValues(msg map[string]any) (map[string]any, bool) {
	parts, ok := toAnySlice(msg["parts"])
	if !ok {
		return nil, false
	}
	for _, item := range parts {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		data, ok := pm["data"].(map[string]any)
		if !ok {
			continue
		}
		if vals, ok := data["values"].(map[string]any); ok {
			return vals, true
		}
	}
	return nil, false
}

func tlsProfileActiveFromEnv() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("RE_TLS")), "on") {
		return true
	}
	if strings.TrimSpace(os.Getenv("RE_TLS_CA")) != "" || strings.TrimSpace(os.Getenv("RE_TLS_CERT")) != "" {
		return true
	}
	return false
}

func defaultHTTPTransport(targetURL string, headers map[string]string, rpc map[string]any) (map[string]any, error) {
	mat, err := lanetls.FromEnvironment()
	if err != nil {
		return nil, fmt.Errorf("tls_profile_violation: %w", err)
	}
	var tlsCfg *tls.Config
	if mat != nil {
		tlsCfg, err = mat.Client()
		if err != nil {
			return nil, fmt.Errorf("tls_profile_violation: %w", err)
		}
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	if mat != nil {
		// On the lane, through the egress relay (RealityEngine_GO#76).
		if err := lanetls.UseEgress(tr); err != nil {
			return nil, fmt.Errorf("tls_profile_violation: %w", err)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	rawReq, err := json.Marshal(rpc)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		if resp.StatusCode >= 400 {
			return map[string]any{"error": map[string]any{"code": -32000, "message": fmt.Sprintf("HTTP %d", resp.StatusCode)}}, nil
		}
		return map[string]any{}, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(respBytes, &decoded); err != nil {
		if resp.StatusCode >= 400 {
			return map[string]any{"error": map[string]any{"code": -32000, "message": fmt.Sprintf("HTTP %d: %s", resp.StatusCode, string(respBytes))}}, nil
		}
		return map[string]any{"raw": string(respBytes)}, nil
	}
	if resp.StatusCode >= 400 {
		if _, hasErr := decoded["error"]; !hasErr {
			return map[string]any{"error": map[string]any{"code": -32000, "message": fmt.Sprintf("HTTP %d", resp.StatusCode), "data": decoded}}, nil
		}
	}
	return decoded, nil
}

type a2aTransportFunc func(targetURL string, headers map[string]string, rpc map[string]any) (map[string]any, error)

// egressPreSendHooks is A2A § 7.3's normative pre-send order (RealityEngine_CI#1229).
var egressPreSendHooks = []string{
	"steps/sessionStart", "steps/agentTrigger", "steps/userMessage", "steps/turnStart", "steps/toolCallRequest",
}

// dispatchA2A is the K4 egress dispatch (A2A_FRAMEWORK_SPEC § 7.3 and § 7.4,
// RealityEngine_CI#1229, on the C++/LSP model). Every call counts once in
// dispatchesTotal and once in exactly one outcome, by the status it returns,
// early refusals included (#1226).
func (s *a2aService) dispatchA2A(
	request map[string]any,
	onDispatch func(string, string),
	transport a2aTransportFunc,
) map[string]any {
	out := s.dispatchA2AUncounted(request, onDispatch, transport)
	s.mu.Lock()
	s.dispatchesTotal++
	switch out["status"] {
	case "delivered":
		s.dispatchesDelivered++
	case "parked", "pending":
		s.dispatchesParked++
	default:
		s.dispatchesFailed++
	}
	s.mu.Unlock()
	return out
}

func (s *a2aService) dispatchA2AUncounted(
	request map[string]any,
	onDispatch func(string, string),
	transport a2aTransportFunc,
) map[string]any {
	if request == nil {
		return map[string]any{"status": "failed", "error": "dispatch request must be an object"}
	}
	dispatchID, _ := request["dispatchId"].(string)
	if dispatchID == "" {
		return map[string]any{"status": "failed", "error": "dispatchId is required"}
	}
	notify := func(status string) {
		if onDispatch != nil {
			onDispatch(dispatchID, status)
		}
	}
	attempt := int64(1)
	if a, ok := toInt64(request["attempt"]); ok {
		attempt = a
	}
	agentID, _ := request["agentId"].(string)
	targetURL, _ := request["targetUrl"].(string)
	if targetURL == "" && agentID != "" {
		if meta, ok := s.resolveAgent(agentID); ok {
			targetURL, _ = meta["url"].(string)
		}
	}
	if targetURL == "" {
		notify("failed")
		return map[string]any{"dispatchId": dispatchID, "status": "failed", "error": "agent_directory_unresolved"}
	}
	uuid := s.instanceUUID
	preparer := nonEmptyString(request, "preparer", uuid)
	skill := nonEmptyString(request, "skill", "respond")
	prompt := nonEmptyString(request, "prompt", "Execute RealityEngine step")
	contextID := nonEmptyString(request, "contextId", "re:"+uuid+":"+dispatchID)
	messageID := fmt.Sprintf("re:%s:%s:%d", uuid, dispatchID, attempt)

	extension := map[string]any{}
	if e, ok := request["extension"].(map[string]any); ok {
		extension = deepCopy(e).(map[string]any)
	}
	if _, ok := extension["profile"]; !ok {
		extension["profile"] = []any{"dispatch"}
	}
	dispObj, ok := extension["dispatch"].(map[string]any)
	if !ok {
		dispObj = map[string]any{}
	}
	dispObj["instanceUuid"] = uuid
	dispObj["dispatchId"] = dispatchID
	dispObj["skill"] = skill
	dispObj["preparer"] = preparer
	if ra, ok := request["requiresApproval"].(bool); ok {
		dispObj["requiresApproval"] = ra
	}
	extension["dispatch"] = dispObj
	if _, ok := extension["context"]; !ok {
		extension["context"] = map[string]any{"scope": "dispatch", "contextId": contextID}
	}
	if containsForbiddenTokenKey(extension) {
		notify("failed")
		return map[string]any{"dispatchId": dispatchID, "status": "failed", "error": "token_in_extension_forbidden"}
	}
	caller, ok := request["caller"].(map[string]any)
	if !ok {
		caller = map[string]any{"service": "perception-engine"}
	}

	// § 7.3: the five pre-send hooks in order, each decided against the same
	// payload with requestId <messageId>:<hook>. allow goes on, modify carries
	// its redaction forward, and deny, ask or defer stops the dispatch at that
	// hook; a hook not reached is not recorded.
	var preDecision, openEntry map[string]any
	disposition, stopHook, askID, sendPrompt := "allow", "", "", prompt
	s.mu.Lock()
	payload := map[string]any{
		"request":   map[string]any{"sessionId": dispatchID, "nonce": "", "timestampMs": nowMS()},
		"caller":    caller,
		"target":    map[string]any{"agentId": agentID, "url": targetURL},
		"prompt":    map[string]any{"text": prompt},
		"extension": extension,
	}
	for _, hook := range egressPreSendHooks {
		s.seqCounter++
		clock := map[string]any{"instance": uuid, "lamport": s.seqCounter, "step": s.seqCounter}
		evalPayload := deepCopy(payload).(map[string]any)
		evalPayload["request"].(map[string]any)["requestId"] = messageID + ":" + hook
		now := nowMS()
		decision, effective := EvaluateA2APolicy(s.policy, hook, evalPayload, clock, nil, &now, 30000, 86400000, "")
		preDecision = decision
		disposition, _ = decision["disposition"].(string)
		s.recordDispositionLocked(decision)
		openEntry = s.appendSessionAuditLocked(dispatchID, hook, evalPayload, decision, clock)
		if disposition == "modify" {
			if effective != nil {
				payload = effective
				if p, ok := payload["prompt"].(map[string]any); ok {
					if t, ok := p["text"].(string); ok {
						sendPrompt = t
					}
				}
			}
			continue
		}
		if disposition == "deny" || disposition == "ask" || disposition == "defer" {
			stopHook = hook
			break
		}
	}
	if disposition == "ask" {
		askID = fmt.Sprintf("ask-%d", s.seqCounter)
		s.asks[askID] = map[string]any{
			"askId":        askID,
			"dispatchId":   dispatchID,
			"sessionId":    dispatchID,
			"hook":         stopHook,
			"reason":       preDecision["reason"],
			"requestHash":  openEntry["requestHash"],
			"policyDigest": preDecision["policyDigest"],
			"preparer":     preparer,
			"status":       "pending",
		}
		s.askOrder = append(s.askOrder, askID)
		for len(s.askOrder) > 256 {
			delete(s.asks, s.askOrder[0])
			s.askOrder = s.askOrder[1:]
		}
	}
	s.mu.Unlock()

	switch disposition {
	case "deny":
		notify("failed")
		reason, _ := preDecision["reason"].(string)
		return map[string]any{"dispatchId": dispatchID, "status": "failed",
			"error": "acs:deny:" + stopHook + ":" + reason, "chainHash": openEntry["chainHash"], "decision": preDecision}
	case "ask", "defer":
		notify("parked")
		parked := map[string]any{"dispatchId": dispatchID, "status": "parked",
			"chainHash": openEntry["chainHash"], "decision": preDecision}
		if disposition == "ask" {
			parked["askId"] = askID
		}
		return parked
	}

	// § 7.4: the message.
	rpc := map[string]any{
		"jsonrpc": "2.0",
		"id":      messageID,
		"method":  "SendMessage",
		"params": map[string]any{
			"message": map[string]any{
				"messageId": messageID,
				"role":      "ROLE_USER",
				"contextId": contextID,
				"parts":     []any{map[string]any{"text": sendPrompt}},
				"metadata":  map[string]any{ReExtensionURI: extension},
			},
			"configuration": map[string]any{},
		},
	}
	headers := map[string]string{"A2A-Version": "1.0", "A2A-Extensions": ReExtensionURI}
	var resp map[string]any
	var txErr error
	if transport != nil {
		resp, txErr = transport(targetURL, headers, rpc)
	} else {
		if v := strings.ToLower(strings.TrimSpace(os.Getenv("RE_TLS"))); v == "on" || v == "true" || v == "1" {
			if !strings.HasPrefix(targetURL, "https://") {
				notify("failed")
				return map[string]any{"dispatchId": dispatchID, "status": "failed",
					"error": "tls_profile_violation: RE_TLS=on refuses plaintext target URL", "chainHash": openEntry["chainHash"]}
			}
			if mat, err := lanetls.FromEnvironment(); err != nil || mat == nil {
				notify("failed")
				return map[string]any{"dispatchId": dispatchID, "status": "failed",
					"error": "tls_profile_violation: RE_TLS=on requires RE_TLS_CA, RE_TLS_CERT, and RE_TLS_KEY", "chainHash": openEntry["chainHash"]}
			}
		}
		endpoint := targetURL + "/a2a"
		if strings.HasSuffix(targetURL, "/") {
			endpoint = targetURL + "a2a"
		}
		resp, txErr = defaultHTTPTransport(endpoint, headers, rpc)
	}
	if txErr != nil {
		notify("failed")
		return map[string]any{"dispatchId": dispatchID, "status": "failed",
			"error": "a2a:transport:" + txErr.Error(), "chainHash": openEntry["chainHash"]}
	}

	// § 7.4: the reply's state maps to the ledger status.
	ledgerStatus, errMsg, taskID, outContextID := "failed", "", "", contextID
	var taskObj map[string]any
	if res, ok := resp["result"].(map[string]any); ok {
		taskObj, _ = res["task"].(map[string]any)
	}
	if taskObj != nil {
		taskID, _ = taskObj["id"].(string)
		if c, ok := taskObj["contextId"].(string); ok && c != "" {
			outContextID = c
		}
		st := ""
		if so, ok := taskObj["status"].(map[string]any); ok {
			st, _ = so["state"].(string)
		}
		switch st {
		case "TASK_STATE_COMPLETED", "completed":
			ledgerStatus = "delivered"
		case "TASK_STATE_INPUT_REQUIRED", "input-required":
			ledgerStatus = "parked"
		case "TASK_STATE_CANCELED", "canceled":
			errMsg = "a2a:canceled"
		case "TASK_STATE_REJECTED", "rejected":
			errMsg = "a2a:rejected"
		default:
			errMsg = "a2a:failed:" + st
		}
	} else if e, ok := resp["error"].(map[string]any); ok {
		errMsg = "a2a:rpc:" + nonEmptyString(e, "message", "error")
	} else {
		errMsg = "a2a:http:200"
	}

	// § 7.4: steps/toolCallResult, decided once on every reply.
	s.mu.Lock()
	s.seqCounter++
	rClock := map[string]any{"instance": uuid, "lamport": s.seqCounter, "step": s.seqCounter}
	rNow := nowMS()
	rPayload := map[string]any{
		"request":      map[string]any{"requestId": messageID + ":result", "sessionId": dispatchID, "nonce": "", "timestampMs": rNow},
		"ledgerStatus": ledgerStatus,
	}
	rDecision, _ := EvaluateA2APolicy(s.policy, "steps/toolCallResult", rPayload, rClock, nil, &rNow, 30000, 86400000, "")
	s.recordDispositionLocked(rDecision)
	sealEntry := s.appendSessionAuditLocked(dispatchID, "steps/toolCallResult", rPayload, rDecision, rClock)
	if rDecision["disposition"] != "allow" {
		ledgerStatus, errMsg = "failed", "acs:deny:steps/toolCallResult"
	}
	s.mu.Unlock()

	notify(ledgerStatus)
	out := map[string]any{
		"dispatchId": dispatchID,
		"status":     ledgerStatus,
		"messageId":  messageID,
		"contextId":  outContextID,
		"taskId":     taskID,
		"chainHash":  sealEntry["chainHash"],
		"providerReceipt": map[string]any{
			"externalRunId": taskID,
			"contextId":     outContextID,
			"agentUrl":      targetURL,
			"chainHash":     sealEntry["chainHash"],
		},
	}
	if errMsg != "" {
		out["error"] = errMsg
	}
	if taskObj != nil {
		out["task"] = taskObj
	}
	return out
}

func (s *a2aService) wrapMCPCall(
	sessionID, mcpMethod string,
	params map[string]any,
	executor func(string, map[string]any) map[string]any,
) map[string]any {
	hook := mcpMethod
	if !strings.HasPrefix(hook, "protocols/MCP/") {
		hook = "protocols/MCP/" + mcpMethod
	}
	effSession := sessionID
	if effSession == "" {
		effSession = "default"
	}
	if params == nil {
		params = map[string]any{}
	}
	s.mu.Lock()
	s.mcpCallsTotal++
	s.seqCounter++
	seq := s.seqCounter
	now := nowMS()
	clock := map[string]any{"instance": s.instanceUUID, "lamport": seq, "step": seq}
	evalPayload := map[string]any{
		"request": map[string]any{
			"requestId":   fmt.Sprintf("mcp-%d", seq),
			"sessionId":   effSession,
			"timestampMs": now,
		},
		"extension": map[string]any{
			"mcp": map[string]any{"method": mcpMethod, "params": params},
		},
	}
	decision, _ := EvaluateA2APolicy(s.policy, hook, evalPayload, clock, nil, &now, 30000, 86400000, "")
	s.recordDispositionLocked(decision)
	auditEntry := s.appendSessionAuditLocked(effSession, hook, evalPayload, decision, clock)
	allowed := decision["disposition"] == "allow"
	s.mu.Unlock()

	if !allowed {
		return map[string]any{"allowed": false, "hook": hook, "decision": decision, "audit": auditEntry}
	}
	var execRes map[string]any
	if executor != nil {
		execRes = executor(mcpMethod, params)
	} else {
		execRes = map[string]any{"method": mcpMethod, "ok": true}
	}
	return map[string]any{"allowed": true, "hook": hook, "decision": decision, "audit": auditEntry, "result": execRes}
}

func isUUID36(u string) bool {
	if len(u) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := u[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (s *a2aService) resolveOriginAttribution(hdrs http.Header) originAttribution {
	var attr originAttribution
	if hdrs == nil {
		return attr
	}
	if strings.ToLower(strings.TrimSpace(hdrs.Get("X-AAuth-Verified"))) != "true" {
		return attr
	}
	attr.agentSub = strings.TrimSpace(hdrs.Get("X-AAuth-Agent-Sub"))
	raw := strings.TrimSpace(hdrs.Get("X-AAuth-Origin-Instance"))
	if raw == "" {
		return attr
	}
	low := strings.ToLower(raw)
	const prefix = "urn:uuid:"
	if !strings.HasPrefix(low, prefix) || len(low) != len(prefix)+36 {
		attr.errMsg = "invalid_origin_instance"
		return attr
	}
	u := low[len(prefix):]
	if !isUUID36(u) {
		attr.errMsg = "invalid_origin_instance"
		return attr
	}
	own := strings.ToLower(strings.TrimSpace(s.instanceUUID))
	own = strings.TrimPrefix(own, prefix)
	if u == own {
		return attr
	}
	attr.foreignOrigin = true
	attr.originUUID = u
	attr.originInstance = prefix + u
	return attr
}

func (s *a2aService) inboundFramesJSON() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]any, len(s.inboundFrames))
	for k, v := range s.inboundFrames {
		out[k] = deepCloneAny(v)
	}
	return out
}

func (s *a2aService) handleRPC(hdrs http.Header, body map[string]any, onDispatch func(string, string)) (int, map[string]any) {
	return s.handleRPCWithAttributedCommit(hdrs, body, onDispatch, nil, nil)
}

func (s *a2aService) handleRPCWithCommit(
	hdrs http.Header,
	body map[string]any,
	onDispatch func(string, string),
	onCommitIngress func(map[string]any, map[string]any),
) (int, map[string]any) {
	return s.handleRPCWithAttributedCommit(hdrs, body, onDispatch, onCommitIngress, nil)
}

func (s *a2aService) handleRPCWithAttributedCommit(
	hdrs http.Header,
	body map[string]any,
	onDispatch func(string, string),
	onCommitIngress func(map[string]any, map[string]any),
	onAttributedCommit func(map[string]any, map[string]any, originAttribution),
) (int, map[string]any) {
	if body == nil {
		return 400, jsonRPCError(nil, -32600, "Invalid JSON-RPC request object", nil)
	}
	rpcID := body["id"]
	verStr, _ := body["jsonrpc"].(string)
	rawMethod, _ := body["method"].(string)
	if verStr != "2.0" || rawMethod == "" {
		return 400, jsonRPCError(rpcID, -32600, "Invalid Request: expected jsonrpc '2.0' and method", nil)
	}
	method := rawMethod
	switch rawMethod {
	case "SendMessage":
		method = "message/send"
	case "GetTask":
		method = "tasks/get"
	case "CancelTask":
		method = "tasks/cancel"
	}
	if a2aVer := hdrs.Get("A2A-Version"); a2aVer != "" && a2aVer != "1.0" && a2aVer != A2aVersion {
		return 400, jsonRPCError(rpcID, -32602, "Unsupported A2A-Version header", nil)
	}
	exts := hdrs.Get("A2A-Extensions")
	if exts == "" {
		return 400, jsonRPCError(rpcID, -32602, "Missing A2A-Extensions header", nil)
	}
	if !strings.Contains(exts, ReExtensionURI) {
		return 400, jsonRPCError(rpcID, -32602, "Missing required re-a2a-v0.1 URI in A2A-Extensions", nil)
	}
	params, _ := body["params"].(map[string]any)
	if params == nil {
		params = map[string]any{}
	}

	if method == "tasks/get" {
		taskID, _ := params["id"].(string)
		s.mu.Lock()
		t, ok := s.tasks[taskID]
		var copyT any
		if ok {
			copyT = deepCloneAny(t)
		}
		s.mu.Unlock()
		if !ok {
			return 404, jsonRPCError(rpcID, -32004, "Task not found", nil)
		}
		return 200, jsonRPCOK(rpcID, map[string]any{"task": copyT})
	}
	if method == "tasks/cancel" {
		taskID, _ := params["id"].(string)
		s.mu.Lock()
		t, ok := s.tasks[taskID]
		var copyT any
		if ok {
			t["status"] = map[string]any{"state": "TASK_STATE_CANCELED"}
			copyT = deepCloneAny(t)
		}
		s.mu.Unlock()
		if !ok {
			return 404, jsonRPCError(rpcID, -32004, "Task not found", nil)
		}
		return 200, jsonRPCOK(rpcID, map[string]any{"task": copyT})
	}
	if method != "message/send" {
		return 404, jsonRPCError(rpcID, -32601, "Method not found: "+method, nil)
	}
	if !s.enabled {
		return 503, jsonRPCError(rpcID, -32002, "A2A participation is not-active", nil)
	}

	msg, ok := params["message"].(map[string]any)
	if !ok {
		return 400, jsonRPCError(rpcID, -32602, "params.message object is required", nil)
	}
	meta, _ := msg["metadata"].(map[string]any)
	ext, ok := meta[ReExtensionURI].(map[string]any)
	if !ok {
		return 400, jsonRPCError(rpcID, -32602, "message.metadata must include re-a2a-v0.1 extension object", nil)
	}
	if containsForbiddenTokenKey(ext) {
		return 400, jsonRPCError(rpcID, -32602, "token_in_extension_forbidden", nil)
	}
	if frameErr := validateFrameProfile(ext); frameErr != "" {
		return 400, jsonRPCError(rpcID, -32602, frameErr, nil)
	}

	originAttr := s.resolveOriginAttribution(hdrs)
	if originAttr.errMsg != "" {
		return 400, jsonRPCError(rpcID, -32602, originAttr.errMsg, nil)
	}

	extCtx, _ := ext["context"].(map[string]any)
	extDisp, _ := ext["dispatch"].(map[string]any)
	sessionID := nonEmptyString(msg, "contextId", nonEmptyString(extCtx, "contextId", "default"))
	auditSessionID := sessionID
	if originAttr.foreignOrigin {
		auditSessionID = "foreign:" + originAttr.originInstance + ":" + sessionID
	}
	dispatchID, _ := extDisp["dispatchId"].(string)
	msgID, _ := msg["messageId"].(string)
	preparer := nonEmptyString(extDisp, "preparer", "")
	if originAttr.foreignOrigin {
		if preparer == "" || preparer == s.instanceUUID {
			preparer = originAttr.originInstance
		}
	} else if preparer == "" {
		preparer = nonEmptyString(extDisp, "instanceUuid", s.instanceUUID)
	}
	hook := nonEmptyString(ext, "hook", "steps/userMessage")

	var (
		decision       map[string]any
		auditEntry     map[string]any
		askID          string
		taskObj        map[string]any
		disposition    string
		commitDenied   bool
		commitDecision map[string]any
		commitAudit    map[string]any
		commitVals     map[string]any
		hasCommitVals  bool
	)
	s.mu.Lock()
	s.ingressTotal++
	s.seqCounter++
	seq := s.seqCounter
	effDispatchID := dispatchID
	if effDispatchID == "" {
		effDispatchID = fmt.Sprintf("dispatch-%d", seq)
	}
	reqID := msgID
	if reqID == "" {
		reqID = fmt.Sprintf("req-%d", seq)
	}
	now := nowMS()
	var tsVal int64 = now
	if ts, ok := toInt64(msg["timestampMs"]); ok {
		tsVal = ts
	}
	nonce, _ := msg["nonce"].(string)
	rawCaller, ok := params["caller"].(map[string]any)
	var caller map[string]any
	if ok {
		caller, _ = deepCloneAny(rawCaller).(map[string]any)
	}
	if caller == nil {
		caller = map[string]any{"service": "a2a-caller"}
	}
	if originAttr.foreignOrigin {
		caller["originInstance"] = originAttr.originInstance
		caller["foreignOrigin"] = true
		if originAttr.agentSub != "" {
			caller["agentSub"] = originAttr.agentSub
		}
	}
	clock := map[string]any{"instance": s.instanceUUID, "lamport": seq, "step": seq}
	evalPayload := map[string]any{
		"request": map[string]any{
			"requestId":   reqID,
			"sessionId":   sessionID,
			"nonce":       nonce,
			"timestampMs": tsVal,
		},
		"caller":    caller,
		"extension": ext,
		"message":   msg,
	}
	decision, _ = EvaluateA2APolicy(s.policy, hook, evalPayload, clock, s.replayCache, &now, 30000, 86400000, "")
	s.recordDispositionLocked(decision)
	auditEntry = s.appendSessionAuditLocked(auditSessionID, hook, evalPayload, decision, clock)
	disposition, _ = decision["disposition"].(string)

	if disposition != "deny" && disposition != "ask" {
		if cv, hasCV := extractCommitValues(msg); hasCV {
			s.seqCounter++
			sCommit := s.seqCounter
			cClock := map[string]any{"instance": s.instanceUUID, "lamport": sCommit, "step": sCommit}
			cPayload := map[string]any{
				"request": map[string]any{
					"requestId":   reqID + "-commit",
					"sessionId":   sessionID,
					"timestampMs": now,
				},
				"caller":    caller,
				"extension": ext,
				"values":    cv,
			}
			commitDecision, _ = EvaluateA2APolicy(s.policy, "steps/memoryStore", cPayload, cClock, nil, &now, 30000, 86400000, "")
			commitAudit = s.appendSessionAuditLocked(auditSessionID, "steps/memoryStore", cPayload, commitDecision, cClock)
			s.recordDispositionLocked(commitDecision)
			if commitDecision["disposition"] == "allow" {
				s.ingressCommitted++
				s.commitsAllowed++
				commitVals = cv
				hasCommitVals = true
			} else {
				s.commitsDenied++
				commitDenied = true
			}
		}
	}

	if disposition == "ask" {
		askID = fmt.Sprintf("ask-%d", seq)
		askObj := map[string]any{
			"askId":        askID,
			"dispatchId":   effDispatchID,
			"sessionId":    sessionID,
			"hook":         hook,
			"reason":       decision["reason"],
			"requestHash":  auditEntry["requestHash"],
			"policyDigest": decision["policyDigest"],
			"preparer":     preparer,
			"status":       "pending",
		}
		if originAttr.foreignOrigin {
			askObj["originInstance"] = originAttr.originInstance
			askObj["foreignOrigin"] = true
		}
		s.asks[askID] = askObj
		s.askOrder = append(s.askOrder, askID)
		for len(s.askOrder) > 256 {
			old := s.askOrder[0]
			s.askOrder = s.askOrder[1:]
			delete(s.asks, old)
		}
	}

	taskID := fmt.Sprintf("task-%d", seq)
	taskState := "TASK_STATE_COMPLETED"
	if disposition == "ask" {
		taskState = "TASK_STATE_INPUT_REQUIRED"
	} else if disposition == "deny" {
		taskState = "TASK_STATE_FAILED"
	}
	taskObj = map[string]any{
		"id":        taskID,
		"contextId": sessionID,
		"status":    map[string]any{"state": taskState},
		"artifacts": []any{
			map[string]any{
				"artifactId": fmt.Sprintf("art-%d", seq),
				"parts": []any{
					map[string]any{"data": map[string]any{"accepted": disposition == "allow", "disposition": disposition}},
				},
				"metadata": map[string]any{ReExtensionURI: ext},
			},
		},
	}
	if originAttr.foreignOrigin {
		taskObj["originInstance"] = originAttr.originInstance
		taskObj["foreignOrigin"] = true
	}
	s.tasks[taskID] = taskObj
	s.taskOrder = append(s.taskOrder, taskID)
	for len(s.taskOrder) > 256 {
		old := s.taskOrder[0]
		s.taskOrder = s.taskOrder[1:]
		delete(s.tasks, old)
	}
	if disposition != "deny" {
		if frameObj, ok := ext["frame"].(map[string]any); ok {
			assetID, _ := frameObj["assetId"].(string)
			contID := ""
			if cont, ok := frameObj["continuation"].(map[string]any); ok {
				contID, _ = cont["continuationId"].(string)
			}
			frameKey := "local:" + assetID + ":" + contID
			ownerInst := s.instanceUUID
			if originAttr.foreignOrigin {
				frameKey = "foreign:" + originAttr.originInstance + ":" + assetID + ":" + contID
				ownerInst = originAttr.originInstance
			}
			rec := map[string]any{
				"ownerInstance": ownerInst,
				"foreignOrigin": originAttr.foreignOrigin,
				"taskId":        taskID,
				"dispatchId":    effDispatchID,
				"sessionId":     sessionID,
				"frame":         deepCloneAny(frameObj),
			}
			if originAttr.foreignOrigin {
				rec["originInstance"] = originAttr.originInstance
			}
			if _, exists := s.inboundFrames[frameKey]; !exists {
				s.inboundFrameOrder = append(s.inboundFrameOrder, frameKey)
			}
			s.inboundFrames[frameKey] = rec
			for len(s.inboundFrameOrder) > 256 {
				old := s.inboundFrameOrder[0]
				s.inboundFrameOrder = s.inboundFrameOrder[1:]
				delete(s.inboundFrames, old)
			}
		}
	}
	taskCopy, _ := deepCloneAny(taskObj).(map[string]any)
	s.mu.Unlock()

	if commitDenied {
		return 403, jsonRPCError(rpcID, -32001, "Commit denied by steps/memoryStore", map[string]any{
			"decision": commitDecision, "audit": commitAudit,
		})
	}
	if hasCommitVals {
		if onCommitIngress != nil {
			onCommitIngress(commitVals, ext)
		}
		if onAttributedCommit != nil {
			onAttributedCommit(commitVals, ext, originAttr)
		}
	}
	if disposition == "deny" {
		return 403, jsonRPCError(rpcID, -32001, "Policy denied request", map[string]any{
			"decision": decision, "audit": auditEntry,
		})
	}
	if disposition == "ask" {
		if onDispatch != nil && dispatchID != "" {
			onDispatch(dispatchID, "parked")
		}
		res := map[string]any{
			"task": taskCopy, "askId": askID, "decision": decision, "audit": auditEntry,
		}
		if originAttr.foreignOrigin {
			res["originInstance"] = originAttr.originInstance
			res["foreignOrigin"] = true
		}
		return 200, jsonRPCOK(rpcID, res)
	}
	res := map[string]any{
		"task": taskCopy, "decision": decision, "audit": auditEntry,
	}
	if originAttr.foreignOrigin {
		res["originInstance"] = originAttr.originInstance
		res["foreignOrigin"] = true
	}
	return 200, jsonRPCOK(rpcID, res)
}

// ── PE K2 Methods ───────────────────────────────────────────────────────────

func (p *PE) setDispatchStatus(dispatchID, status string) {
	_, _ = p.UpdateRecord(dispatchID, map[string]any{"status": status})
}

func (p *PE) A2AAgentCard(host string) map[string]any {
	baseURL := ""
	if host != "" {
		baseURL = "https://" + host
	}
	return p.a2a.agentCard(baseURL)
}

func (p *PE) A2AStatus() map[string]any {
	return p.a2a.statusJSON()
}

func (p *PE) A2AAsks(statusFilter string) map[string]any {
	return p.a2a.listAsks(statusFilter)
}

func (p *PE) A2AResolveAsk(askID string, body map[string]any) (int, map[string]any) {
	return p.a2a.resolveAsk(askID, body, p.setDispatchStatus)
}

func (p *PE) A2ARPC(r *http.Request, body map[string]any) (int, map[string]any) {
	var hdrs http.Header
	if r != nil {
		hdrs = r.Header
	}
	return p.a2a.handleRPCWithAttributedCommit(hdrs, body, p.setDispatchStatus, nil, func(vals, ext map[string]any, origin originAttribution) {
		p.mu.Lock()
		defer p.mu.Unlock()
		_, _ = p.registerA2AIngressSource(vals, ext, origin.originInstance, origin.foreignOrigin)
	})
}
