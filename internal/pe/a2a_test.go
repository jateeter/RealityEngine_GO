package pe

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
)

func mustUnmarshalMap(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return m
}

func TestA2AJCSAndAuditVerdictFixtures(t *testing.T) {
	jcsInput := mustUnmarshalMap(t, `{"z":1.0,"a":"café","b":-0.0,"nested":{"k2":[true,false,null],"k1":42}}`)
	wantJCS := `{"a":"café","b":0,"nested":{"k1":42,"k2":[true,false,null]},"z":1}`
	if got := engine.JCS(jcsInput); got != wantJCS {
		t.Fatalf("JCS mismatch:\n got: %s\nwant: %s", got, wantJCS)
	}
	wantSHA := "3e6913e93d2d99c64a89dac3380ae67e749407faeabdb3d2baedde717fc19b4c"
	if got := SHA256JCS(jcsInput); got != wantSHA {
		t.Fatalf("SHA256JCS = %s, want %s", got, wantSHA)
	}

	mSum := sha256.Sum256([]byte("re-a2a-v0.1-fixture-master"))
	iSum := sha256.Sum256([]byte("re-a2a-v0.1-fixture-instance"))
	masterKey := mSum[:]
	instanceKey := iSum[:]
	sessionKey := DeriveA2ASessionKey(masterKey, "disp-42")

	var steps []map[string]any
	if err := json.Unmarshal([]byte(`[
		{"hook":"steps/sessionStart","disposition":"allow","reason":"session-open","policyDigest":"cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3","klineRef":"kline-ifrs-99","clock":{"instance":"inst-cpp-1-0001","lamport":100,"step":1},"requestPayload":{"sessionId":"disp-42","step":1},"entry":{"event":"sessionStart"}},
		{"hook":"steps/sessionEnd","disposition":"allow","reason":"session-seal","policyDigest":"cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3","klineRef":"kline-ifrs-99","clock":{"instance":"inst-cpp-1-0001","lamport":105,"step":2},"requestPayload":{"sessionId":"disp-42","step":2},"entry":{"event":"sessionEnd"}}
	]`), &steps); err != nil {
		t.Fatal(err)
	}

	chain := BuildA2AAuditChain(steps, sessionKey)
	if len(chain) != 2 {
		t.Fatalf("chain len = %d, want 2", len(chain))
	}
	if chain[0]["chainHash"] != "a1b1d844757e959b534cb1efd97c1dd4544ad551bf91b17b31ca1608cc65513c" {
		t.Fatalf("seq=0 chainHash = %v", chain[0]["chainHash"])
	}
	if chain[0]["signature"] != "ad12c69b15e410c3ad51921c61d91c9994fddd5c3884a68bdcc0170dddfc74b4" {
		t.Fatalf("seq=0 sig = %v", chain[0]["signature"])
	}
	if chain[1]["chainHash"] != "b49bf9e3393a17b62849d78198f62d1aa1cb7c4e43fbdc6b7d6f48ab1a696c17" {
		t.Fatalf("seq=1 chainHash = %v", chain[1]["chainHash"])
	}
	if chain[1]["signature"] != "ed40a9cfe63762a0181afd5e497d19cafaab542be4827383f806d7c2299247d4" {
		t.Fatalf("seq=1 sig = %v", chain[1]["signature"])
	}
	if errs := VerifyA2AAuditChain(chain, sessionKey); len(errs) != 0 {
		t.Fatalf("VerifyA2AAuditChain failed: %v", errs)
	}

	tampered := []map[string]any{deepCloneAny(chain[0]).(map[string]any), chain[1]}
	tampered[0]["signature"] = strings.Repeat("f", 64)
	if errs := VerifyA2AAuditChain(tampered, sessionKey); len(errs) == 0 {
		t.Fatal("expected tampered audit signature rejection")
	}

	vote := map[string]any{
		"voteId":        "vote-77",
		"instanceUuid":  "inst-cpp-1-0001",
		"corpusDigest":  strings.Repeat("c", 64),
		"contextDigest": strings.Repeat("d", 64),
		"verdict":       "allow",
		"chainHash":     chain[1]["chainHash"],
	}
	sig := SignInstanceVerdict(instanceKey, vote)
	wantVerdictSig := "2c6818d8dd9bb442fdcc2b9dd1a93ffece8209e4bdf8b89c6e6dd1476d531479"
	if sig != wantVerdictSig {
		t.Fatalf("verdict sig = %s, want %s", sig, wantVerdictSig)
	}
	if !VerifyInstanceVerdict(instanceKey, vote, sig) {
		t.Fatal("VerifyInstanceVerdict rejected valid sig")
	}
	if VerifyInstanceVerdict(instanceKey, vote, strings.Repeat("0", 64)) {
		t.Fatal("VerifyInstanceVerdict accepted bogus sig")
	}
}

func TestA2APolicyEvaluationFixtures(t *testing.T) {
	clock := map[string]any{"instance": "inst-cpp-1-0001", "lamport": 200, "step": 3}
	pol := mustUnmarshalMap(t, `{
		"policyVersion": "re-a2a-policy-v0.1",
		"default": {"disposition": "deny", "reason": "no-rule"},
		"rules": [
			{"id": "allow-reply-from-langstack", "hook": "steps/userMessage",
			 "when": {"all": [{"field": "caller.service", "op": "eq", "value": "localLangChainStack"}, {"field": "extension.dispatch.skill", "op": "in", "value": ["re.reply"]}]},
			 "then": {"disposition": "allow", "reason": "langstack-reply"}},
			{"id": "ask-high-risk-trigger", "hook": "steps/agentTrigger",
			 "when": {"field": "target.tier", "op": "eq", "value": "privileged"},
			 "then": {"disposition": "ask", "reason": "requires-distinct-approver"}},
			{"id": "allow-commit", "hook": "steps/memoryStore",
			 "when": {"field": "caller.service", "op": "eq", "value": "localLangChainStack"},
			 "then": {"disposition": "allow", "reason": "commit-ok"}}
		]
	}`)
	if errs := ValidateA2APolicy(pol, false); len(errs) != 0 {
		t.Fatalf("ValidateA2APolicy failed: %v", errs)
	}
	if pd := PolicyDigest(pol); pd != "cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3" {
		t.Fatalf("PolicyDigest = %s", pd)
	}

	d1, _ := EvaluateA2APolicy(pol, "steps/userMessage", mustUnmarshalMap(t, `{"request":{"requestId":"req-1","sessionId":"disp-42"},"caller":{"service":"localLangChainStack"},"extension":{"dispatch":{"skill":"re.reply"}}}`), clock, nil, nil, 0, 0, "")
	if d1["disposition"] != "allow" || d1["reason"] != "langstack-reply" {
		t.Fatalf("case 1: %v", d1)
	}
	d2, _ := EvaluateA2APolicy(pol, "steps/agentTrigger", mustUnmarshalMap(t, `{"request":{"requestId":"req-2","sessionId":"disp-42"},"target":{"tier":"privileged"}}`), clock, nil, nil, 0, 0, "")
	if d2["disposition"] != "ask" {
		t.Fatalf("case 2: %v", d2)
	}
	d3, _ := EvaluateA2APolicy(pol, "steps/userMessage", mustUnmarshalMap(t, `{"request":{"requestId":"req-3","sessionId":"disp-42"},"caller":{"service":"other"}}`), clock, nil, nil, 0, 0, "")
	if d3["disposition"] != "deny" || d3["reason"] != "no-rule" {
		t.Fatalf("case 3: %v", d3)
	}
	d4, eff := EvaluateA2APolicy(pol, "steps/memoryStore", mustUnmarshalMap(t, `{"request":{"requestId":"req-4","sessionId":"disp-42"},"caller":{"service":"localLangChainStack"},"values":{"risk":0.75}}`), clock, nil, nil, 0, 0, "")
	if d4["disposition"] != "allow" || eff["values"].(map[string]any)["risk"] != 0.75 {
		t.Fatalf("case 4: %v %v", d4, eff)
	}

	failClosed, _ := EvaluateA2APolicy(nil, "steps/userMessage", map[string]any{}, nil, nil, nil, 0, 0, "")
	if failClosed["reason"] != "missing_policy_fail_closed" {
		t.Fatalf("failClosed = %v", failClosed)
	}

	badMod := mustUnmarshalMap(t, `{"policyVersion":"re-a2a-policy-v0.1","default":{"disposition":"deny","reason":"no-rule"},"rules":[
		{"id":"b1","hook":"steps/memoryStore","when":{"field":"caller.service","op":"eq","value":"localLangChainStack"},"then":{"disposition":"modify","redact":["prompt.text"]}},
		{"id":"b2","hook":"steps/userMessage","when":{"field":"caller.service","op":"eq","value":"localLangChainStack"},"then":{"disposition":"modify","redact":["values.risk"]}}
	]}`)
	if len(ValidateA2APolicy(badMod, false)) == 0 {
		t.Fatal("expected ValidateA2APolicy failure for immutable modify")
	}
	m1, _ := EvaluateA2APolicy(badMod, "steps/memoryStore", mustUnmarshalMap(t, `{"request":{"requestId":"m1","sessionId":"s2"},"caller":{"service":"localLangChainStack"}}`), nil, nil, nil, 0, 0, "")
	if m1["reason"] != "modify_unsupported" {
		t.Fatalf("m1 = %v", m1)
	}
	m2, _ := EvaluateA2APolicy(badMod, "steps/userMessage", mustUnmarshalMap(t, `{"request":{"requestId":"m2","sessionId":"s2"},"caller":{"service":"localLangChainStack"}}`), nil, nil, nil, 0, 0, "")
	if m2["reason"] != "modify_immutable_field_refused" {
		t.Fatalf("m2 = %v", m2)
	}

	badSLA := mustUnmarshalMap(t, `{"policyVersion":"re-a2a-policy-v0.1","default":{"disposition":"deny"},"rules":[{"id":"bad","hook":"steps/agentTrigger","when":{"field":"slaSeconds","op":"eq","value":60},"then":{"disposition":"allow"}}]}`)
	if len(ValidateA2APolicy(badSLA, false)) == 0 {
		t.Fatal("expected forbidden slaSeconds failure")
	}

	rc := NewA2AReplayCache()
	nowMs := int64(1765056000000)
	rPol := mustUnmarshalMap(t, `{"policyVersion":"re-a2a-policy-v0.1","default":{"disposition":"deny","reason":"no-rule"},"rules":[{"id":"ok","hook":"steps/userMessage","when":{"field":"caller.service","op":"eq","value":"localLangChainStack"},"then":{"disposition":"allow","reason":"ok"}}]}`)
	p1 := mustUnmarshalMap(t, `{"request":{"requestId":"r1","sessionId":"sr","nonce":"n1","timestampMs":1765056000000},"caller":{"service":"localLangChainStack"}}`)
	pSkew := mustUnmarshalMap(t, `{"request":{"requestId":"r2","sessionId":"sr","nonce":"n2","timestampMs":1765055000000},"caller":{"service":"localLangChainStack"}}`)
	r1, _ := EvaluateA2APolicy(rPol, "steps/userMessage", p1, nil, rc, &nowMs, 30000, 0, "")
	r2, _ := EvaluateA2APolicy(rPol, "steps/userMessage", p1, nil, rc, &nowMs, 30000, 0, "")
	r3, _ := EvaluateA2APolicy(rPol, "steps/userMessage", pSkew, nil, rc, &nowMs, 30000, 0, "")
	if r1["disposition"] != "allow" || r2["reason"] != "replay_detected" || r3["reason"] != "clock_skew" {
		t.Fatalf("replay checks failed: %v / %v / %v", r1, r2, r3)
	}
}

func TestA2AServiceAndAsksFlow(t *testing.T) {
	svc := newA2AServiceFromEnv("inst-pe-go-test", 5850)
	if svc.agentCard("")["version"] != "1.0.1" || svc.statusJSON()["reA2aVersion"] != "re-a2a-v0.1" {
		t.Fatal("unexpected agentCard or statusJSON")
	}
	hdrs := http.Header{}
	hdrs.Set("A2A-Version", "1.0")
	hdrs.Set("A2A-Extensions", ReExtensionURI)

	leakSt, _ := svc.handleRPC(hdrs, map[string]any{
		"jsonrpc": "2.0", "id": "rpc-leak", "method": "message/send",
		"params": map[string]any{"message": map[string]any{"messageId": "m-leak", "contextId": "s-leak",
			"metadata": map[string]any{ReExtensionURI: map[string]any{"bearerToken": "secret"}}}},
	}, nil)
	if leakSt != 400 {
		t.Fatalf("leakSt = %d, want 400", leakSt)
	}

	var events [][2]string
	cb := func(d, s string) { events = append(events, [2]string{d, s}) }
	askSt, askBody := svc.handleRPC(hdrs, map[string]any{
		"jsonrpc": "2.0", "id": "rpc-ask", "method": "message/send",
		"params": map[string]any{"message": map[string]any{"messageId": "m-ask", "contextId": "s-ask",
			"metadata": map[string]any{ReExtensionURI: map[string]any{
				"dispatch": map[string]any{"dispatchId": "d-ask", "preparer": "prep-1", "requiresApproval": true},
			}}}},
	}, cb)
	askID := askBody["result"].(map[string]any)["askId"].(string)
	if askSt != 200 || askID == "" || len(events) != 1 || events[0] != [2]string{"d-ask", "parked"} {
		t.Fatalf("ask failed: st=%d id=%s events=%v", askSt, askID, events)
	}

	if selfSt, _ := svc.resolveAsk(askID, map[string]any{"decision": "approve", "approver": "prep-1"}, cb); selfSt != 403 {
		t.Fatalf("selfSt = %d, want 403", selfSt)
	}
	if okSt, _ := svc.resolveAsk(askID, map[string]any{"decision": "approve", "approver": "rev-2"}, cb); okSt != 200 || len(events) != 2 || events[1] != [2]string{"d-ask", "unparked"} {
		t.Fatalf("approve failed: okSt=%d events=%v", okSt, events)
	}
	if dupSt, _ := svc.resolveAsk(askID, map[string]any{"decision": "deny", "approver": "rev-2"}, cb); dupSt != 409 {
		t.Fatalf("dupSt = %d, want 409", dupSt)
	}
}
