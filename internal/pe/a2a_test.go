package pe

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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

	// Extended AAUTH-17 V-X2 credential leak checks
	vx2Cases := []struct {
		label string
		ext   map[string]any
	}{
		{"token key", map[string]any{"frame": map[string]any{"capabilityScope": map[string]any{"token": "secret-bearer-leak"}}}},
		{"accessToken key", map[string]any{"frame": map[string]any{"accessToken": "opaque-access-leak"}}},
		{"signature-key", map[string]any{"frame": map[string]any{"signature-key": `sig=jwt; jwt="eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln"`}}},
		{"aauthAccess", map[string]any{"frame": map[string]any{"capabilityScope": map[string]any{"aauthAccess": "eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln"}}}},
		{"signature-input", map[string]any{"dispatch": map[string]any{"signature-input": `sig=("@method")`}}},
		{"private_key", map[string]any{"dispatch": map[string]any{"private_key": "raw-key"}}},
		{"private JWK kty+d", map[string]any{"dispatch": map[string]any{"jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "pub", "d": "priv"}}}},
		{"Authorization header", map[string]any{"headers": map[string]any{"Authorization": "Bearer leaked-header"}}},
		{"compact JWT string", map[string]any{"dispatch": map[string]any{"note": "eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln"}}},
		{"Bearer string", map[string]any{"dispatch": map[string]any{"note": "Bearer leaked-value"}}},
		{"sig=jwt; string", map[string]any{"dispatch": map[string]any{"note": `sig=jwt; jwt="abc"`}}},
	}
	for _, tc := range vx2Cases {
		st, _ := svc.handleRPC(hdrs, map[string]any{
			"jsonrpc": "2.0", "id": "rpc-vx2", "method": "message/send",
			"params": map[string]any{"message": map[string]any{"messageId": "m-vx2", "contextId": "s-vx2",
				"metadata": map[string]any{ReExtensionURI: tc.ext}}},
		}, nil)
		if st != 400 {
			t.Fatalf("V-X2 %s: status = %d, want 400", tc.label, st)
		}
	}
	cleanExt := map[string]any{
		"profile":  []any{"dispatch", "frame"},
		"dispatch": map[string]any{"dispatchId": "d-clean", "jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "pub"}},
		"frame":    map[string]any{"assetId": "asset-1", "continuation": map[string]any{"continuationId": "k-1"}, "generation": 1, "echo": map[string]any{"tag": "e1"}, "capabilityScope": map[string]any{"frameId": "asset-1", "scopes": []any{"pod:read"}}},
	}
	if containsForbiddenTokenKey(cleanExt) {
		t.Fatalf("V-X2 clean extension with public JWK (no d) must not be flagged")
	}
	cleanSt, _ := svc.handleRPC(hdrs, map[string]any{
		"jsonrpc": "2.0", "id": "rpc-vx2-clean", "method": "message/send",
		"params": map[string]any{"message": map[string]any{"messageId": "m-vx2-clean", "contextId": "s-vx2-clean",
			"metadata": map[string]any{ReExtensionURI: cleanExt}}},
	}, nil)
	if cleanSt != 200 {
		t.Fatalf("V-X2 clean extension: status = %d, want 200", cleanSt)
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

func TestA2AK4ToK11Remainder(t *testing.T) {
	dirPath := filepath.Join(t.TempDir(), "integrations.json")
	if err := os.WriteFile(dirPath, []byte(`{"a2a":{"agents":{"localLangChainStack":{"url":"https://127.0.0.1:8090","mtls":true}}}}`), 0o600); err != nil {
		t.Fatalf("write dir: %v", err)
	}
	t.Setenv("RE_A2A_DIRECTORY_PATH", dirPath)
	svc := newA2AServiceFromEnv("inst-go-k4-0001", 5850)

	if meta, ok := svc.resolveAgent("localLangChainStack"); !ok || meta["url"] != "https://127.0.0.1:8090" {
		t.Fatalf("K6 resolveAgent failed: ok=%v meta=%v", ok, meta)
	}
	if _, ok := svc.resolveAgent("missing-agent"); ok {
		t.Fatal("K6 expected missing agent false")
	}

	var events [][2]string
	var seenURL, seenMsgID string
	dOk := svc.dispatchA2A(
		map[string]any{"dispatchId": "disp-k4-1", "agentId": "localLangChainStack", "skill": "ifrs-steward"},
		func(d, s string) { events = append(events, [2]string{d, s}) },
		func(url string, _ map[string]string, rpc map[string]any) (map[string]any, error) {
			seenURL = url
			seenMsgID = rpc["params"].(map[string]any)["message"].(map[string]any)["messageId"].(string)
			return map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc["id"],
				"result":  map[string]any{"task": map[string]any{"id": "remote-go-1", "status": map[string]any{"state": "TASK_STATE_COMPLETED"}}},
			}, nil
		},
	)
	if dOk["status"] != "delivered" || seenURL != "https://127.0.0.1:8090" || seenMsgID != "re:inst-go-k4-0001:disp-k4-1:1" {
		t.Fatalf("K4 dispatch failed: res=%v url=%s msgId=%s", dOk, seenURL, seenMsgID)
	}
	if len(events) == 0 || events[len(events)-1] != [2]string{"disp-k4-1", "delivered"} {
		t.Fatalf("K4 dispatch status callback mismatch: %v", events)
	}

	dAsk := svc.dispatchA2A(map[string]any{"dispatchId": "disp-k4-ask", "agentId": "localLangChainStack", "requiresApproval": true}, nil, nil)
	if dAsk["status"] != "parked" {
		t.Fatalf("K4 ask park failed: %v", dAsk)
	}

	t.Setenv("RE_TLS", "on")
	tlsFail := svc.dispatchA2A(map[string]any{"dispatchId": "disp-tls-fail", "targetUrl": "http://127.0.0.1:8090"}, nil, nil)
	errStr, _ := tlsFail["error"].(string)
	if tlsFail["status"] != "failed" || !strings.Contains(errStr, "tls_profile_violation") {
		t.Fatalf("K11 tls fail-closed mismatch: %v", tlsFail)
	}
	t.Setenv("RE_TLS", "")

	hdrs := http.Header{}
	hdrs.Set("A2A-Version", "1.0")
	hdrs.Set("A2A-Extensions", ReExtensionURI)
	badFrameSt, _ := svc.handleRPC(hdrs, map[string]any{
		"jsonrpc": "2.0", "id": "k5-bad", "method": "SendMessage",
		"params": map[string]any{"message": map[string]any{"messageId": "m-k5-bad",
			"metadata": map[string]any{ReExtensionURI: map[string]any{
				"profile": []any{"frame"},
				"frame":   map[string]any{"assetId": "a1"},
			}}}},
	}, nil)
	if badFrameSt != 400 {
		t.Fatalf("K5 bad frame = %d, want 400", badFrameSt)
	}

	commits := 0
	goodSt, _ := svc.handleRPCWithCommit(hdrs, map[string]any{
		"jsonrpc": "2.0", "id": "k5-good", "method": "SendMessage",
		"params": map[string]any{"message": map[string]any{
			"messageId": "m-k5-good", "contextId": "sess-k5",
			"parts": []any{map[string]any{"data": map[string]any{"values": map[string]any{"risk": 0.25}}}},
			"metadata": map[string]any{ReExtensionURI: map[string]any{
				"profile":  []any{"dispatch", "frame"},
				"dispatch": map[string]any{"dispatchId": "d-k5-good"},
				"frame":    map[string]any{"assetId": "asset-k5", "continuation": map[string]any{"continuationId": "k1", "generation": 1}},
			}},
		}},
	}, nil, func(_, _ map[string]any) { commits++ })
	if goodSt != 200 || commits != 1 {
		t.Fatalf("K5 good commit failed: st=%d commits=%d", goodSt, commits)
	}

	mcpRes := svc.wrapMCPCall("sess-mcp", "resources/read", map[string]any{"uri": "https://pod.test/a.ttl"}, func(m string, _ map[string]any) map[string]any {
		return map[string]any{"method": m, "ok": true}
	})
	if mcpRes["allowed"] != true || mcpRes["hook"] != "protocols/MCP/resources/read" {
		t.Fatalf("K10 wrapMCPCall failed: %v", mcpRes)
	}

	st := svc.statusJSON()
	tele := st["telemetry"].(map[string]any)
	agbom := st["agbom"].(map[string]any)
	if tele["dispatchesTotal"].(int64) < 2 || tele["mcpCallsTotal"].(int64) < 1 || agbom["mcpWrapped"] != true {
		t.Fatalf("K9 telemetry/agbom mismatch: tele=%v agbom=%v", tele, agbom)
	}
}

// #1226 (owner ruling 2026-12-29): every voter's built-in default policy is
// A2A_FRAMEWORK_SPEC § 7.2's document, pinned by golden vector V-G6.
func TestA2ADefaultPolicyIsSpecDocument(t *testing.T) {
	const want = "f01637e5cc69704e65bab224499794708f55abb727ef1cdb955190055963d348"
	if got := PolicyDigest(defaultA2APolicy()); got != want {
		t.Fatalf("default policy digest = %s, want %s (A2A_FRAMEWORK_SPEC § 7.2)", got, want)
	}
	clock := map[string]any{"instance": "inst-cpp-1-0001", "lamport": 300, "step": 1}
	for _, hook := range []string{"steps/agentTrigger", "steps/userMessage", "steps/toolCallRequest", "steps/memoryStore"} {
		for _, req := range []bool{true, false} {
			payload := map[string]any{
				"request":   map[string]any{"requestId": "req-default", "sessionId": "disp-default"},
				"caller":    map[string]any{"service": "localLangChainStack"},
				"extension": map[string]any{"dispatch": map[string]any{"dispatchId": "disp-default", "requiresApproval": req}},
			}
			rec, _ := EvaluateA2APolicy(defaultA2APolicy(), hook, payload, clock, nil, nil, 30000, 86400000, "")
			want := "allow"
			if req && hook != "steps/memoryStore" {
				want = "ask"
			}
			if rec["disposition"] != want {
				t.Errorf("%s requiresApproval=%v: disposition %v, want %s", hook, req, rec["disposition"], want)
			}
		}
	}
}

// #1226: the a2a/status body has exactly SURFACE_SPEC's key sets, and
// policyError appears only when a configured policy failed to load.
func TestA2AStatusShapeIsSpecUnion(t *testing.T) {
	keys := func(m map[string]any) string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	t.Setenv("RE_A2A_POLICY_PATH", "")
	st := newA2AServiceFromEnv("inst-go-status-0001", 5850).statusJSON()
	if got, want := keys(st), "a2aVersion,acsVersion,agbom,directory,enabled,instanceUuid,openSessions,participation,policyDigest,reA2aVersion,telemetry"; got != want {
		t.Errorf("status keys\n got %s\nwant %s", got, want)
	}
	if got, want := keys(st["agbom"].(map[string]any)), "a2aVersion,acsVersion,boundaryTlsProfile,directoryAgents,mcpWrapped,policyDigest,reA2aVersion,tlsProfile"; got != want {
		t.Errorf("agbom keys\n got %s\nwant %s", got, want)
	}
	if got, want := keys(st["telemetry"].(map[string]any)), "commitsAllowed,commitsDenied,decisionsAllow,decisionsAsk,decisionsDeny,dispatchesDelivered,dispatchesFailed,dispatchesParked,dispatchesTotal,ingressCommitted,ingressTotal,mcpCallsTotal"; got != want {
		t.Errorf("telemetry keys\n got %s\nwant %s", got, want)
	}
	if st["policyDigest"] != "f01637e5cc69704e65bab224499794708f55abb727ef1cdb955190055963d348" {
		t.Errorf("policyDigest %v", st["policyDigest"])
	}
	t.Setenv("RE_A2A_POLICY_PATH", filepath.Join(t.TempDir(), "absent.json"))
	bad := newA2AServiceFromEnv("inst-go-status-0002", 5850).statusJSON()
	if _, ok := bad["policyError"].(string); !ok {
		t.Errorf("policyError should be a string when the configured policy failed to load, got %#v", bad["policyError"])
	}
}

// RealityEngine_CI#1229, A2A § 7.3 (golden vector V-G7): the five pre-send hooks
// are decided in order; deny/ask/defer stop the dispatch at that hook and no
// later hook is decided; modify carries its redaction to later hooks.
func TestA2AEgressPreSendSequence(t *testing.T) {
	rule := func(disp, hook string, extra map[string]any) map[string]any {
		short := strings.TrimPrefix(hook, "steps/")
		then := map[string]any{"disposition": disp, "reason": disp + "-at-" + short}
		for k, v := range extra {
			then[k] = v
		}
		return map[string]any{"id": disp + "-" + short, "hook": hook,
			"when": map[string]any{"field": "extension.dispatch.skill", "op": "eq", "value": disp + "@" + short},
			"then": then}
	}
	var rules []any
	for _, h := range egressPreSendHooks {
		rules = append(rules, rule("deny", h, nil))
	}
	rules = append(rules,
		rule("ask", "steps/agentTrigger", nil),
		rule("defer", "steps/turnStart", map[string]any{"deferMs": 5000}),
		rule("modify", "steps/userMessage", map[string]any{"redact": []any{"prompt.text"}}),
		map[string]any{"id": "deny-redacted-prompt", "hook": "steps/toolCallRequest",
			"when": map[string]any{"field": "prompt.text", "op": "eq", "value": "[REDACTED]"},
			"then": map[string]any{"disposition": "deny", "reason": "saw-redacted-prompt"}})
	policy := map[string]any{"policyVersion": "re-a2a-policy-v0.1",
		"default": map[string]any{"disposition": "allow", "reason": "default-allow"}, "rules": rules}
	if got := PolicyDigest(policy); got != "f9e51d27c0d3859f2049a94da3c1d4bdbbb7f0ea4aee2f96ba42e00f73146bb6" {
		t.Fatalf("V-G7 policy digest = %s", got)
	}
	t.Setenv("RE_A2A_POLICY_PATH", "")
	svc := newA2AServiceFromEnv("inst-go-1229", 5850)
	svc.policy, svc.policyDigest = policy, PolicyDigest(policy)
	transport := func(_ string, _ map[string]string, rpc map[string]any) (map[string]any, error) {
		return map[string]any{"jsonrpc": "2.0", "id": rpc["id"],
			"result": map[string]any{"task": map[string]any{"id": "t", "status": map[string]any{"state": "TASK_STATE_COMPLETED"}}}}, nil
	}
	allows := func() int64 { return svc.decisionsAllow }
	n := 0
	dispatch := func(skill string) map[string]any {
		n++
		return svc.dispatchA2A(map[string]any{"dispatchId": "disp-1229-" + strconv.Itoa(n),
			"targetUrl": "https://agent.localhost/a2a", "agentId": "agent-1", "skill": skill}, nil, transport)
	}

	before := allows()
	if out := dispatch("respond"); out["status"] != "delivered" || allows()-before != 6 {
		t.Fatalf("all-allow: %v, %d allows", out, allows()-before)
	}
	for i, h := range egressPreSendHooks {
		short := strings.TrimPrefix(h, "steps/")
		before = allows()
		out := dispatch("deny@" + short)
		if out["status"] != "failed" || out["error"] != "acs:deny:"+h+":deny-at-"+short || allows()-before != int64(i) {
			t.Errorf("deny at %s: %v, %d allows (want %d)", h, out, allows()-before, i)
		}
	}
	before = allows()
	asked := dispatch("ask@agentTrigger")
	ask := svc.asks[asked["askId"].(string)]
	if asked["status"] != "parked" || ask["hook"] != "steps/agentTrigger" || allows()-before != 1 {
		t.Errorf("ask at agentTrigger: %v ask=%v, %d allows", asked, ask, allows()-before)
	}
	before = allows()
	deferred := dispatch("defer@turnStart")
	if deferred["status"] != "parked" || deferred["decision"].(map[string]any)["hook"] != "steps/turnStart" || allows()-before != 3 {
		t.Errorf("defer at turnStart: %v, %d allows", deferred, allows()-before)
	}
	if out := dispatch("modify@userMessage"); out["error"] != "acs:deny:steps/toolCallRequest:saw-redacted-prompt" {
		t.Errorf("modify at userMessage: %v", out)
	}
	// § 7.4: the message, the reply mapping, toolCallResult and the result object.
	var sent map[string]any
	reply := func(state string) func(string, map[string]string, map[string]any) (map[string]any, error) {
		return func(_ string, _ map[string]string, rpc map[string]any) (map[string]any, error) {
			sent = rpc
			return map[string]any{"jsonrpc": "2.0", "id": rpc["id"],
				"result": map[string]any{"task": map[string]any{"id": "t-" + state, "status": map[string]any{"state": state}}}}, nil
		}
	}
	for state, want := range map[string][2]string{
		"TASK_STATE_COMPLETED":      {"delivered", ""},
		"TASK_STATE_INPUT_REQUIRED": {"parked", ""},
		"TASK_STATE_CANCELED":       {"failed", "a2a:canceled"},
		"TASK_STATE_REJECTED":       {"failed", "a2a:rejected"},
		"TASK_STATE_WORKING":        {"failed", "a2a:failed:TASK_STATE_WORKING"},
	} {
		n++
		out := svc.dispatchA2A(map[string]any{"dispatchId": "disp-1229-r" + strconv.Itoa(n),
			"targetUrl": "https://agent.localhost/a2a", "agentId": "agent-1", "skill": "respond"}, nil, reply(state))
		gotErr, _ := out["error"].(string)
		if out["status"] != want[0] || gotErr != want[1] {
			t.Errorf("reply %s: status %v error %q, want %v", state, out["status"], gotErr, want)
		}
		rec := out["providerReceipt"].(map[string]any)
		if out["taskId"] != "t-"+state || rec["externalRunId"] != out["taskId"] || rec["chainHash"] != out["chainHash"] {
			t.Errorf("reply %s: result object %v", state, out)
		}
	}
	msg := sent["params"].(map[string]any)["message"].(map[string]any)
	if sent["method"] != "SendMessage" || msg["role"] != "ROLE_USER" ||
		msg["parts"].([]any)[0].(map[string]any)["text"] != "Execute RealityEngine step" {
		t.Errorf("§ 7.4 message: %v", sent)
	}
	if out := svc.dispatchA2A(map[string]any{"targetUrl": "https://agent.localhost/a2a"}, nil, nil); out["error"] != "dispatchId is required" {
		t.Errorf("missing dispatchId: %v", out)
	}
	if out := svc.dispatchA2A(map[string]any{"dispatchId": "d-x", "agentId": "nobody"}, nil, nil); out["error"] != "agent_directory_unresolved" {
		t.Errorf("unresolved agent: %v", out)
	}
	svc.policy = map[string]any{"policyVersion": "re-a2a-policy-v0.1",
		"default": map[string]any{"disposition": "allow", "reason": "default-allow"},
		"rules": []any{map[string]any{"id": "deny-result", "hook": "steps/toolCallResult",
			"when": map[string]any{"field": "ledgerStatus", "op": "eq", "value": "delivered"},
			"then": map[string]any{"disposition": "deny", "reason": "no-results"}}}}
	if out := svc.dispatchA2A(map[string]any{"dispatchId": "d-deny-result", "targetUrl": "https://agent.localhost/a2a"}, nil,
		reply("TASK_STATE_COMPLETED")); out["status"] != "failed" || out["error"] != "acs:deny:steps/toolCallResult" {
		t.Errorf("toolCallResult deny: %v", out)
	}
}
