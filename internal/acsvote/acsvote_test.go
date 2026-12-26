package acsvote

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// testdata/acs-vote-golden.json is RealityEngine_CI's config/acs-vote-golden.json,
// copied: every voter is held to the same vectors (SURFACE_SPEC 1.7.0, #1175).
func TestGoldenVotes(t *testing.T) {
	data, err := os.ReadFile("testdata/acs-vote-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Key, InstanceUUID, PolicyDigest string
		Policy                          any
		Cases                           []struct {
			Name       string
			AcsVote    any
			AcsVerdict map[string]any
		}
	}
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	v, err := New(g.Policy, g.Key, g.InstanceUUID)
	if err != nil {
		t.Fatal(err)
	}
	if v.digest != g.PolicyDigest {
		t.Fatalf("policy digest %s, want %s", v.digest, g.PolicyDigest)
	}
	for _, c := range g.Cases {
		got, err := v.Vote(c.AcsVote)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !reflect.DeepEqual(got, c.AcsVerdict) {
			t.Errorf("%s:\n got %v\nwant %v", c.Name, got, c.AcsVerdict)
		}
	}
}

func TestRefusals(t *testing.T) {
	good := map[string]any{"policyVersion": "re-a2a-policy-v0.1", "default": map[string]any{"disposition": "deny"}, "rules": []any{}}
	key := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	if _, err := New(good, key, ""); err == nil {
		t.Error("a voter without INSTANCE_UUID")
	}
	if _, err := New(good, "abcd", "u"); err == nil {
		t.Error("a short key")
	}
	bad := map[string]any{"policyVersion": "re-a2a-policy-v0.1", "default": map[string]any{"disposition": "deny"},
		"rules": []any{map[string]any{"hook": "protocols/MCP/tools/call", "when": map[string]any{"field": "sla.x", "op": "exists"},
			"then": map[string]any{"disposition": "modify"}}}}
	if errs := PolicyErrors(bad); len(errs) != 2 {
		t.Errorf("forbidden field and modify: %v", errs)
	}
	v, err := New(good, key, "u")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []any{"x", map[string]any{"hook": "h"}, map[string]any{"voteId": "v"}} {
		if _, err := v.Vote(body); err == nil || err.(*Error).Status != 400 {
			t.Errorf("%v: want 400, got %v", body, err)
		}
	}
	os.Unsetenv("RE_ACS_POLICY_PATH")
	if _, err := FromEnv(func() string { return "u" }); err == nil {
		t.Error("FromEnv without RE_ACS_POLICY_PATH")
	}
}
