package server

import "testing"

// SURFACE_SPEC "A machine's alphabets": a machine that misuses the don't-care
// symbol is refused 422 {error, machine, events}, and nothing is interned.
func TestDontCareMisuseAnswers422(t *testing.T) {
	h := mustHandler(t, "RE")
	bad := `{"version":"1.0.0","machine":{"name":"DCBad","perceptualMapping":{"input":{"offset":0,"length":1},"output":{"offset":1,"length":1}},` +
		`"sequences":[{"id":"s","events":[{"id":"e","isInitial":true,"elements":[{"value":-1,"threshold":0.5}],"outputEvents":[{"id":"o","vector":[1]}]}]}]}}`
	if code, body := send(t, h, "POST", "/api/machines", bad); code != 422 || encodeJSON(body) != `{"error":"don't-care symbol misused","events":["e"],"machine":"DCBad"}` {
		t.Fatalf("misuse: %d %v", code, body)
	}
	good := `{"version":"1.0.0","machine":{"name":"DCGood","perceptualMapping":{"input":{"offset":0,"length":1},"output":{"offset":1,"length":1}},` +
		`"sequences":[{"id":"s","events":[{"id":"e","isInitial":true,"elements":[{"value":-1}],"outputEvents":[{"id":"o","vector":[1]}]}]}]}}`
	if code, body := send(t, h, "POST", "/api/machines", good); code != 200 && code != 201 {
		t.Fatalf("a don't care is accepted: %d %v", code, body)
	}
}
