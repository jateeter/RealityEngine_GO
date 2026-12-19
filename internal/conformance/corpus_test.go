package conformance_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jateeter/RealityEngine_GO/internal/server"
)

type knownFailureEntry struct {
	Issue  string `json:"issue"`
	Detail string `json:"detail"`
}

type knownFailuresFile struct {
	Schema  int                          `json:"schema"`
	Purpose string                       `json:"purpose"`
	Entries map[string]knownFailureEntry `json:"entries"`
}

func materializeManifestCorpus(t *testing.T, corpusDir string, relFiles []string) string {
	t.Helper()
	dstRoot := t.TempDir()
	for _, rel := range relFiles {
		src := filepath.Join(corpusDir, filepath.FromSlash(rel))
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read manifest file %s: %v", src, err)
		}
		dst := filepath.Join(dstRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}
	return dstRoot
}

func httpJSON(t *testing.T, client *http.Client, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s: %v", method, url, err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, url, err)
	}
	var parsed map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &parsed)
	}
	return resp.StatusCode, parsed
}

func parseVector(raw any) ([]float64, bool) {
	switch v := raw.(type) {
	case []any:
		out := make([]float64, 0, len(v))
		for _, item := range v {
			f, ok := item.(float64)
			if !ok {
				return nil, false
			}
			out = append(out, f)
		}
		return out, true
	case string:
		var arr []float64
		if err := json.Unmarshal([]byte(v), &arr); err != nil {
			return nil, false
		}
		return arr, true
	default:
		return nil, false
	}
}

func sameVec(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if math.Abs(a[i]-b[i]) > 1e-9 {
			return false
		}
	}
	return true
}

func TestR1CorpusConformance(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	resolved, err := resolveRegressionCorpus(defaultResolveOptions(repoRoot))
	if err != nil {
		if os.Getenv("GO_REQUIRE_CORPUS") == "1" {
			t.Fatalf("%v", err)
		}
		t.Skipf("%v", err)
	}
	defer resolved.Cleanup()

	for _, w := range resolved.Warnings {
		t.Logf("WARNING: %s", w)
	}
	t.Log(resolved.SummaryLine())

	corpusDir := resolved.CorpusDir
	files := resolved.Files
	bootDir := materializeManifestCorpus(t, corpusDir, files)

	t.Setenv("INSTANCE_UUID", "")
	t.Setenv("VECTOR_DIMENSION", "7680")
	t.Setenv("ARBITRATION_REGISTRY", "/nonexistent")
	t.Setenv("MACHINES_DIR", bootDir)
	t.Setenv("SEMANTICS_MANIFEST", filepath.Join(filepath.Dir(corpusDir), "semantics-manifest.json"))

	bootHandler, err := server.NewHandler("RE")
	if err != nil {
		t.Fatalf("server.NewHandler(RE): %v", err)
	}
	bootSrv := httptest.NewServer(bootHandler)
	defer bootSrv.Close()
	bootClient := bootSrv.Client()

	results := map[string]string{} // check -> "" for pass, "not-compared: ..." for skipped oracle, or failure reason
	pass := func(id string) { results[id] = "" }
	notCompared := func(id, why string) { results[id] = "not-compared: " + why }
	fail := func(id, why string) { results[id] = "FAIL: " + why }

	cfgCode, cfg := httpJSON(t, bootClient, http.MethodGet, bootSrv.URL+"/api/config", nil)
	dimFloat, hasDim := cfg["eventDimension"].(float64)
	if cfgCode != http.StatusOK || !hasDim || int(dimFloat) <= 0 {
		fail("key:config.eventDimension", fmt.Sprintf("code=%d body=%v", cfgCode, cfg))
	} else {
		pass("key:config.eventDimension")
	}
	dim := int(dimFloat)
	if dim <= 0 {
		dim = 7680
	}

	listCode, listBody := httpJSON(t, bootClient, http.MethodGet, bootSrv.URL+"/api/machines", nil)
	loadedMachines, _ := listBody["machines"].([]any)
	if listCode != http.StatusOK || len(loadedMachines) != len(files) {
		fail("corpus:load-count", fmt.Sprintf("code=%d loaded=%d files=%d", listCode, len(loadedMachines), len(files)))
	} else {
		pass("corpus:load-count")
	}

	// Schema check across all resolved manifest corpus files.
	replayFiles := files
	for _, rel := range files {
		rawBytes, readErr := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(rel)))
		if readErr != nil {
			fail("read:"+rel, readErr.Error())
			continue
		}
		var def map[string]any
		if umErr := json.Unmarshal(rawBytes, &def); umErr != nil {
			fail("parse:"+rel, umErr.Error())
			continue
		}
		machine, _ := def["machine"].(map[string]any)
		if machine == nil {
			machine = def
		}
		seqs, _ := machine["sequences"].([]any)
		if len(seqs) > 0 {
			hasEvents := false
			for _, sq := range seqs {
				sm, _ := sq.(map[string]any)
				if evs, ok := sm["events"].([]any); ok && len(evs) > 0 {
					hasEvents = true
					break
				}
			}
			if !hasEvents {
				fail("schema:"+rel, "machine sequences declare no events")
			} else {
				pass("schema:" + rel)
			}
		}
	}

	// Replay each pinned regression-corpus machine in isolation (matching conformance.rs) with
	// VECTOR_DIMENSION matched to bootSrv's eventDimension so offset decomposition stays aligned.
	emptyDir := t.TempDir()
	t.Setenv("VECTOR_DIMENSION", fmt.Sprintf("%d", dim))
	t.Setenv("MACHINES_DIR", emptyDir)
	isoHandler, err := server.NewHandler("RE")
	if err != nil {
		t.Fatalf("isolated server.NewHandler(RE): %v", err)
	}
	srv := httptest.NewServer(isoHandler)
	defer srv.Close()
	client := srv.Client()

	isoCfgCode, isoCfg := httpJSON(t, client, http.MethodGet, srv.URL+"/api/config", nil)
	isoDimFloat, _ := isoCfg["eventDimension"].(float64)
	isoDim := int(isoDimFloat)
	if isoCfgCode != http.StatusOK || isoDim < dim {
		t.Fatalf("isolated /api/config eventDimension=%d < %d (code=%d)", isoDim, dim, isoCfgCode)
	}

	seenCanonicalKey := false
	for _, rel := range replayFiles {
		rawBytes, readErr := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(rel)))
		if readErr != nil {
			fail("read:"+rel, readErr.Error())
			continue
		}
		var def map[string]any
		if umErr := json.Unmarshal(rawBytes, &def); umErr != nil {
			fail("parse:"+rel, umErr.Error())
			continue
		}
		machine, _ := def["machine"].(map[string]any)
		if machine == nil {
			machine = def
		}

		pm, _ := machine["perceptualMapping"].(map[string]any)
		inMap, _ := pm["input"].(map[string]any)
		offsetF, _ := inMap["offset"].(float64)
		offset := int(offsetF)
		outMap, _ := pm["output"].(map[string]any)
		outOffsetF, hasOutOffset := outMap["offset"].(float64)
		outOffset := int(outOffsetF)

		inputSeqs, _ := machine["inputSequences"].([]any)
		hasOracle := false
		for _, rawSeq := range inputSeqs {
			sm, _ := rawSeq.(map[string]any)
			meta, _ := sm["metadata"].(map[string]any)
			if _, ok := meta["expectedOutputCount"].(float64); ok {
				hasOracle = true
				break
			}
			if _, ok := parseVector(meta["expectedOutputVector"]); ok {
				hasOracle = true
				break
			}
		}
		if !hasOracle {
			for idx := range inputSeqs {
				notCompared(fmt.Sprintf("seq:%s#%d", rel, idx), "no declared oracle")
			}
			continue
		}

		regCode, regBody := httpJSON(t, client, http.MethodPost, srv.URL+"/api/machines", def)
		regMachine, _ := regBody["machine"].(map[string]any)
		regID, _ := regMachine["id"].(string)
		if regCode != http.StatusOK || regID == "" {
			fail("register:"+rel, fmt.Sprintf("code=%d body=%v", regCode, regBody))
			continue
		}

		for idx, rawSeq := range inputSeqs {
			sm, _ := rawSeq.(map[string]any)
			meta, _ := sm["metadata"].(map[string]any)
			expCountF, hasExpCount := meta["expectedOutputCount"].(float64)
			expVec, hasExpVec := parseVector(meta["expectedOutputVector"])
			checkID := fmt.Sprintf("seq:%s#%d", rel, idx)
			if !hasExpCount && !hasExpVec {
				notCompared(checkID, "no declared oracle")
				continue
			}

			httpJSON(t, client, http.MethodPost, srv.URL+"/api/engine/reset", nil)
			var emitted [][]float64
			events, _ := sm["events"].([]any)
			stepProblem := ""
			for _, ev := range events {
				vals, ok := parseVector(ev)
				if !ok {
					stepProblem = "non-numeric sequence event"
					break
				}
				if offset+len(vals) > isoDim {
					stepProblem = fmt.Sprintf("offset %d + len %d > eventDimension %d", offset, len(vals), isoDim)
					break
				}
				// The machine's own transition route, which reports what the
				// machine presents (mergedOutput, its declared fold) beside the
				// arbiter's pick (machineOutput). The oracle is the fold
				// (RealityEngine_CI corpus-replay.py, RealityEngine_Machines#503):
				// a step that emitted counts once, and its value is mergedOutput.
				code, resp := httpJSON(t, client, http.MethodPost, srv.URL+"/api/machines/"+regID+"/process", map[string]any{"inputEvent": vals})
				if code != http.StatusOK {
					stepProblem = fmt.Sprintf("/api/machines/:id/process status %d", code)
					break
				}
				resMap := resp
				if inner, ok := resp["result"].(map[string]any); ok {
					resMap = inner
				}
				if _, ok := resMap["inputEvent"]; !ok {
					fail("key:machine-process.inputEvent", "missing inputEvent")
				} else if !seenCanonicalKey {
					pass("key:machine-process.inputEvent")
					seenCanonicalKey = true
				}
				if resMap["machineOutput"] != nil {
					merged, _ := parseVector(resMap["mergedOutput"])
					emitted = append(emitted, merged)
				}
			}
			if stepProblem != "" {
				fail(checkID, stepProblem)
				continue
			}
			if hasExpCount && len(emitted) != int(expCountF) {
				fail(checkID, fmt.Sprintf("emitted %d outputs, expected %d", len(emitted), int(expCountF)))
				continue
			}
			if hasExpVec {
				matched := len(emitted) > 0 && sameVec(emitted[len(emitted)-1], expVec)
				var slice []float64
				if !matched && hasOutOffset {
					stCode, stBody := httpJSON(t, client, http.MethodGet, srv.URL+"/api/perceptual-simulation/state", nil)
					if stCode == http.StatusOK {
						if stMap, ok := stBody["state"].(map[string]any); ok {
							if space, ok := parseVector(stMap["perceptualSpace"]); ok && outOffset >= 0 && outOffset+len(expVec) <= len(space) {
								slice = space[outOffset : outOffset+len(expVec)]
								matched = sameVec(slice, expVec)
							}
						}
					}
				}
				if !matched {
					fail(checkID, fmt.Sprintf("emitted=%v slice=%v expected=%v", emitted, slice, expVec))
					continue
				}
			}
			pass(checkID)
		}
		httpJSON(t, client, http.MethodDelete, srv.URL+"/api/machines/"+regID, nil)
	}

	knownPath := filepath.Join("..", "..", "conformance", "known-failures.json")
	var known knownFailuresFile
	if rawKnown, kErr := os.ReadFile(knownPath); kErr == nil {
		if jErr := json.Unmarshal(rawKnown, &known); jErr != nil {
			t.Fatalf("parse %s: %v", knownPath, jErr)
		}
	}

	var passed, knownFailing, skipped, unexpectedFail, stale, unclassified, orphaned []string
	for id, outcome := range results {
		entry, isKnown := known.Entries[id]
		switch {
		case strings.HasPrefix(outcome, "not-compared:"):
			skipped = append(skipped, id)
		case outcome == "" && !isKnown:
			passed = append(passed, id)
		case outcome == "" && isKnown:
			stale = append(stale, id)
		case strings.HasPrefix(outcome, "FAIL:") && isKnown:
			knownFailing = append(knownFailing, id)
			iss := strings.TrimSpace(entry.Issue)
			if iss == "" || iss == "UNCLASSIFIED" {
				unclassified = append(unclassified, id)
			}
		case strings.HasPrefix(outcome, "FAIL:") && !isKnown:
			unexpectedFail = append(unexpectedFail, fmt.Sprintf("%s => %s", id, outcome))
		}
	}
	for id := range known.Entries {
		if _, seen := results[id]; !seen {
			orphaned = append(orphaned, id)
		}
	}
	t.Logf("R1 corpus conformance summary: corpusFiles=%d passed=%d knownFailing=%d notCompared=%d unexpectedFailures=%d staleKnown=%d",
		len(files), len(passed), len(knownFailing), len(skipped), len(unexpectedFail), len(stale))
	if len(unclassified) > 0 {
		t.Errorf("known-failures entries must name a tracking issue: %v", unclassified)
	}
	if len(orphaned) > 0 {
		t.Errorf("orphaned known-failures entries not reached by corpus run: %v", orphaned)
	}
	if len(stale) > 0 {
		t.Errorf("stale known-failures entries must be removed: %v", stale)
	}
	if len(unexpectedFail) > 0 {
		t.Fatalf("unexpected R1 corpus failures:\n%s", strings.Join(unexpectedFail, "\n"))
	}
}
