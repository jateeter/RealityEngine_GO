package conformance_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	defaultUpstreamCIRepo       = "https://github.com/jateeter/RealityEngine_CI.git"
	defaultUpstreamMachinesRepo = "https://github.com/jateeter/RealityEngine_Machines.git"
	manifestRelPath             = "config/regression-corpus.txt"
)

type resolvedCorpus struct {
	ManifestPath   string
	ManifestSource string
	ManifestSHA256 string
	CorpusDir      string
	CorpusSource   string
	Files          []string
	Excluded       []string
	Warnings       []string
	cleanupDirs    []string
}

func (r *resolvedCorpus) Cleanup() {
	for _, d := range r.cleanupDirs {
		_ = os.RemoveAll(d)
	}
}

func (r *resolvedCorpus) SummaryLine() string {
	return fmt.Sprintf("corpus-replay: manifest=%s sha256=%s corpus=%s files=%d excluded=%d",
		r.ManifestSource, r.ManifestSHA256, r.CorpusSource, len(r.Files), len(r.Excluded))
}

type resolveOptions struct {
	WorkspaceRoot        string
	EnvManifest          string
	EnvMachinesDir       string
	UpstreamCIRepo       string
	UpstreamMachinesRepo string
	DisableUpstream      bool
}

func defaultResolveOptions(repoRoot string) resolveOptions {
	workspace := strings.TrimSpace(os.Getenv("RE_WORKSPACE_ROOT"))
	if workspace == "" {
		workspace = filepath.Clean(filepath.Join(repoRoot, ".."))
		// Support worktrees nested under .claude/worktrees/<name> or similar.
		if _, err := os.Stat(filepath.Join(workspace, "RealityEngine_Machines")); err != nil {
			alt := filepath.Clean(filepath.Join(repoRoot, "..", "..", "..", ".."))
			if _, err2 := os.Stat(filepath.Join(alt, "RealityEngine_Machines")); err2 == nil {
				workspace = alt
			}
		}
	}
	ciRepo := strings.TrimSpace(os.Getenv("RE_UPSTREAM_CI_REPO"))
	if ciRepo == "" {
		ciRepo = defaultUpstreamCIRepo
	}
	machinesRepo := strings.TrimSpace(os.Getenv("RE_UPSTREAM_MACHINES_REPO"))
	if machinesRepo == "" {
		machinesRepo = defaultUpstreamMachinesRepo
	}
	return resolveOptions{
		WorkspaceRoot:        workspace,
		EnvManifest:          strings.TrimSpace(os.Getenv("RE_CORPUS_MANIFEST")),
		EnvMachinesDir:       strings.TrimSpace(os.Getenv("RE_MACHINES_DIR")),
		UpstreamCIRepo:       ciRepo,
		UpstreamMachinesRepo: machinesRepo,
		DisableUpstream:      os.Getenv("RE_CORPUS_NO_UPSTREAM") == "1",
	}
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// inspectSiblingRepo returns the short HEAD commit and an optional warning if the
// sibling checkout is not at its origin/main.
func inspectSiblingRepo(name, repoDir string) (string, string) {
	commit, err := gitOutput(repoDir, "rev-parse", "--short=12", "HEAD")
	if err != nil || commit == "" {
		return "unknown", fmt.Sprintf("sibling %s (%s): not a git checkout", name, repoDir)
	}
	branch, err := gitOutput(repoDir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || branch == "" {
		branch = "detached"
	}
	counts, err := gitOutput(repoDir, "rev-list", "--left-right", "--count", "origin/main...HEAD")
	if err != nil {
		return commit, fmt.Sprintf("sibling %s at %s (branch %s): origin/main ref unavailable", name, commit, branch)
	}
	fields := strings.Fields(counts)
	behind, ahead := 0, 0
	if len(fields) == 2 {
		behind, _ = strconv.Atoi(fields[0])
		ahead, _ = strconv.Atoi(fields[1])
	}
	if branch != "main" || behind != 0 || ahead != 0 {
		return commit, fmt.Sprintf("sibling %s is not at origin/main: commit=%s branch=%s behind=%d ahead=%d",
			name, commit, branch, behind, ahead)
	}
	return commit, ""
}

func parseManifestEntries(raw []byte) ([]string, string) {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	var entries []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entries = append(entries, filepath.ToSlash(line))
	}
	return entries, digest
}

func sparseFetchUpstream(repoURL string, sparsePaths []string) (string, string, error) {
	tmpDir, err := os.MkdirTemp("", "re-corpus-upstream-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp dir: %w", err)
	}
	cloneArgs := []string{"clone", "--depth", "1", "--filter=blob:none", "--sparse", "--branch", "main", repoURL, tmpDir}
	if out, err := exec.Command("git", cloneArgs...).CombinedOutput(); err != nil {
		// Fall back to standard shallow clone if the server or local bare repo does not support partial clone filter.
		_ = os.RemoveAll(tmpDir)
		tmpDir, err = os.MkdirTemp("", "re-corpus-upstream-*")
		if err != nil {
			return "", "", fmt.Errorf("create temp dir: %w", err)
		}
		fallbackArgs := []string{"clone", "--depth", "1", "--sparse", "--branch", "main", repoURL, tmpDir}
		if out2, err2 := exec.Command("git", fallbackArgs...).CombinedOutput(); err2 != nil {
			_ = os.RemoveAll(tmpDir)
			return "", "", fmt.Errorf("git clone %s failed: %v (%s / %s)", repoURL, err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	spArgs := append([]string{"-C", tmpDir, "sparse-checkout", "set", "--no-cone"}, sparsePaths...)
	if out, err := exec.Command("git", spArgs...).CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", "", fmt.Errorf("git sparse-checkout %s failed: %v (%s)", repoURL, err, strings.TrimSpace(string(out)))
	}
	commit, err := gitOutput(tmpDir, "rev-parse", "--short=12", "HEAD")
	if err != nil || commit == "" {
		_ = os.RemoveAll(tmpDir)
		return "", "", fmt.Errorf("read HEAD commit of %s: %w", repoURL, err)
	}
	return tmpDir, commit, nil
}

// resolveRegressionCorpus implements the shared 4-step standalone corpus resolution
// contract (RealityEngine_CI#1024 / RealityEngine_GO#68):
//  1. Explicit RE_CORPUS_MANIFEST / RE_MACHINES_DIR
//  2. Sibling checkouts (reporting commit/branch/behind if off origin/main)
//  3. Runtime sparse fetch from upstream default branches (no stored copy)
//  4. Hard failure (never a count-based or alphabetical fallback)
func resolveRegressionCorpus(opts resolveOptions) (*resolvedCorpus, error) {
	res := &resolvedCorpus{}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			res.Cleanup()
		}
	}()

	// Step 1-4 for manifest.
	switch {
	case opts.EnvManifest != "":
		if _, err := os.Stat(opts.EnvManifest); err != nil {
			return nil, fmt.Errorf("RE_CORPUS_MANIFEST unreadable (%s): %w", opts.EnvManifest, err)
		}
		res.ManifestPath = opts.EnvManifest
		res.ManifestSource = "env:" + opts.EnvManifest
	default:
		siblingCI := filepath.Join(opts.WorkspaceRoot, "RealityEngine_CI")
		siblingManifest := filepath.Join(siblingCI, filepath.FromSlash(manifestRelPath))
		if info, err := os.Stat(siblingManifest); err == nil && !info.IsDir() {
			commit, warn := inspectSiblingRepo("RealityEngine_CI", siblingCI)
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			res.ManifestPath = siblingManifest
			res.ManifestSource = "sibling:" + commit
		} else {
			if opts.DisableUpstream {
				return nil, fmt.Errorf("UNAVAILABLE: manifest not found at %s and upstream fetch disabled", siblingManifest)
			}
			tmpDir, commit, fetchErr := sparseFetchUpstream(opts.UpstreamCIRepo, []string{manifestRelPath})
			if fetchErr != nil {
				return nil, fmt.Errorf("UNAVAILABLE: failed to fetch manifest from %s: %w", opts.UpstreamCIRepo, fetchErr)
			}
			res.cleanupDirs = append(res.cleanupDirs, tmpDir)
			res.ManifestPath = filepath.Join(tmpDir, filepath.FromSlash(manifestRelPath))
			res.ManifestSource = "upstream:" + commit
		}
	}

	rawManifest, err := os.ReadFile(res.ManifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", res.ManifestPath, err)
	}
	entries, digest := parseManifestEntries(rawManifest)
	if len(entries) == 0 {
		return nil, fmt.Errorf("manifest %s declared 0 entries", res.ManifestPath)
	}
	res.ManifestSHA256 = digest

	// Step 1-4 for corpus directory.
	switch {
	case opts.EnvMachinesDir != "":
		info, err := os.Stat(opts.EnvMachinesDir)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("RE_MACHINES_DIR unreadable (%s): %v", opts.EnvMachinesDir, err)
		}
		res.CorpusDir = opts.EnvMachinesDir
		res.CorpusSource = "env:" + opts.EnvMachinesDir
	default:
		siblingRepo := filepath.Join(opts.WorkspaceRoot, "RealityEngine_Machines")
		siblingMachines := filepath.Join(siblingRepo, "machines")
		if info, err := os.Stat(siblingMachines); err == nil && info.IsDir() {
			commit, warn := inspectSiblingRepo("RealityEngine_Machines", siblingRepo)
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			res.CorpusDir = siblingMachines
			res.CorpusSource = "sibling:" + commit
		} else {
			if opts.DisableUpstream {
				return nil, fmt.Errorf("UNAVAILABLE: corpus directory not found at %s and upstream fetch disabled", siblingMachines)
			}
			sparsePaths := make([]string, 0, len(entries)+1)
			sparsePaths = append(sparsePaths, "semantics-manifest.json")
			for _, e := range entries {
				sparsePaths = append(sparsePaths, "machines/"+e)
			}
			tmpDir, commit, fetchErr := sparseFetchUpstream(opts.UpstreamMachinesRepo, sparsePaths)
			if fetchErr != nil {
				return nil, fmt.Errorf("UNAVAILABLE: failed to fetch corpus from %s: %w", opts.UpstreamMachinesRepo, fetchErr)
			}
			res.cleanupDirs = append(res.cleanupDirs, tmpDir)
			res.CorpusDir = filepath.Join(tmpDir, "machines")
			res.CorpusSource = "upstream:" + commit
		}
	}

	for _, rel := range entries {
		full := filepath.Join(res.CorpusDir, filepath.FromSlash(rel))
		info, statErr := os.Stat(full)
		if statErr == nil && !info.IsDir() {
			res.Files = append(res.Files, rel)
			continue
		}
		if strings.HasPrefix(rel, "domains/") {
			return nil, fmt.Errorf("manifest entry %q missing from corpus %s", rel, res.CorpusDir)
		}
		res.Excluded = append(res.Excluded, rel)
	}
	if len(res.Files) == 0 {
		return nil, fmt.Errorf("manifest %s matched 0 files in corpus %s (refusing count-based fallback)", res.ManifestPath, res.CorpusDir)
	}

	cleanupOnErr = false
	return res, nil
}

func runGitForTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func initGitRepoForTest(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitForTest(t, dir, "init", "-b", "main")
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitForTest(t, dir, "add", ".")
	runGitForTest(t, dir, "commit", "-m", "init")
	return runGitForTest(t, dir, "rev-parse", "--short=12", "HEAD")
}

func TestCorpusResolutionContract(t *testing.T) {
	// Build two tiny local git repos representing upstream CI and Machines.
	upstreamRoot := t.TempDir()
	ciUpstream := filepath.Join(upstreamRoot, "ci")
	machinesUpstream := filepath.Join(upstreamRoot, "machines")

	ciCommit := initGitRepoForTest(t, ciUpstream, map[string]string{
		manifestRelPath: "# test manifest\ndomains/a/M1.json\ndomains/b/M2.json\nrag_corrective_cycle.json\n",
	})
	machinesCommit := initGitRepoForTest(t, machinesUpstream, map[string]string{
		"machines/domains/a/M1.json": `{"name":"M1"}`,
		"machines/domains/b/M2.json": `{"name":"M2"}`,
		"machines/domains/c/M3.json": `{"name":"M3"}`,
	})

	// Step 3: with no siblings, fetches current manifest & named files from upstream.
	emptyWorkspace := t.TempDir()
	res, err := resolveRegressionCorpus(resolveOptions{
		WorkspaceRoot:        emptyWorkspace,
		UpstreamCIRepo:       ciUpstream,
		UpstreamMachinesRepo: machinesUpstream,
	})
	if err != nil {
		t.Fatalf("step 3 upstream fetch failed: %v", err)
	}
	defer res.Cleanup()

	if res.ManifestSource != "upstream:"+ciCommit {
		t.Fatalf("ManifestSource = %q, want upstream:%s", res.ManifestSource, ciCommit)
	}
	if res.CorpusSource != "upstream:"+machinesCommit {
		t.Fatalf("CorpusSource = %q, want upstream:%s", res.CorpusSource, machinesCommit)
	}
	if len(res.Files) != 2 || res.Files[0] != "domains/a/M1.json" || res.Files[1] != "domains/b/M2.json" {
		t.Fatalf("Files = %v, want [domains/a/M1.json domains/b/M2.json]", res.Files)
	}
	if len(res.Excluded) != 1 || res.Excluded[0] != "rag_corrective_cycle.json" {
		t.Fatalf("Excluded = %v, want [rag_corrective_cycle.json]", res.Excluded)
	}
	if !strings.Contains(res.SummaryLine(), "sha256=") || !strings.Contains(res.SummaryLine(), "files=2") {
		t.Fatalf("SummaryLine missing sha256/files: %s", res.SummaryLine())
	}

	// Adding a machine upstream changes what the next run replays without touching this repo.
	if err := os.WriteFile(filepath.Join(ciUpstream, filepath.FromSlash(manifestRelPath)),
		[]byte("domains/a/M1.json\ndomains/b/M2.json\ndomains/c/M3.json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitForTest(t, ciUpstream, "add", manifestRelPath)
	runGitForTest(t, ciUpstream, "commit", "-m", "add M3")
	res2, err := resolveRegressionCorpus(resolveOptions{
		WorkspaceRoot:        emptyWorkspace,
		UpstreamCIRepo:       ciUpstream,
		UpstreamMachinesRepo: machinesUpstream,
	})
	if err != nil {
		t.Fatalf("step 3 after upstream manifest edit failed: %v", err)
	}
	defer res2.Cleanup()
	if len(res2.Files) != 3 {
		t.Fatalf("Files after upstream update = %v, want 3 entries", res2.Files)
	}

	// Step 4: refuses count-based fallback when manifest cannot be resolved.
	if _, err := resolveRegressionCorpus(resolveOptions{
		WorkspaceRoot:   emptyWorkspace,
		DisableUpstream: true,
	}); err == nil {
		t.Fatalf("expected error when neither env, sibling, nor upstream is available")
	}

	// Step 1: explicit env vars win.
	resEnv, err := resolveRegressionCorpus(resolveOptions{
		WorkspaceRoot:   emptyWorkspace,
		EnvManifest:     filepath.Join(ciUpstream, filepath.FromSlash(manifestRelPath)),
		EnvMachinesDir:  filepath.Join(machinesUpstream, "machines"),
		DisableUpstream: true,
	})
	if err != nil {
		t.Fatalf("step 1 explicit env failed: %v", err)
	}
	defer resEnv.Cleanup()
	if !strings.HasPrefix(resEnv.ManifestSource, "env:") || !strings.HasPrefix(resEnv.CorpusSource, "env:") {
		t.Fatalf("expected env sources, got manifest=%q corpus=%q", resEnv.ManifestSource, resEnv.CorpusSource)
	}
}
