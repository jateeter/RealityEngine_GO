package engine

import (
	"strings"
	"testing"
)

// The Qdrant store (RealityEngine_CI#900): https only, and a point id is the
// UUID of sha256(<instance>:<snapshot id>)'s first 16 bytes.
func TestQdrantStoreIsHttpsOnlyAndPointIdsAreUUIDs(t *testing.T) {
	if newQdrant("http://qdrant.invalid:6333", "c", "i") != nil { // insecure-transport: negative-test
		t.Fatal("a plaintext Qdrant made a store")
	}
	t.Setenv("RE_SNAPSHOT_STORE", "qdrant:http://qdrant.invalid:6333") // insecure-transport: negative-test
	if s := snapshotStoreFromEnvironment(); s.mode != "off" {
		t.Fatalf("a plaintext Qdrant URL left the store %q, not off", s.mode)
	}
	t.Setenv("RE_SNAPSHOT_STORE", "qdrant:https://qdrant.local:6334/")
	t.Setenv("INSTANCE_UUID", "inst")
	s := snapshotStoreFromEnvironment()
	if s.mode != "qdrant" || s.qdrant.url != "https://qdrant.local:6334" || s.qdrant.collection != "re-snapshots" {
		t.Fatalf("%q %+v", s.mode, s.qdrant)
	}
	id := s.qdrant.pointID("abc")
	if len(id) != 36 || strings.ReplaceAll(id, "-", "") != sha256Hex([]byte("inst:abc"))[:32] {
		t.Fatalf("point id %s", id)
	}
	if v := sparseVector(map[int]float64{9: 0.5, 2: 1}); encodeForTest(v) != `{"indices":[2,9],"values":[1,0.5]}` {
		t.Fatalf("sparse %s", encodeForTest(v))
	}
}

func encodeForTest(v any) string { return jcs(v) }
