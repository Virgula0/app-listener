package forensics_test

import (
	"encoding/json"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

type enums struct {
	Kind    forensics.Kind    `json:"kind"`
	Outcome forensics.Outcome `json:"outcome"`
	Node    graph.NodeKind    `json:"node"`
}

func TestEnums_JSONUsesNames(t *testing.T) {
	in := enums{forensics.KindGuard, forensics.OutcomeDenied, graph.NodeUnixPeer}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"kind":"guard","outcome":"denied","node":"unix"}`; string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
	var out enums
	if err := json.Unmarshal(b, &out); err != nil || out != in {
		t.Fatalf("round trip = %+v, %v; want %+v", out, err, in)
	}
}

func TestEnums_UnknownNameRefused(t *testing.T) {
	for _, s := range []string{`{"kind":"bogus"}`, `{"outcome":"allowedx"}`, `{"node":"FILE"}`} {
		var out enums
		if err := json.Unmarshal([]byte(s), &out); err == nil {
			t.Errorf("%s decoded to %+v, want an error", s, out)
		}
	}
}
