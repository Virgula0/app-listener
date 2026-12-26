package analyze

import (
	"encoding/json"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

type allowAll struct{}

func (allowAll) Exe(forensics.InodeKey, string) features.ExeInfo {
	return features.ExeInfo{Trust: features.TrustAllowed}
}

func TestService_EpisodeReportCarriesFeatures(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	s := NewService(f.st, WithExeContext(func() features.ExeContext { return allowAll{} }))
	for _, req := range []*wire.Request{
		{Op: wire.OpReport, Finding: stored.ID, Format: "json"},
		{Op: wire.OpReport, Episode: stored.Episode.ID, Dataset: f.ds, Format: "json"},
	} {
		var got doc.Finding
		if err := json.Unmarshal(handle(t, s, req).Report, &got); err != nil {
			t.Fatal(err)
		}
		fv := got.Features
		if fv == nil || fv.Schema != features.SchemaVersion || fv.Hash != features.SchemaHash() ||
			len(fv.Values) != len(features.Schema) {
			t.Fatalf("features %+v", fv)
		}
		raw := map[string]float64{}
		for i, v := range fv.Values {
			if v.Name != features.Schema[i].Name || v.Group != string(features.Schema[i].Group) {
				t.Fatalf("column %d is %s/%s, schema says %s", i, v.Group, v.Name, features.Schema[i].Name)
			}
			raw[v.Name] = v.Raw
		}
		for name, want := range map[string]float64{
			"has_baseline": 1, "exe_unseen": 1, "secret_bytes_read": 411, "bytes_sent_after_read": 4100,
			"read_then_new_endpoint": 1, "new_endpoints_global": 1, "has_trust": 1, "actors_allowed": 1,
		} {
			if raw[name] != want {
				t.Errorf("%s = %v, want %v", name, raw[name], want)
			}
		}
	}
}

// Without a context the trust columns say they are unknown; the report still renders.
func TestService_FeaturesWithoutContext(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	var got doc.Finding
	if err := json.Unmarshal(handle(t, NewService(f.st),
		&wire.Request{Op: wire.OpReport, Finding: stored.ID, Format: "json"}).Report, &got); err != nil {
		t.Fatal(err)
	}
	if got.Features == nil {
		t.Fatal("no features")
	}
	for _, v := range got.Features.Values {
		if v.Name == "has_trust" && v.Raw != 0 {
			t.Fatal("has_trust without a context")
		}
	}
}
