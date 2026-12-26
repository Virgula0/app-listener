//go:build ci

package daemon

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// Compiled only with -tags ci, which release builds never set. forensicsFaultEnv lists probes
// ("monitor", "network") whose attach fails, so the integration suite can show a degraded segment
// next to a guard that still denies. forensicsStartEnv starts a dataset of that name at daemon
// start: the suite has no forensics client of its own (the socket admits only this binary).
// forensicsScorerEnv ("ok", "crash") scores a synthetic batch in a jailed worker once collecting.
const (
	forensicsFaultEnv = "APPLISTENER_TEST_FORENSICS_FAIL"
	forensicsStartEnv = "APPLISTENER_TEST_FORENSICS_START"

	forensicsScorerEnv = "APPLISTENER_TEST_FORENSICS_SCORER"

	// forensicsHabitEnv is how much baseline a rule proposal needs: the suite can't wait a day.
	forensicsHabitEnv = "APPLISTENER_TEST_FORENSICS_MIN_HABIT"
)

func init() {
	if d, err := time.ParseDuration(os.Getenv(forensicsHabitEnv)); err == nil {
		minHabit = d
	}
}

func injectedForensicsFault(probe string) error {
	for p := range strings.SplitSeq(os.Getenv(forensicsFaultEnv), ",") {
		if p == probe {
			return fmt.Errorf("injected %s attach failure", probe)
		}
	}
	return nil
}

func testForensicsAutostart(f *forensicsService) bool {
	name := os.Getenv(forensicsStartEnv)
	if name == "" {
		return false
	}
	if _, err := f.handler(); err != nil {
		log.Errorf("test: forensics autostart: %v", err)
		return true
	}
	ds, seg, err := f.coll.Start(context.Background(), store.DatasetConfig{Name: name})
	if err != nil {
		log.Errorf("test: forensics autostart: %v", err)
		return true
	}
	log.Warnf("test: forensics dataset %s collecting (segment %d)", ds.ID, seg.ID)
	if mode := os.Getenv(forensicsScorerEnv); mode != "" {
		go testScorer(f, mode == "crash")
	}
	return true
}

// testScorer scores three samples with a rarity model fitted on them; crash makes the second kill
// its worker.
func testScorer(f *forensicsService, crash bool) {
	samples := make([]model.Sample, 3)
	for i := range samples {
		samples[i] = model.Sample{Episode: fmt.Sprintf("test:%d", i),
			Vector: features.Vector{Values: make([]float32, len(features.Schema))},
			Tuples: []model.Tuple{{Exe: 1, Edge: 1, Object: uint64(i), Count: 1}}} //nolint:gosec // 0..2
	}
	c, err := testModel(samples)
	if err != nil {
		log.Errorf("test: scorer model: %v", err)
		return
	}
	if crash {
		samples[1].Episode = scorer.FaultCrash
	}
	var got []string
	for _, r := range f.scorer.Score(f.scoring, c, samples) {
		if r.Unscored != "" {
			got = append(got, "unscored")
		} else {
			got = append(got, r.By.String())
		}
	}
	log.Warnf("test: scorer results %s", strings.Join(got, ","))
}

func testModel(corpus []model.Sample) (*model.Container, error) {
	m, err := rarity.Fit(context.Background(), corpus, model.FitOptions{})
	if err != nil {
		return nil, err
	}
	raw := make([]float64, len(corpus))
	for i := range corpus {
		raw[i], _ = m.Score(&corpus[i])
	}
	fu, err := fusion.Fit(map[model.Kind][]float64{model.KindRarity: raw})
	if err != nil {
		return nil, err
	}
	return &model.Container{Header: model.Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
		SampleVersion: model.SampleVersion, Card: []byte("{}")}, Sections: append(m.Sections(), fu.Sections()...)}, nil
}
