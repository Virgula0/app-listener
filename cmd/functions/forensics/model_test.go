package forensics

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func modelResponse(at time.Time) wire.Response {
	return wire.Response{
		Snapshot: &wire.Snapshot{Hash: "0123456789abcdef", Dataset: "d1", Episodes: 900, CollectedSec: 86400,
			Window: doc.Window{From: at.UnixNano(), To: at.Add(30 * time.Hour).UnixNano()}},
		Rare: []wire.Rare{{Episode: "b:1:2#3", Start: at.UnixNano(), Score: 0.99876, Lineage: []string{"sh", "no\x1b[2Jde"},
			Reasons: []string{"/bin/x\n CONNECT 6.6.6.0/24:443: never in the snapshot's other episodes"}}},
	}
}

func TestModelReview_Output(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	resp := modelResponse(at)
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &resp, "" })
	out, _, err := runCmd("model", "review", "01234567", "--top", "7")
	require.NoError(t, err)
	require.Equal(t, []*wire.Request{{Op: wire.OpModelReview, Snapshot: "01234567", Top: 7, Progress: true}}, d.wait())
	require.Equal(t, `snapshot 0123456789abcdef of dataset d1: 900 episodes in 1d of collection, 2026-12-01 10:00:00 to 2026-12-02 16:00:00

rarest episodes:
0.9988  2026-12-01 10:00:00  b:1:2#3
        sh > no?[2Jde
        - /bin/x? CONNECT 6.6.6.0/24:443: never in the snapshot's other episodes

Leave out what should not count as normal: forensics model train 0123456789abcdef --exclude EPISODE
`, out)
}

func TestModelTrain_Output(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	resp := modelResponse(at)
	resp.Model = &store.ModelInfo{ID: 4, Name: "m\x07", Hash: "feed", Card: model.Card{Episodes: 900, Fitted: 700, HeldOut: 180,
		Threshold: 0.9912345, ExpectedPerDay: 2.96, Rules: 12, Excluded: []string{"a", "b"},
		Examples: &model.Examples{Scripted: 640, Harmless: 410, Malicious: 2, Benign: 7},
		Metrics:  map[string]float64{"classifier_auc": 0.913, "classifier_caught": 0.506}}}
	resp.Notes = []string{"short baseline"}
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &resp, "" })
	out, errOut, err := runCmd("model", "train", "01234567", "--name", "m", "--exclude", "a", "--exclude", "b", "--attacks", "scripted")
	require.NoError(t, err)
	require.Equal(t, []*wire.Request{{Op: wire.OpModelTrain, Snapshot: "01234567", Name: "m", Attacks: wire.AttacksScripted, Exclude: []string{"a", "b"},
		Progress: true}}, d.wait())
	require.Equal(t, `trained model m? (hash feed)
snapshot 0123456789abcdef of dataset d1: 900 episodes in 1d of collection, 2026-12-01 10:00:00 to 2026-12-02 16:00:00
fitted on 700 episodes, calibrated on the newest 180, 2 excluded
threshold 0.99123: about 3.0 findings a day expected
attacks learned from 640 scripted episodes (and 410 harmless ones like them), 2 findings you marked malicious and 7 benign
checked on attacks left out of the training: 51% recognized, and an attack ranked above a harmless episode 91 times in 100
12 association rules

rarest episodes it learned as normal:
0.9988  2026-12-01 10:00:00  b:1:2#3
        sh > no?[2Jde
        - /bin/x? CONNECT 6.6.6.0/24:443: never in the snapshot's other episodes
`, out)
	require.Equal(t, "note: short baseline\n", errOut)
}

func TestModelTrain_RefusesUnknownAttacks(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
	_, _, err := runCmd("model", "train", "01234567", "--attacks", "all")
	require.ErrorContains(t, err, "both, scripted, verdicts or none")
	require.Zero(t, d.prompts, "the password was asked before the flags were checked")
}

func TestModel_RefusesBadTop(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
	for _, top := range []string{"0", "-1", "101"} {
		_, _, err := runCmd("model", "review", "01234567", "--top", top)
		require.Error(t, err, top)
	}
	require.Zero(t, d.prompts, "the password was asked before the flags were checked")
}

func TestModelLs_Output(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	card := model.Card{Dataset: "d1", Threshold: 0.99123, ExpectedPerDay: 2.96}
	resp := wire.Response{Models: []wire.ModelRow{
		{ModelInfo: store.ModelInfo{Name: "old", Hash: "00112233445566778899", Card: card, Created: at}},
		{ModelInfo: store.ModelInfo{Name: "lap\x1btop", Hash: "aabbccddeeff00112233", Card: card, Created: at, Loaded: true},
			State: wire.ModelStalled, Detail: "no\nLandlock", Alerts: 4},
	}}
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &resp, "" })
	out, _, err := runCmd("model", "ls")
	require.NoError(t, err)
	require.Equal(t, []*wire.Request{{Op: wire.OpModelLs}}, d.wait())
	table, detail, _ := strings.Cut(out, "\n\n")
	require.Equal(t, []string{
		"NAME|HASH|DATASET|TRAINED|THRESHOLD|STATUS|FINDINGS 7D|EXPECTED 7D",
		"old|001122334455|d1|2026-12-01 10:00:00|p99.123|not loaded|0|-",
		"lap?top|aabbccddeeff|d1|2026-12-01 10:00:00|p99.123|not scoring|4|21",
	}, columns(table))
	require.Equal(t, "lap?top: no?Landlock\n", detail)

	resp.Models = nil
	out, _, err = runCmd("model", "ls")
	require.NoError(t, err)
	require.Equal(t, "no models\n", out)
}

func TestModel_OneModelVerbs(t *testing.T) {
	info := &store.ModelInfo{Name: "m\x07", Hash: "aabbccddeeff00112233"}
	for verb, want := range map[string]struct{ op, out string }{
		"load":   {wire.OpModelLoad, "loaded model m? (aabbccddeeff): new activity is scored from now on\n"},
		"unload": {wire.OpModelUnload, "unloaded model m? (aabbccddeeff): only the rules raise findings now\n"},
		"rm":     {wire.OpModelRm, "removed model m? (aabbccddeeff)\n"},
	} {
		d := stubSystem(t, func(*wire.Request) (*wire.Response, string) {
			return &wire.Response{Model: info, Notes: []string{"n\x07"}}, ""
		})
		out, errOut, err := runCmd("model", verb, "m")
		require.NoError(t, err)
		require.Equal(t, []*wire.Request{{Op: want.op, Model: "m"}}, d.wait())
		require.Equal(t, want.out, out)
		require.Equal(t, "note: n?\n", errOut)
	}
}
