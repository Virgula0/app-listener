package explain

import (
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

func TestModelReason_Wording(t *testing.T) {
	names := map[uint64]string{1: "/usr/bin/node", 2: "6.6.6.0/24:443"}
	const where = "the training episodes"
	connect := model.Tuple{Exe: 1, Object: 2, Count: 1}
	for connect.Op() != "CONNECT" {
		connect.Edge++
	}
	for _, tc := range []struct {
		r    model.Reason
		want string
	}{
		{model.Reason{Kind: model.ReasonTuple, Tuple: connect},
			"/usr/bin/node CONNECT 6.6.6.0/24:443: never in the training episodes"},
		{model.Reason{Kind: model.ReasonTuple, Tuple: connect, Seen: 1},
			"/usr/bin/node CONNECT 6.6.6.0/24:443: in 1 of the training episodes"},
		{model.Reason{Kind: model.ReasonTuple, Tuple: model.Tuple{Exe: 8, Edge: connect.Edge, Object: 9}, Seen: 2},
			"? CONNECT ?: in 2 of the training episodes"},
		{model.Reason{Kind: model.ReasonTransition, Exe: 1, From: model.SeqStart, To: model.SeqEnd, Seen: 3},
			"/usr/bin/node start then end: in 3 of the training episodes"},
		{model.Reason{Kind: model.ReasonFeature, Feature: features.Index("net_connects"), Seen: 4},
			"net_connects, as unusual as here: in 4 of the training episodes"},
	} {
		if got := ModelReason(&tc.r, &model.Sample{Names: names}, where); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
	if got := ModelReason(&model.Reason{Kind: model.ReasonFeature, Feature: 9999}, &model.Sample{}, where); got == "" {
		t.Error("an unknown feature has no words")
	}
}
