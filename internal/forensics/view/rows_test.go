package view

import (
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func TestTimeline_OrderAndColumns(t *testing.T) {
	f := stealerFinding()
	f.Timeline[0], f.Timeline[7] = f.Timeline[7], f.Timeline[0]
	rows := Timeline(f)
	if len(rows) != 8 {
		t.Fatalf("%d rows", len(rows))
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].Wall < rows[i-1].Wall {
			t.Fatalf("row %d out of time order", i)
		}
	}
	denied := rows[6]
	want := EventRow{ID: 7, Wall: t0 + 150*ms, Time: time.Unix(0, t0+150*ms).Local().Format(TimeLayout),
		Proc: "pid 12 node", Kind: "guard", Op: "OPEN", Object: "/home/u/.ssh/id_ed25519", Bytes: "-",
		Outcome: forensics.OutcomeDenied, OutcomeText: "DENIED", Detail: "hook open_by_handle_at"}
	if denied != want {
		t.Fatalf("denied row\n got %+v\nwant %+v", denied, want)
	}
	if send := rows[7]; send.Object != "1.2.3.4:443/tcp" || send.Bytes != "4100 B" || send.OutcomeText != "allowed" {
		t.Fatalf("send row %+v", send)
	}
}
