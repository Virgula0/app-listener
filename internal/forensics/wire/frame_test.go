package wire

import (
	"bufio"
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

func reader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func TestFrame_RequestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := &Request{Op: OpFindingsLs, Since: time.Unix(1700000000, 0).UTC(), Severity: doc.SeverityHigh, Limit: 5}
	if err := WriteRequest(&buf, in); err != nil {
		t.Fatal(err)
	}
	if err := WriteEnd(&buf); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(&buf)
	got, err := ReadRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Op != in.Op || !got.Since.Equal(in.Since) || got.Severity != in.Severity || got.Limit != 5 {
		t.Fatalf("round trip: got %+v", got)
	}
	if _, err := ReadRequest(r); !errors.Is(err, ErrEnd) {
		t.Fatalf("END: got %v, want ErrEnd", err)
	}
}

func TestFrame_ResponseRoundTripKeepsHostilePath(t *testing.T) {
	var buf bytes.Buffer
	in := &Response{
		Dataset: &store.Dataset{ID: "ds1", Rows: 3},
		Records: []forensics.Record{{ID: 7, Kind: forensics.KindFile, Path: "/home/u/.ssh/\xff\nid", Bytes: 411}},
		Report:  []byte("<html>\x00</html>"),
	}
	if err := WriteResponse(&buf, in); err != nil {
		t.Fatalf("a non-UTF-8 path must not fail the frame: %v", err)
	}
	got, err := ReadResponse(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	if got.Dataset.ID != "ds1" || len(got.Records) != 1 || got.Records[0].Bytes != 411 {
		t.Fatalf("round trip: got %+v", got)
	}
	if want := "/home/u/.ssh/\uFFFD\nid"; got.Records[0].Path != want {
		t.Fatalf("path = %q, want %q", got.Records[0].Path, want)
	}
	if !bytes.Equal(got.Report, in.Report) {
		t.Fatalf("report bytes changed: %q", got.Report)
	}
}

func TestFrame_ErrorLine(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteError(&buf, "no open\nsegment"); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "ERR no open segment\n" {
		t.Fatalf("got %q", buf.String())
	}
	_, err := ReadResponse(bufio.NewReader(&buf))
	var re *RemoteError
	if !errors.As(err, &re) || re.Reason != "no open segment" {
		t.Fatalf("got %v, want RemoteError", err)
	}
}

func TestFrame_LongErrorLineIsRemoteError(t *testing.T) {
	reason := "dataset reports are not supported yet: report a finding or an episode"
	var buf bytes.Buffer
	if err := WriteError(&buf, reason); err != nil {
		t.Fatal(err)
	}
	_, err := ReadResponse(bufio.NewReader(&buf))
	var re *RemoteError
	if !errors.As(err, &re) || re.Reason != reason {
		t.Fatalf("got %v, want RemoteError %q", err, reason)
	}
	// An endless ERR line is still bounded, and an OK header keeps the short cap.
	if _, err := ReadResponse(reader("ERR " + strings.Repeat("x", 1<<20) + "\n")); !errors.Is(err, ErrFrame) {
		t.Fatalf("unbounded ERR line: got %v, want ErrFrame", err)
	}
	if _, err := ReadResponse(reader("OK " + strings.Repeat("1", 80) + "\n")); !errors.Is(err, ErrFrame) {
		t.Fatalf("long OK header: got %v, want ErrFrame", err)
	}
	// The writer truncates a reason past the reader's bound instead of breaking the frame.
	buf.Reset()
	if err := WriteError(&buf, strings.Repeat("y", 2*maxErrLine)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResponse(bufio.NewReader(&buf)); !errors.As(err, &re) {
		t.Fatalf("truncated reason: got %v, want RemoteError", err)
	}
}

func TestFrame_OversizeRefusedBeforeBody(t *testing.T) {
	// No body follows: reading one would block or fail differently than ErrFrame.
	hdr := Verb + " " + strconv.Itoa(MaxFrame+1) + "\n"
	if _, err := ReadRequest(reader(hdr)); !errors.Is(err, ErrFrame) {
		t.Fatalf("got %v, want ErrFrame", err)
	}
}

func TestFrame_StrictHeader(t *testing.T) {
	for _, h := range []string{
		"FORENSICS\n", "FORENSICS \n", "FORENSICS +5\n", "FORENSICS -5\n", "FORENSICS 05\n",
		"FORENSICS 0\n", "FORENSICS 5 \n", "FORENSICS  5\n", "FORENSICS 0x5\n", "forensics 5\n",
		"OK 5\n", "FORENSICS " + strings.Repeat("9", 80) + "\n", "FORENSICS 5",
	} {
		if _, err := ReadRequest(reader(h + `{"op":"x"}`)); !errors.Is(err, ErrFrame) {
			t.Errorf("header %q: got %v, want ErrFrame", h, err)
		}
	}
}

func TestFrame_BodyChecks(t *testing.T) {
	cases := map[string]string{
		"truncated":      "FORENSICS 20\n" + `{"op":"x"}`,
		"unknown member": "FORENSICS 22\n" + `{"op":"x","evil":true}`,
		"duplicate":      "FORENSICS 20\n" + `{"op":"x","op":"y"} `,
		"not json":       "FORENSICS 3\nabc",
	}
	for name, in := range cases {
		if _, err := ReadRequest(reader(in)); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: got %v, want ErrFrame", name, err)
		}
	}
}

// PROGRESS frames precede the answer only for a request that asked; anywhere else they are
// malformed (a daemon can't slip frames into a reply that never expects them).
func TestFrame_ProgressOnlyWhenAsked(t *testing.T) {
	var buf bytes.Buffer
	for _, p := range []forensics.Progress{{Stage: "sealing segment 3", Done: 5, Total: 10}, {Stage: "applying retention"}} {
		if err := WriteProgress(&buf, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteResponse(&buf, &Response{Notes: []string{"done"}}); err != nil {
		t.Fatal(err)
	}
	var got []forensics.Progress
	resp, err := ReadResponseProgress(reader(buf.String()), func(p forensics.Progress) { got = append(got, p) })
	if err != nil || len(resp.Notes) != 1 || len(got) != 2 || got[0].Done != 5 || got[1].Stage != "applying retention" {
		t.Fatalf("progress read: %+v %+v %v", resp, got, err)
	}
	if _, err := ReadResponse(reader(buf.String())); !errors.Is(err, ErrFrame) {
		t.Fatalf("unrequested PROGRESS: %v, want ErrFrame", err)
	}
}

func TestRequest_KeepsUnmarkedFilter(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteRequest(&buf, &Request{Op: OpFindingsLs, VerdictFilter: new(doc.VerdictNone)}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRequest(bufio.NewReader(&buf))
	if err != nil || got.VerdictFilter == nil || *got.VerdictFilter != doc.VerdictNone {
		t.Fatalf("%+v, %v: unmarked became no filter", got, err)
	}
}
