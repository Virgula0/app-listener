package editbackend

import (
	"bufio"
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

type callerFunc func(*Request) (Message, error)

func (f callerFunc) Call(r *Request) (Message, error) { return f(r) }

func TestForensicsClient_RelaysOneFrame(t *testing.T) {
	var sent *Request
	c := ForensicsClient{C: callerFunc(func(r *Request) (Message, error) {
		sent = r
		return Message{Forensics: &wire.Response{Notes: []string{"n"}}}, nil
	})}
	resp, err := c.Do(&wire.Request{Op: wire.OpFindingsLs, Dataset: "d"})
	if err != nil || len(resp.Notes) != 1 {
		t.Fatalf("Do = %+v, %v", resp, err)
	}
	if sent.Op != OpForensics || sent.Forensics.Op != wire.OpFindingsLs || sent.Forensics.Dataset != "d" {
		t.Fatalf("sent %+v", sent)
	}
}

func TestForensicsClient_ErrorsAndEmptyReplies(t *testing.T) {
	refused := ForensicsClient{C: callerFunc(func(*Request) (Message, error) {
		return Message{Err: "daemon refused: x"}, errors.New("daemon refused: x")
	})}
	if _, err := refused.Do(&wire.Request{Op: wire.OpPing}); err == nil {
		t.Fatal("a refusal came back as success")
	}
	empty := ForensicsClient{C: callerFunc(func(*Request) (Message, error) { return Message{}, nil })}
	if _, err := empty.Do(&wire.Request{Op: wire.OpPing}); err == nil {
		t.Fatal("a reply without a frame came back as success")
	}
}

func TestMessageReaderTakesAFullForensicsFrame(t *testing.T) {
	line := `{"kind":"reply","notes":["` + strings.Repeat("a", MaxLine) + `"]}` + "\n"
	var m Message
	if err := newReaderSize(strings.NewReader(line), MaxMessageLine).Read(&m); err != nil || len(m.Notes[0]) != MaxLine {
		t.Fatalf("message line over MaxLine: %v", err)
	}
	if err := NewReader(strings.NewReader(line)).Read(&m); err == nil {
		t.Fatal("a request line over MaxLine was read")
	}
}

// A daemon reply at the frame limit, full of text that encodes worst (invalid UTF-8, control and
// format characters, HTML-special bytes), still fits one backend -> GUI line after re-encoding.
func TestMessageLine_FitsAMaxFrameReply(t *testing.T) {
	hostile := strings.Repeat("\xff\x01<>&\u202e\"\\", 512)
	size := func(r *wire.Response) int {
		var b bytes.Buffer
		if err := wire.WriteResponse(&b, r); err != nil {
			t.Fatal(err)
		}
		return b.Len()
	}
	resp := &wire.Response{Report: bytes.Repeat([]byte{0xff}, wire.MaxFrame/2), Notes: []string{hostile}}
	one := size(resp)
	resp.Notes = append(resp.Notes, hostile)
	per := size(resp) - one
	resp.Notes = slices.Repeat([]string{hostile}, (wire.MaxFrame-one)/per)
	var frame bytes.Buffer
	if err := wire.WriteResponse(&frame, resp); err != nil {
		t.Fatal(err)
	}
	if frame.Len() < wire.MaxFrame-64<<10 {
		t.Fatalf("frame is %d bytes, want close to %d", frame.Len(), wire.MaxFrame)
	}
	got, err := wire.ReadResponse(bufio.NewReader(&frame))
	if err != nil {
		t.Fatal(err)
	}
	var line bytes.Buffer
	if err := NewWriter(&line).Write(&Message{Kind: KindReply, ID: 1 << 60, Forensics: got}); err != nil {
		t.Fatal(err)
	}
	if line.Len() > MaxMessageLine {
		t.Fatalf("line is %d bytes, limit %d", line.Len(), MaxMessageLine)
	}
	var m Message
	if err := newReaderSize(&line, MaxMessageLine).Read(&m); err != nil || m.Forensics == nil ||
		len(m.Forensics.Notes) != len(resp.Notes) {
		t.Fatalf("read back: %v", err)
	}
}
