package editbackend

import (
	"errors"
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
