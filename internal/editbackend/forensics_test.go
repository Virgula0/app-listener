package editbackend

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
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

// jobLink is a backend with one job: its reply comes once it is canceled or release closes.
type jobLink struct {
	events            chan Message
	release, canceled chan struct{}
	mu                sync.Mutex
	started           bool
	early             int
	sent              *Request
}

func (l *jobLink) Events() <-chan Message { return l.events }

func (l *jobLink) Call(r *Request) (Message, error) {
	l.mu.Lock()
	if r.Op == OpForensicsCancel {
		defer l.mu.Unlock()
		if !l.started {
			l.early++
			return Message{}, errors.New("nothing is running")
		}
		close(l.canceled)
		return Message{}, nil
	}
	l.mu.Unlock()
	for { // the job starts only once a cancel came too early, if the test wants that
		l.mu.Lock()
		if l.early > 0 || l.release != nil {
			l.started, l.sent = true, r
			l.mu.Unlock()
			break
		}
		l.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	for i := range 3 {
		l.events <- Message{Kind: KindProgress, ForensicsProgress: &forensics.Progress{Stage: "fitting", Done: int64(i)}}
	}
	select {
	case <-l.canceled:
		return Message{}, errors.New("use of closed network connection")
	case <-l.release:
		return Message{Forensics: &wire.Response{Notes: []string{"n"}}}, nil
	}
}

func TestRunForensicsJob_ProgressThenReply(t *testing.T) {
	l := &jobLink{events: make(chan Message, 8), release: make(chan struct{}), canceled: make(chan struct{})}
	close(l.release)
	var seen []int64
	resp, err := RunForensicsJob(context.Background(), l, &wire.Request{Op: wire.OpModelTrain},
		func(p forensics.Progress) { seen = append(seen, p.Done) })
	if err != nil || len(resp.Notes) != 1 {
		t.Fatalf("%+v, %v", resp, err)
	}
	if l.sent.Op != OpForensicsJob || l.sent.Forensics.Op != wire.OpModelTrain {
		t.Fatalf("sent %+v", l.sent)
	}
	if !slices.Equal(seen, []int64{0, 1, 2}) || len(l.events) != 0 {
		t.Fatalf("progress %v, %d left for the next job", seen, len(l.events))
	}
}

// A cancel that overtakes the job's own request is repeated until the job is there to stop.
func TestRunForensicsJob_CancelBeforeItStarts(t *testing.T) {
	l := &jobLink{events: make(chan Message, 8), canceled: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := RunForensicsJob(ctx, l, &wire.Request{Op: wire.OpModelTrain}, func(forensics.Progress) {}); !errors.Is(err, ctx.Err()) || err == nil {
		t.Fatalf("canceled job: %v", err)
	}
	if l.early == 0 {
		t.Fatal("the cancel was not early: the test shows nothing")
	}
}
