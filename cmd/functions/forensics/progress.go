package forensics

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/term"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// progressLine draws the daemon's PROGRESS frames as one redrawn stderr line: a bar when the
// stage has a total, else a spinner; elapsed time either way. Nothing when stderr is no terminal.
type progressLine struct {
	w     io.Writer
	start time.Time
	stop  chan struct{}
	done  chan struct{}

	mu   sync.Mutex
	last forensics.Progress
	spin int
}

const barWidth = 24

func newProgressLine(w io.Writer) *progressLine {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(f.Fd()) {
		return nil
	}
	p := &progressLine{w: w, start: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	go p.tick()
	return p
}

// update is DoProgress's callback; nil-safe.
func (p *progressLine) update(pr forensics.Progress) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last = pr
	p.drawLocked()
}

// finish erases the line; nil-safe.
func (p *progressLine) finish() {
	if p == nil {
		return
	}
	close(p.stop)
	<-p.done
	fmt.Fprint(p.w, "\r\x1b[K")
}

func (p *progressLine) tick() {
	defer close(p.done)
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.mu.Lock()
			p.spin++
			p.drawLocked()
			p.mu.Unlock()
		}
	}
}

func (p *progressLine) drawLocked() {
	stage := clean(p.last.Stage)
	if p.last.Stage == "" {
		stage = "waiting for the daemon"
	}
	elapsed := time.Since(p.start).Truncate(time.Second)
	fmt.Fprint(p.w, "\r\x1b[K"+renderProgress(stage, p.last.Done, p.last.Total, p.spin, elapsed))
}

// renderProgress is one progress line without the terminal controls.
func renderProgress(stage string, done, total int64, spin int, elapsed time.Duration) string {
	if total <= 0 {
		return fmt.Sprintf("%c %s  %s", `|/-\`[spin%4], stage, elapsed)
	}
	done = min(max(done, 0), total)
	filled := int(done * barWidth / total)
	return fmt.Sprintf("%s  [%s%s] %3d%%  %d/%d  %s", stage, strings.Repeat("#", filled),
		strings.Repeat(" ", barWidth-filled), done*100/total, done, total, elapsed)
}
