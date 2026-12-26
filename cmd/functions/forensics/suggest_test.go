package forensics

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

type suggestion struct {
	conf, dir string
	finding   *doc.Finding
	puts      []string
	questions []string
	yes       bool
	putErr    error
}

// stubSuggestion is a daemon whose finding proposes removing /usr/bin/true from its one section.
func stubSuggestion(t *testing.T) *suggestion {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "secret")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := &suggestion{dir: dir, conf: "[watch \"" + dir + "\"]\nneed_encryption: false\n\"/usr/bin/true\"\n\"/usr/bin/false\"\n",
		finding: &doc.Finding{ID: 12, SuggestedRule: "/usr/bin/true never used it.",
			RuleEdits: []doc.RuleEdit{{Section: dir, Line: "/usr/bin/true"}}}}
	d := stubSystem(t, func(req *wire.Request) (*wire.Response, string) {
		if req.Op != wire.OpFinding || req.Finding != 12 {
			return nil, "unexpected " + req.Op
		}
		return &wire.Response{Finding: g.finding}, ""
	})
	sys.fetchConfig = func(pw string) ([]byte, error) {
		if pw != "pw" || d.prompts != 1 {
			t.Errorf("password %q asked %d times", pw, d.prompts)
		}
		return []byte(g.conf), nil
	}
	sys.putConfig = func(_ string, base, edited []byte) error {
		if g.putErr != nil {
			return g.putErr
		}
		if string(base) != g.conf {
			return editprotected.ErrConfigChanged
		}
		g.puts = append(g.puts, string(edited))
		return nil
	}
	sys.confirm = func(q string) (bool, error) {
		g.questions = append(g.questions, q)
		return g.yes, nil
	}
	return g
}

func TestSuggestCmd_ShowsAndChangesNothing(t *testing.T) {
	g := stubSuggestion(t)
	g.yes = true
	out, _, err := runCmd("suggest", "12")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/usr/bin/true never used it.", "\n-\"/usr/bin/true\"", "\n+# reviewed: \"/usr/bin/true\" none",
		"suggest apply 12"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if len(g.puts)+len(g.questions) != 0 {
		t.Errorf("suggest asked %q, applied %q", g.questions, g.puts)
	}
}

func TestSuggestedRule_GoesThroughCAS(t *testing.T) {
	g := stubSuggestion(t)
	if _, _, err := runCmd("suggest", "apply", "12"); err != nil || len(g.questions) != 1 || len(g.puts) != 0 {
		t.Fatalf("a refusal: %v, asked %q, applied %q", err, g.questions, g.puts)
	}
	g = stubSuggestion(t)
	g.yes = true
	out, _, err := runCmd("suggest", "apply", "12")
	if err != nil || len(g.puts) != 1 {
		t.Fatalf("applied %q, %v", g.puts, err)
	}
	if strings.Contains(g.puts[0], "\n\"/usr/bin/true\"") || !strings.Contains(g.puts[0], "\n\"/usr/bin/false\"") {
		t.Errorf("sent:\n%s", g.puts[0])
	}
	if !strings.Contains(out, "reloaded") {
		t.Errorf("success not said:\n%s", out)
	}
	// The file moved while the question was open.
	g = stubSuggestion(t)
	g.yes = true
	sys.confirm = func(string) (bool, error) {
		g.conf += "# someone else\n"
		return true, nil
	}
	if _, _, err := runCmd("suggest", "apply", "12"); !errors.Is(err, editprotected.ErrConfigChanged) || len(g.puts) != 0 {
		t.Errorf("a changed file: %v, applied %q", err, g.puts)
	}
}

func TestSuggestCmd_NothingToApply(t *testing.T) {
	for name, change := range map[string]func(*suggestion){
		"no proposal":        func(g *suggestion) { g.finding.SuggestedRule, g.finding.RuleEdits = "", nil },
		"by hand":            func(g *suggestion) { g.finding.RuleEdits = nil },
		"no longer in there": func(g *suggestion) { g.finding.RuleEdits[0].Line = "/usr/bin/gone" },
		"it would grant more": func(g *suggestion) {
			g.conf = strings.Replace(g.conf, "true\"", "true\" STAT", 1)
			g.finding.RuleEdits[0].Events = []string{"READ"}
		},
		"the daemon refuses it": func(g *suggestion) { g.putErr = errors.New("refused") },
	} {
		g := stubSuggestion(t)
		g.yes = true
		change(g)
		if _, _, err := runCmd("suggest", "apply", "12"); err == nil || len(g.puts) != 0 {
			t.Errorf("%s: %v, applied %q", name, err, g.puts)
		}
	}
	g := stubSuggestion(t)
	g.finding.SuggestedRule, g.finding.RuleEdits = "", nil
	if out, _, err := runCmd("suggest", "12"); err != nil || !strings.Contains(out, "no rule") {
		t.Errorf("no proposal: %q, %v", out, err)
	}
	for _, args := range [][]string{{"suggest"}, {"suggest", "x"}, {"suggest", "apply"}, {"suggest", "apply", "0"}} {
		if _, _, err := runCmd(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
