package explain

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// describe states one record as observed. Denied and failed operations are only ever "attempted".
func describe(r *forensics.Record) string {
	return "pid " + strconv.FormatUint(uint64(r.Proc.PID), 10) + ": " + observed(r)
}

func observed(r *forensics.Record) string {
	switch r.Outcome {
	case forensics.OutcomeDenied:
		return "attempted " + attempt(r) + ": denied" + via(r) + count(r)
	case forensics.OutcomeFailed:
		return "attempted " + attempt(r) + ": failed" + via(r) + count(r)
	}
	return action(r) + count(r)
}

func attempt(r *forensics.Record) string {
	op := r.Op
	if g := graph.GateOf(r); g != "" {
		op = g
	}
	if o := object(r); o != "" {
		return op + " of " + o
	}
	return op
}

func via(r *forensics.Record) string {
	var parts []string
	if r.Hook != "" {
		parts = append(parts, "hook "+r.Hook)
	}
	if r.Reason != "" {
		parts = append(parts, "reason "+r.Reason)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func count(r *forensics.Record) string {
	if r.Count > 1 {
		return " (" + strconv.FormatUint(uint64(r.Count), 10) + " events)"
	}
	return ""
}

func action(r *forensics.Record) string {
	o := object(r)
	switch r.Op {
	case "READ":
		return sized("read", "of", o, r.Bytes)
	case "WRITE":
		return sized("wrote", "to", o, r.Bytes)
	case "SEND":
		return sized("sent", "to", o, r.Bytes)
	case "RECV":
		return sized("received", "from", o, r.Bytes)
	case "CONNECT":
		return "connected to " + cmp.Or(o, "an unrecorded endpoint")
	case "DELETE":
		return "unlinked " + o
	case "RENAME":
		if r.Hook == rules.RenameVictimHook {
			return "replaced " + o + " by renaming " + r.Dest + " over it"
		}
	case "EXEC":
		return "executed " + r.ExePath + " (exe " + r.Exe.String() + ")"
	case "FORK":
		return "was forked by pid " + strconv.FormatUint(uint64(r.Parent.PID), 10)
	case "EXIT":
		return "exited"
	}
	return strings.TrimSpace(r.Op + " " + o)
}

// sized states a byte count only when the record has one: 0 is "not reported", never "zero".
func sized(verb, prep, obj string, n int64) string {
	if n > 0 {
		return verb + " " + strconv.FormatInt(n, 10) + " B " + prep + " " + obj
	}
	return verb + " " + prep + " " + obj + " (size not reported)"
}

func object(r *forensics.Record) string {
	switch {
	case r.Path != "":
		return r.Path
	case r.Endpoint != "":
		return r.Endpoint
	case r.Domain != "":
		return r.Domain
	case !r.File.IsZero():
		return "inode " + r.File.String()
	}
	return r.Resource
}

// exeOf is r's exe, else the exe another record of the same process names.
func exeOf(r *forensics.Record, byID map[int64]*forensics.Record) forensics.InodeKey {
	if !r.Exe.IsZero() {
		return r.Exe
	}
	for _, o := range byID {
		if o.Proc == r.Proc && !o.Exe.IsZero() {
			return o.Exe
		}
	}
	return forensics.InodeKey{}
}

func reason(h *rules.Hit, byID map[int64]*forensics.Record, opts *Options) doc.Reason {
	out := doc.Reason{Source: doc.SourceRule, Detector: h.Detector, Evidence: h.Evidence}
	last := byID[h.Evidence[len(h.Evidence)-1]]
	switch h.Detector {
	case rules.DetectorSecretThenNewEndpoint:
		out.Window = h.Window
		out.Text = newEndpointText(last.Endpoint, exeOf(last, byID), h.Window)
		if h.OpenWorld > 0 {
			out.Text += openWorldText(h, byID)
		}
	case rules.DetectorBypassClasses:
		out.Text = strconv.Itoa(len(h.Classes)) + " distinct bypass classes denied: " + strings.Join(h.Classes, ", ")
	case rules.DetectorSelfDelete:
		verb := " unlinked its own executable "
		if last.Hook == rules.RenameVictimHook {
			verb = " replaced its own executable by a rename over "
		}
		out.Text = "exe " + exeOf(last, byID).String() + verb + object(last) + " after a secret read"
	case rules.DetectorStagingWrite:
		out.Text = stagingText(h, byID, opts.Classify)
	default:
		out.Text = h.Detector
	}
	return out
}

func newEndpointText(endpoint string, exe forensics.InodeKey, w doc.Window) string {
	if w == (doc.Window{}) {
		return "endpoint " + endpoint + " not contacted by exe " + exe.String() +
			" earlier in this episode (no history available)"
	}
	return "endpoint " + endpoint + " never contacted by exe " + exe.String() + " in the history window " +
		windowText(w)
}

// openWorldText says why an open-world exe's new endpoint still counts: the read it follows is not
// that exe's habit in the history.
func openWorldText(h *rules.Hit, byID map[int64]*forensics.Record) string {
	read, contact := byID[h.Evidence[0]], byID[h.Evidence[len(h.Evidence)-1]]
	exe := exeOf(contact, byID)
	text := "; it contacted " + strconv.Itoa(h.OpenWorld) + " distinct endpoints in the history window, so a new " +
		"one alone is usual for it, but "
	if readExe := exeOf(read, byID); readExe != exe {
		return text + "the secret was read by another exe, " + readExe.String()
	}
	if read.Resource == "" {
		return text + "it never read " + object(read) + " there"
	}
	return text + "it never read resource " + read.Resource + " there"
}

// windowText is "<from> to <to> (<span>)", UTC.
func windowText(w doc.Window) string {
	span := time.Duration(w.To - w.From)
	var s string
	if days := span / (24 * time.Hour); days >= 1 {
		s = strconv.FormatInt(int64(days), 10) + " days"
	} else {
		s = span.Round(time.Second).String()
	}
	return time.Unix(0, w.From).UTC().Format(time.RFC3339) + " to " +
		time.Unix(0, w.To).UTC().Format(time.RFC3339) + " (" + s + ")"
}

func stagingText(h *rules.Hit, byID map[int64]*forensics.Record, classify graph.ClassifyFunc) string {
	var read, wrote int64
	var target string
	how, writer := "reading", byID[h.Evidence[len(h.Evidence)-1]]
	for _, id := range h.Evidence {
		r := byID[id]
		switch {
		case r == nil:
		case graph.IsSecretRead(r, classify):
			read += r.Bytes
			if writer != nil && r.Proc != writer.Proc {
				how = "another process read"
			}
		default:
			wrote += r.Bytes
			target = object(r)
		}
	}
	return "wrote " + strconv.FormatInt(wrote, 10) + " B to " + target +
		" outside the protected resources after " + how + " " + strconv.FormatInt(read, 10) + " B of secrets"
}

var inferences = map[string]doc.Inference{
	rules.DetectorSecretThenNewEndpoint: {Text: InferencePrefix + "possible credential exfiltration",
		Unverifiable: "payload content is not recorded: the bytes sent are not shown to contain the secret"},
	rules.DetectorBypassClasses: {Text: InferencePrefix + "likely attempts to read around the guard",
		Unverifiable: "intent; every listed operation was denied, so nothing was read through them"},
	rules.DetectorSelfDelete: {Text: InferencePrefix + "possible anti-forensics: the binary removed itself",
		Unverifiable: "why it was removed, and whether a copy remains elsewhere"},
	rules.DetectorStagingWrite: {Text: InferencePrefix + "possible staging of the secret for later exfiltration",
		Unverifiable: "file content is not recorded: a matching size is not matching content"},
}

// addInference adds h's inference once per detector, merging the evidence of repeat hits.
func addInference(list []doc.Inference, h *rules.Hit) []doc.Inference {
	in, ok := inferences[h.Detector]
	if !ok {
		return list
	}
	for i := range list {
		if list[i].Text == in.Text {
			for _, id := range h.Evidence {
				if !slices.Contains(list[i].Evidence, id) {
					list[i].Evidence = append(list[i].Evidence, id)
				}
			}
			return list
		}
	}
	in.Evidence = append([]int64(nil), h.Evidence...)
	return append(list, in)
}
