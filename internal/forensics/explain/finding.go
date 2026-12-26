package explain

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// Cause is one reason a model (its kind) gave.
type Cause struct {
	Kind   string
	Reason model.Reason
}

// ModelOpinion is a stored model's judgment of one episode.
type ModelOpinion struct {
	Model doc.ModelScore
	Score float64
	// Window and Episodes are what the model learned from.
	Window   doc.Window
	Episodes int
	// Causes, strongest first.
	Causes []Cause
	// Broken are the model's association rules the episode breaks; Names names what they expect.
	Broken []assoc.Rule
	Names  map[uint64]string
	// Attacks names what the classifier was shown, by group.
	Attacks map[int]string
}

// ModelReasons words o's causes and cites their records; holds tells which records the finding they
// go to has.
func ModelReasons(e *model.LiveEpisode, o *ModelOpinion, holds func(id int64) bool) []doc.Reason {
	broken := brokenRules(e, o, holds)
	if len(o.Causes) == 0 {
		return append([]doc.Reason{{Source: doc.SourceModel, Detector: doc.DetectorModel, Window: o.Window,
			Text: "the whole episode is unusual; the model names no single cause", Evidence: held(holds, episode.Opening(&e.Episode))}}, broken...)
	}
	where := o.where()
	out := make([]doc.Reason, 0, len(o.Causes)+len(broken))
	for i := range o.Causes {
		c := &o.Causes[i]
		cited := held(holds, e.Cite(&c.Reason)...)
		text := ModelReason(&c.Reason, &e.Sample, where)
		if c.Kind == model.KindClassifier.String() {
			text = attackReason(&c.Reason, &e.Sample, o.Attacks)
		}
		out = append(out, doc.Reason{Source: doc.SourceModel, Detector: c.Kind, Window: o.Window, Evidence: cited, Text: text})
	}
	return append(out, broken...)
}

func (o *ModelOpinion) where() string {
	return "the model's " + strconv.Itoa(o.Episodes) + " training episodes, " + windowText(o.Window)
}

// maxTold broken rules are worded.
const maxTold = 3

// brokenRules words the rules e breaks and cites what met their conditions.
func brokenRules(e *model.LiveEpisode, o *ModelOpinion, holds func(id int64) bool) []doc.Reason {
	var out []doc.Reason
	for i := range o.Broken {
		r := &o.Broken[i]
		text := RuleText(r, &e.Sample, o.Names)
		if text == "" {
			continue
		}
		var cited []int64
		for _, t := range r.If {
			if ids := e.Cite(&model.Reason{Kind: model.ReasonTuple, Tuple: t}); len(ids) > 0 && !slices.Contains(cited, ids[0]) {
				cited = append(cited, ids[0])
			}
		}
		out = append(out, doc.Reason{Source: doc.SourceModel, Detector: model.KindAssoc.String(), Window: o.Window,
			Evidence: held(holds, cited...), Text: text + " in " + o.where()})
		if len(out) == maxTold {
			break
		}
	}
	return out
}

func held(holds func(id int64) bool, ids ...int64) []int64 {
	return slices.DeleteFunc(ids, func(id int64) bool { return !holds(id) })
}

// BuildModel is the finding for an episode only a model found unusual. Unusual is not malicious, so
// it is never above medium: that takes a protected file read or an operation denied.
func BuildModel(e *model.LiveEpisode, o *ModelOpinion, opts Options) doc.Finding {
	f, byID := newModelFinding(e, &o.Model, &opts)
	f.Score = o.Score
	f.Reasons = ModelReasons(e, o, func(id int64) bool { return byID[id] != nil })
	f.Inferences = []doc.Inference{{Text: InferencePrefix + "this program did something this host's baseline does not show",
		Unverifiable: "whether it is harmful: a new program, or a new use of one, looks the same to a model"}}
	if len(o.Causes) > 0 && o.Causes[0].Kind == model.KindClassifier.String() {
		f.Inferences = []doc.Inference{{Text: InferencePrefix + "this episode resembles attacks the model was shown",
			Unverifiable: "whether it is one: an honest use of the same program can look alike"}}
	}
	settleFacts(&f, e, byID, &opts)
	return f
}

// UnscoredReason says why m could not score e; holds is ModelReasons'.
func UnscoredReason(e *model.LiveEpisode, m *doc.ModelScore, holds func(id int64) bool) doc.Reason {
	r := doc.Reason{Source: doc.SourceModel, Detector: doc.DetectorUnscored,
		Text: "the model could not score this episode: " + m.Unscored}
	r.Evidence = held(holds, episode.Opening(&e.Episode))
	return r
}

// BuildUnscored is the finding for an episode the model could not judge: an episode that breaks the
// scorer must not go unseen.
func BuildUnscored(e *model.LiveEpisode, m *doc.ModelScore, opts Options) doc.Finding {
	f, byID := newModelFinding(e, m, &opts)
	f.Reasons = []doc.Reason{UnscoredReason(e, m, func(id int64) bool { return byID[id] != nil })}
	f.Inferences = []doc.Inference{{Text: InferencePrefix + "a limit of the scorer, or activity shaped to break it",
		Unverifiable: "which of the two; the rules judged this episode as usual"}}
	settleFacts(&f, e, byID, &opts)
	f.Severity = doc.SeverityLow
	return f
}

func newModelFinding(e *model.LiveEpisode, m *doc.ModelScore, opts *Options,
) (f doc.Finding, byID map[int64]*forensics.Record) {
	if opts.Classify == nil {
		opts.Classify = graph.DefaultClassify
	}
	f, byID = newFinding(&e.Episode, e.Records, opts)
	own := *m
	f.Sources, f.Model = []doc.Source{doc.SourceModel}, &own
	return f, byID
}

// decisive is the first of recs that was denied or read a secret, what makes a model's finding more
// than low; nil when none did. A known program's comes last: it must not cover for another's.
func decisive(recs []forensics.Record, opts *Options) *forensics.Record {
	var first *forensics.Record
	for i := range recs {
		r := &recs[i]
		if r.Outcome != forensics.OutcomeDenied && !graph.IsSecretRead(r, opts.Classify) {
			continue
		}
		if opts.Known == nil || !opts.Known(r) {
			return r
		}
		if first == nil {
			first = r
		}
	}
	return first
}

// settleFacts states the records f's reasons cite and the episode's decisive one, which sets the
// severity and whom f is about: a program's odd launcher must not answer for it.
func settleFacts(f *doc.Finding, e *model.LiveEpisode, byID map[int64]*forensics.Record, opts *Options) {
	f.Severity = doc.SeverityLow
	var strongest, cited []int64
	for i := range f.Reasons {
		if i == 0 {
			strongest = slices.Clone(f.Reasons[i].Evidence)
		}
		cited = append(cited, f.Reasons[i].Evidence...)
	}
	actor := episode.Opening(&f.Episode)
	if len(strongest) > 0 {
		actor = strongest[len(strongest)-1]
	}
	if r := decisive(e.Records, opts); r != nil {
		f.Severity, actor = doc.SeverityMedium, r.ID
		strongest, cited = append(strongest, r.ID), append(cited, r.ID)
	}
	f.Model.About = actor
	slices.SortFunc(strongest, func(a, b int64) int {
		return cmp.Or(cmp.Compare(byID[a].Wall, byID[b].Wall), cmp.Compare(a, b))
	})
	f.Facts = facts([]rules.Hit{{Evidence: cited}}, byID)
	f.Title = title([]rules.Hit{{Severity: f.Severity, Evidence: strongest}}, byID, procLabels(e.Around))
	f.Lineage = Lineage(&f.Episode, e.Around, actor)
}
