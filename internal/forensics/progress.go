package forensics

import "context"

// Progress is one step of a long dataset op (stop, start, a phase switch) shown while the client
// waits. Done/Total are a count of Stage's unit (rows, episodes); Total 0 = unknown.
type Progress struct {
	Stage string `json:"stage"`
	Done  int64  `json:"done,omitempty"`
	Total int64  `json:"total,omitempty"`
}

type progressKey struct{}

// WithProgress makes ReportProgress calls under ctx reach fn; an outer reporter is still told.
func WithProgress(ctx context.Context, fn func(Progress)) context.Context {
	outer, _ := ctx.Value(progressKey{}).(func(Progress))
	if outer != nil {
		inner := fn
		fn = func(p Progress) {
			inner(p)
			outer(p)
		}
	}
	return context.WithValue(ctx, progressKey{}, fn)
}

// ReportProgress tells ctx's reporter, if any, that stage reached done of total.
func ReportProgress(ctx context.Context, stage string, done, total int64) {
	if fn, ok := ctx.Value(progressKey{}).(func(Progress)); ok {
		fn(Progress{Stage: stage, Done: done, Total: total})
	}
}
