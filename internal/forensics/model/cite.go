package model

import (
	"github.com/Virgula0/app-listener/internal/forensics/episode"
)

// maxCited bounds the records one reason names.
const maxCited = 5

// Cite finds the records r rests on, in time order: the first ones of its tuple, or the two of its
// transition. A feature sums the episode up, so it cites the record that opened it.
func (e *LiveEpisode) Cite(r *Reason) []int64 {
	if r.Kind == ReasonFeature || r.Kind == ReasonExample {
		return []int64{episode.Opening(&e.Episode)}
	}
	c := citer{want: *r}
	c.want.Tuple.Count = 0
	s := sampleOf(&e.in, e.hash, &c)
	if r.Kind == ReasonTransition && r.To == SeqEnd {
		for i := range s.Seqs {
			q := &s.Seqs[i]
			if q.Exe == r.Exe && q.Tokens[len(q.Tokens)-1] == r.From {
				return []int64{c.last[i]}
			}
		}
	}
	return c.ids
}

// citer watches a sampler for one reason's records; nil watches nothing.
type citer struct {
	want Reason
	ids  []int64
	last []int64 // by sequence: the last record of its last token
}

func (c *citer) tuple(t Tuple, id int64) {
	if c != nil && c.want.Kind == ReasonTuple && t == c.want.Tuple && len(c.ids) < maxCited {
		c.ids = append(c.ids, id)
	}
}

// token: record id adds tok to sequence i, which so far is q.
func (c *citer) token(i int, q *Seq, tok Token, id int64) {
	if c == nil || c.want.Kind != ReasonTransition {
		return
	}
	from, cited := SeqStart, []int64{id}
	if i == len(c.last) {
		c.last = append(c.last, id)
	} else {
		from, cited = q.Tokens[len(q.Tokens)-1], []int64{c.last[i], id}
	}
	c.last[i] = id
	if len(c.ids) == 0 && from != tok && q.Exe == c.want.Exe && from == c.want.From && tok == c.want.To {
		c.ids = cited
	}
}
