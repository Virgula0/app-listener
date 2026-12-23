package assoc

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// maxItems most common items are combined.
const maxItems = 1024

// budget bounds one try's memory (nodes, 24 bytes each) and time (hops from a node to its parent): a
// count, not a clock, so that a repeated training gives the same rules.
type budget struct{ nodes, hops int }

var defaultBudget = budget{nodes: 4 << 20, hops: 1 << 30}

// errBudget: fewer episodes must be combined.
var errBudget = errors.New("too many combinations")

// tree is an FP-tree (Han, Pei, Yin 2000) over items 0..n-1, most common first: each episode is a
// path of ascending items from the root (node 0), shared with the episodes that begin alike.
type tree struct {
	nodes []node
	head  []int32  // by item: its newest node, 0 for none
	sup   []uint64 // by item: the episodes that have it
}

type node struct {
	item, parent, child, sibling int32
	same                         int32 // the item's next node
	n                            uint32
}

func newTree(items int) *tree {
	return &tree{nodes: make([]node, 1), head: make([]int32, items), sup: make([]uint64, items)}
}

// add inserts path (ascending) n times.
func (t *tree) add(path []int32, n uint32) {
	at := int32(0)
	for _, it := range path {
		next := t.nodes[at].child
		for next != 0 && t.nodes[next].item != it {
			next = t.nodes[next].sibling
		}
		if next == 0 {
			next = int32(len(t.nodes)) //nolint:gosec // bounded by budget.nodes
			t.nodes = append(t.nodes, node{item: it, parent: at, sibling: t.nodes[at].child, same: t.head[it]})
			t.nodes[at].child, t.head[it] = next, next
		}
		t.nodes[next].n += n
		at = next
	}
}

// given is the tree of the episodes that have item it, over the more common items that at least
// minN of them have. Without paths only its sup is filled.
func (t *tree) given(it int32, minN uint64, paths bool, left *budget) *tree {
	c := newTree(int(it))
	for i := t.head[it]; i != 0; i = t.nodes[i].same {
		for p := t.nodes[i].parent; p != 0; p = t.nodes[p].parent {
			c.sup[t.nodes[p].item] += uint64(t.nodes[i].n)
			left.hops--
		}
	}
	if !paths {
		return c
	}
	var path []int32
	for i := t.head[it]; i != 0; i = t.nodes[i].same {
		path = path[:0]
		for p := t.nodes[i].parent; p != 0; p = t.nodes[p].parent {
			if c.sup[t.nodes[p].item] >= minN {
				path = append(path, t.nodes[p].item)
			}
		}
		slices.Reverse(path)
		c.add(path, t.nodes[i].n)
	}
	return c
}

type miningRun struct {
	minN uint64
	left budget
	emit func(set []int32, n uint64)
}

// grow emits every set of suffix plus up to depth items of t.
func (r *miningRun) grow(ctx context.Context, t *tree, depth int, suffix []int32) error {
	for i, n := range t.sup {
		if n < r.minN {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		it := int32(i)
		set := append(slices.Clone(suffix), it)
		r.emit(set, n)
		if depth == 1 || i == 0 {
			continue
		}
		given := t.given(it, r.minN, depth > 2, &r.left)
		if r.left.hops < 0 {
			return errBudget
		}
		if err := r.grow(ctx, given, depth-1, set); err != nil {
			return err
		}
	}
	return nil
}

func compareTuples(a, b model.Tuple) int {
	return cmp.Or(cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.Edge, b.Edge), cmp.Compare(a.Object, b.Object))
}

// commonItems are the tuples at least minN episodes have, most common first, at most maxItems.
func commonItems(corpus []model.Sample, minN uint64) (items []model.Tuple, sup map[model.Tuple]uint64) {
	sup = map[model.Tuple]uint64{}
	last := map[model.Tuple]int{} // the last episode counted, plus one
	for i := range corpus {
		for _, t := range corpus[i].Tuples {
			t.Count = 0
			if last[t] != i+1 {
				last[t] = i + 1
				sup[t]++
			}
		}
	}
	for t, n := range sup {
		if n >= minN {
			items = append(items, t)
		}
	}
	slices.SortFunc(items, func(a, b model.Tuple) int { return cmp.Or(cmp.Compare(sup[b], sup[a]), compareTuples(a, b)) })
	return items[:min(len(items), maxItems)], sup
}

// build is the tree of corpus over items.
func build(ctx context.Context, corpus []model.Sample, items []model.Tuple, sup map[model.Tuple]uint64, nodes int) (*tree, error) {
	t, index := newTree(len(items)), make(map[model.Tuple]int32, len(items))
	for i, it := range items {
		index[it], t.sup[i] = int32(i), sup[it]
	}
	var path []int32
	for i := range corpus {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path = path[:0]
		for j := range corpus[i].Tuples {
			tp := corpus[i].Tuples[j]
			tp.Count = 0
			if x, ok := index[tp]; ok {
				path = append(path, x)
			}
		}
		slices.Sort(path)
		path = slices.Compact(path)
		t.add(path, 1)
		if len(t.nodes) > nodes {
			return nil, errBudget
		}
	}
	return t, nil
}

// frequent calls emit for every set of up to depth of items (commonItems') that minN episodes have,
// after all its subsets. A set holds indexes of items, descending. After errBudget some are missing.
func frequent(ctx context.Context, corpus []model.Sample, items []model.Tuple, sup map[model.Tuple]uint64,
	minN uint64, depth int, b budget, emit func(set []int32, n uint64),
) error {
	t, err := build(ctx, corpus, items, sup, b.nodes)
	if err != nil {
		return err
	}
	r := miningRun{minN: minN, left: b, emit: emit}
	return r.grow(ctx, t, depth, nil)
}
