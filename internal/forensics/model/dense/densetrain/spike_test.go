package densetrain

import (
	"math"
	"math/rand/v2"
	"sort"
	"testing"

	"github.com/gomlx/compute/gobackend"
	"github.com/gomlx/compute/shapes"
	"github.com/gomlx/gomlx/core/graph"
	"github.com/gomlx/gomlx/core/tensors"
	"github.com/gomlx/gomlx/ml/model"
	"github.com/gomlx/gomlx/ml/train"
	"github.com/gomlx/gomlx/ml/train/loss"
	"github.com/gomlx/gomlx/ml/train/optimizer"
)

// The 3.0 spike kept as a smoke test: the pure-Go backend trains a dense AE whose exported
// weights, evaluated by plain Go, reproduce its inference and separate outliers.
const spikeDim = 78

var spikeWidths = []int{spikeDim, 32, 8, 32, spikeDim}

func spikeAE(scope *model.Scope, x *graph.Node) *graph.Node {
	for i := 1; i < len(spikeWidths); i++ {
		sub := scope.In("l%d", i)
		g := x.Graph()
		w := sub.VariableWithShape("w", shapes.Make(x.DType(), spikeWidths[i-1], spikeWidths[i])).NodeValue(g)
		b := sub.VariableWithShape("b", shapes.Make(x.DType(), spikeWidths[i])).NodeValue(g)
		x = graph.Add(graph.MatMul(x, w), graph.ExpandLeftToRank(b, 2))
		if i < len(spikeWidths)-1 {
			x = graph.Tanh(x)
		}
	}
	return x
}

func spikeData(r *rand.Rand, rows int) [][]float32 {
	mix := make([][]float64, 6)
	for i := range mix {
		mix[i] = make([]float64, spikeDim)
		for j := range mix[i] {
			mix[i][j] = r.NormFloat64() * 0.3
		}
	}
	out := make([][]float32, rows)
	for k := range out {
		row := make([]float32, spikeDim)
		z := [6]float64{}
		for i := range z {
			z[i] = r.NormFloat64()
		}
		for j := range row {
			v := 0.0
			for i := range z {
				v += z[i] * mix[i][j]
			}
			row[j] = float32(math.Tanh(v) + r.NormFloat64()*0.02)
		}
		out[k] = row
	}
	return out
}

func spikeEval(ws, bs [][]float32, x []float32) []float32 {
	for l := range ws {
		in, out := spikeWidths[l], spikeWidths[l+1]
		y := make([]float32, out)
		for o := range y {
			s := bs[l][o]
			for i := 0; i < in; i++ {
				s += x[i] * ws[l][i*out+o]
			}
			if l < len(ws)-1 {
				s = float32(math.Tanh(float64(s)))
			}
			y[o] = s
		}
		x = y
	}
	return x
}

func spikeMSE(a, b []float32) float64 {
	s := 0.0
	for i := range a {
		d := float64(a[i] - b[i])
		s += d * d
	}
	return s / float64(len(a))
}

func TestSpike_GobackendTrainsDenseAE(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	data := spikeData(r, 4096)
	backend, err := gobackend.New("")
	if err != nil {
		t.Fatal(err)
	}
	store := model.NewStore()
	store.SetParam(model.ParamInitialSeed, int64(42))
	tr := train.NewTrainer(backend, store, spikeAE, loss.MeanSquaredError,
		optimizer.Adam().LearningRate(0.003).Done(), nil, nil)
	const batch = 256
	for range 10 {
		for off := 0; off+batch <= len(data); off += batch {
			x := tensors.MustFromAnyValue(data[off : off+batch])
			if _, err := tr.TrainStep(train.Batch{Inputs: []*tensors.Tensor{x}, Labels: []*tensors.Tensor{x}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var ws, bs [][]float32
	for i := 1; i < len(spikeWidths); i++ {
		p := "/l" + string(rune('0'+i))
		ws = append(ws, tensors.MustCopyFlatData[float32](store.GetVariable(p+"/w").MustValue()))
		bs = append(bs, tensors.MustCopyFlatData[float32](store.GetVariable(p+"/b").MustValue()))
	}
	exec, err := model.NewExec(backend, store, spikeAE)
	if err != nil {
		t.Fatal(err)
	}
	probe := data[:256]
	outs, err := exec.Call(tensors.MustFromAnyValue(probe))
	if err != nil {
		t.Fatal(err)
	}
	flat := tensors.MustCopyFlatData[float32](outs[0])
	var inliers []float64
	for k, row := range probe {
		own := spikeEval(ws, bs, row)
		for j := range own {
			if d := math.Abs(float64(own[j] - flat[k*spikeDim+j])); d > 1e-4 {
				t.Fatalf("row %d col %d: evaluator %v, GoMLX %v", k, j, own[j], flat[k*spikeDim+j])
			}
		}
		inliers = append(inliers, spikeMSE(own, row))
	}
	sort.Float64s(inliers)
	for range 32 {
		row := make([]float32, spikeDim)
		for j := range row {
			row[j] = float32(r.Float64()*2 - 1)
		}
		if e := spikeMSE(spikeEval(ws, bs, row), row); e <= inliers[len(inliers)-1] {
			t.Fatalf("outlier error %v within the inliers' (max %v)", e, inliers[len(inliers)-1])
		}
	}
}
