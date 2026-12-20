package model

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
)

// Container encoding: little-endian, data only. Every length is checked against the caps below
// and the bytes left before anything is allocated, so a hostile blob can't make Decode allocate
// more than it holds.
const (
	containerVersion = 1
	// MaxContainer bounds a whole model file; MaxSections, MaxRank and MaxCard its parts.
	MaxContainer = 128 << 20
	MaxSections  = 256
	MaxRank      = 4
	MaxCard      = 64 << 10
	maxName      = 64
)

var magic = [8]byte{'A', 'L', 'F', 'M', 'O', 'D', 'E', 'L'}

var (
	// ErrBounds: the blob is malformed or exceeds a cap.
	ErrBounds = errors.New("forensics model: malformed or oversized container")
	// ErrMAC: the container's MAC does not verify.
	ErrMAC = errors.New("forensics model: integrity check failed")
	// ErrSchema: the model was fitted on another feature schema or sample encoding.
	ErrSchema = errors.New("forensics model: feature schema mismatch")
)

// DType is a section's element type.
type DType uint8

const (
	F32 DType = 1 + iota
	F64
	I32
	U64
)

func (d DType) size() int {
	switch d {
	case F32, I32:
		return 4
	case F64, U64:
		return 8
	}
	return 0
}

// Section is one named array of a model: exactly one data field, of DType, with len = Π Shape.
type Section struct {
	Kind  Kind
	Name  string
	DType DType
	Shape []int
	F32   []float32
	F64   []float64
	I32   []int32
	U64   []uint64
}

func (s *Section) elems() int {
	switch s.DType {
	case F32:
		return len(s.F32)
	case F64:
		return len(s.F64)
	case I32:
		return len(s.I32)
	case U64:
		return len(s.U64)
	}
	return -1
}

// Header is what the container says about itself; Card is the model card's JSON.
type Header struct {
	Schema        int
	SchemaHash    string
	SampleVersion int
	Card          []byte
}

// Container is a decoded model file.
type Container struct {
	Header   Header
	Sections []Section
}

// Of is c's sections of kind k, in file order.
func (c *Container) Of(k Kind) []Section {
	var out []Section
	for i := range c.Sections {
		if c.Sections[i].Kind == k {
			out = append(out, c.Sections[i])
		}
	}
	return out
}

// Encode serializes c; it refuses what Decode would refuse.
func Encode(c *Container) ([]byte, error) {
	if len(c.Header.Card) > MaxCard || len(c.Header.SchemaHash) > maxName || len(c.Sections) > MaxSections {
		return nil, ErrBounds
	}
	var b bytes.Buffer
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	b.Write(magic[:])
	w(uint16(containerVersion))
	w(uint32(c.Header.Schema))         //nolint:gosec // schema versions are small
	w(uint16(c.Header.SampleVersion))  //nolint:gosec // idem
	w(uint8(len(c.Header.SchemaHash))) //nolint:gosec // <= maxName, checked above
	b.WriteString(c.Header.SchemaHash)
	w(uint32(len(c.Header.Card))) //nolint:gosec // <= MaxCard
	b.Write(c.Header.Card)
	w(uint16(len(c.Sections))) //nolint:gosec // <= MaxSections
	for i := range c.Sections {
		if err := encodeSection(&b, &c.Sections[i]); err != nil {
			return nil, err
		}
	}
	if b.Len() > MaxContainer {
		return nil, ErrBounds
	}
	return b.Bytes(), nil
}

func encodeSection(b *bytes.Buffer, s *Section) error {
	n := 1
	for _, d := range s.Shape {
		if d <= 0 || d > MaxContainer {
			return ErrBounds
		}
		n *= d
	}
	if s.DType.size() == 0 || len(s.Name) > maxName || len(s.Shape) == 0 || len(s.Shape) > MaxRank ||
		n != s.elems() {
		return ErrBounds
	}
	w := func(v any) { _ = binary.Write(b, binary.LittleEndian, v) }
	w(uint8(s.Kind))
	w(uint8(s.DType))
	w(uint8(len(s.Name))) //nolint:gosec // <= maxName, checked above
	b.WriteString(s.Name)
	w(uint8(len(s.Shape))) //nolint:gosec // <= MaxRank
	for _, d := range s.Shape {
		w(uint32(d)) //nolint:gosec // bounded above
	}
	switch s.DType {
	case F32:
		w(s.F32)
	case F64:
		w(s.F64)
	case I32:
		w(s.I32)
	case U64:
		w(s.U64)
	}
	return nil
}

// Decode parses blob with every bound checked. It does not verify the MAC: Open does.
func Decode(blob []byte) (*Container, error) {
	if len(blob) > MaxContainer {
		return nil, ErrBounds
	}
	r := &reader{b: blob}
	var m [8]byte
	copy(m[:], r.take(8))
	if m != magic || r.u16() != containerVersion {
		return nil, ErrBounds
	}
	c := &Container{}
	c.Header.Schema = int(r.u32())
	c.Header.SampleVersion = int(r.u16())
	c.Header.SchemaHash = string(r.take(int(r.u8())))
	if n := int(r.u32()); n <= MaxCard {
		c.Header.Card = slices.Clone(r.take(n))
	} else {
		r.bad = true
	}
	n := int(r.u16())
	if n > MaxSections {
		return nil, ErrBounds
	}
	for i := 0; i < n && !r.bad; i++ {
		c.Sections = append(c.Sections, r.section())
	}
	if r.bad || len(r.b) != 0 || !finite(c) {
		return nil, ErrBounds
	}
	return c, nil
}

// reader consumes b; any short read or bound violation sets bad, after which it yields zeros.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.LittleEndian.Uint16(v)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return binary.LittleEndian.Uint32(v)
	}
	return 0
}

func (r *reader) section() Section {
	s := Section{Kind: Kind(r.u8()), DType: DType(r.u8())}
	nameLen := int(r.u8())
	if _, ok := kindNames[s.Kind]; !ok || nameLen > maxName {
		r.bad = true
	}
	s.Name = string(r.take(nameLen))
	rank := int(r.u8())
	if rank == 0 || rank > MaxRank || s.DType.size() == 0 {
		r.bad = true
		return s
	}
	n := 1
	for range rank {
		d := int(r.u32())
		// n*d stays below MaxContainer, so it never overflows; the byte check below then refuses
		// any shape the blob doesn't actually hold, before allocating.
		if d == 0 || d > MaxContainer || n > MaxContainer/d {
			r.bad = true
			return s
		}
		n *= d
		s.Shape = append(s.Shape, d)
	}
	if raw := r.take(n * s.DType.size()); raw != nil {
		s.fill(raw, n)
	}
	return s
}

// fill decodes n elements of s.DType from raw (len n*size, checked by the caller).
func (s *Section) fill(raw []byte, n int) {
	switch s.DType {
	case F32:
		s.F32 = make([]float32, n)
		for i := range s.F32 {
			s.F32[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i:]))
		}
	case F64:
		s.F64 = make([]float64, n)
		for i := range s.F64 {
			s.F64[i] = math.Float64frombits(binary.LittleEndian.Uint64(raw[8*i:]))
		}
	case I32:
		s.I32 = make([]int32, n)
		for i := range s.I32 {
			s.I32[i] = int32(binary.LittleEndian.Uint32(raw[4*i:])) //nolint:gosec // bit pattern
		}
	case U64:
		s.U64 = make([]uint64, n)
		for i := range s.U64 {
			s.U64[i] = binary.LittleEndian.Uint64(raw[8*i:])
		}
	}
}

// finite reports whether every float in c's sections is finite (a NaN threshold or weight would
// make every comparison false: a silent detection bypass).
func finite(c *Container) bool {
	for i := range c.Sections {
		for _, v := range c.Sections[i].F32 {
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				return false
			}
		}
		for _, v := range c.Sections[i].F64 {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return false
			}
		}
	}
	return true
}
