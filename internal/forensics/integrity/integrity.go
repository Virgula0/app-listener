// Package integrity is the forensics seal: HMAC-SHA256 under a key HKDF-derived from the fscrypt
// master key, plus the length-framed encoding hashes and MACs are computed over. The raw master
// key never keys a MAC: a leaked forensics MAC key must not unlock a vault.
package integrity

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Info is the HKDF label; changing it invalidates every existing seal.
const Info = "app-listener forensics v1"

// KeySize is the derived MAC key length.
const KeySize = 32

const (
	minMasterSize = 32
	maxMasterSize = 64
)

// Key is the derived forensics MAC key; it does not retain the master key.
type Key struct {
	k []byte
}

// Load reads the master key from r (fscrypt.key's bytes) and derives the MAC key from it.
func Load(r io.Reader) (*Key, error) {
	buf := make([]byte, maxMasterSize+1)
	n, err := io.ReadFull(r, buf)
	defer clear(buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("forensics key: %w", err)
	}
	if n < minMasterSize || n > maxMasterSize {
		return nil, fmt.Errorf("forensics key: master key is %d bytes, want %d..%d", n, minMasterSize, maxMasterSize)
	}
	k, err := hkdf.Key(sha256.New, buf[:n], nil, Info, KeySize)
	if err != nil {
		return nil, fmt.Errorf("forensics key: %w", err)
	}
	return &Key{k: k}, nil
}

// MAC is HMAC-SHA256(key, msg).
func (k *Key) MAC(msg []byte) []byte {
	m := hmac.New(sha256.New, k.k)
	m.Write(msg)
	return m.Sum(nil)
}

// Verify reports whether mac is msg's MAC, in constant time.
func (k *Key) Verify(msg, mac []byte) bool {
	return hmac.Equal(k.MAC(msg), mac)
}

// Encoder writes fields so that two sequences encode equally only if they are equal: integers
// are 8 bytes big-endian, strings and byte slices are length-prefixed.
type Encoder struct {
	w   io.Writer
	n   int64
	buf [8]byte
}

// NewEncoder writes to w (a hash, or a buffer for a MAC message).
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w} }

// Uint writes v.
func (e *Encoder) Uint(v uint64) {
	binary.BigEndian.PutUint64(e.buf[:], v)
	e.write(e.buf[:])
}

// Int writes v.
func (e *Encoder) Int(v int64) { e.Uint(uint64(v)) } //nolint:gosec // bit pattern, not a value cast

// String writes len(s) then s.
func (e *Encoder) String(s string) {
	e.Uint(uint64(len(s)))
	e.write([]byte(s))
}

// Bytes writes len(b) then b.
func (e *Encoder) Bytes(b []byte) {
	e.Uint(uint64(len(b)))
	e.write(b)
}

// Len is the number of bytes written so far.
func (e *Encoder) Len() int64 { return e.n }

// write never fails on the writers used here (hash.Hash, bytes.Buffer).
func (e *Encoder) write(b []byte) {
	n, _ := e.w.Write(b)
	e.n += int64(n)
}
