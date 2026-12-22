package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"

	"github.com/Virgula0/app-listener/internal/forensics/integrity"
)

// hashDomain derives the id key from the seal key. The trainer's jail holds only the derived key,
// so a compromised trainer cannot forge a seal.
const hashDomain = "app-listener forensics object id v1\x00"

// Hasher maps tagged values to ids. It is keyed because attackers choose some of the values (a
// domain, a socket path): unkeyed, they could search offline for one that shares a common id.
type Hasher struct {
	k []byte
}

// NewHasher derives the install's id key from key.
func NewHasher(key *integrity.Key) *Hasher {
	return &Hasher{k: key.MAC([]byte(hashDomain))}
}

// ID is the id of a tagged value (an exe's "exe:dev:ino", "res:ssh", ...), stable per install.
func (h *Hasher) ID(tagged string) uint64 {
	m := hmac.New(sha256.New, h.k)
	_, _ = m.Write([]byte(tagged))
	return binary.BigEndian.Uint64(m.Sum(nil))
}
