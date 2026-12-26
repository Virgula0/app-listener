package model

import (
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
)

// macDomain separates model MACs from segment MACs under the same HKDF key.
const macDomain = "app-listener forensics model v1\x00"

// Seal is blob's MAC (stored beside it).
func Seal(key *integrity.Key, blob []byte) []byte {
	return key.MAC(append([]byte(macDomain), blob...))
}

// Open verifies blob's MAC, then decodes it, then checks it was fitted on this binary's feature
// schema and sample encoding.
func Open(key *integrity.Key, blob, mac []byte) (*Container, error) {
	if key == nil || !key.Verify(append([]byte(macDomain), blob...), mac) {
		return nil, ErrMAC
	}
	c, err := Decode(blob)
	if err != nil {
		return nil, err
	}
	return c, CheckSchema(&c.Header)
}

// CheckSchema refuses a header fitted on another feature schema or sample encoding.
func CheckSchema(h *Header) error {
	if h.Schema != features.SchemaVersion || h.SchemaHash != features.SchemaHash() ||
		h.SampleVersion != SampleVersion {
		return ErrSchema
	}
	return nil
}
