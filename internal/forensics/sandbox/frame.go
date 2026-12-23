package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrFrame: a frame is truncated or longer than its reader allows.
var ErrFrame = errors.New("malformed frame")

// WriteFrame writes body as a frame: a big-endian uint32 length and that many bytes. Workers and
// the daemon talk in frames over the pipes, each side capping what it reads.
func WriteFrame(w io.Writer, body []byte, limit int) error {
	if len(body) > limit {
		return fmt.Errorf("%w: %d bytes exceed %d", ErrFrame, len(body), limit)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body))) //nolint:gosec // <= limit, far below 2^32
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// ReadFrame reads one frame of at most limit bytes; io.EOF only when there is none at all.
func ReadFrame(r io.Reader, limit int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if uint64(n) > uint64(limit) { //nolint:gosec // limits are positive constants
		return nil, fmt.Errorf("%w: %d bytes exceed %d", ErrFrame, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("%w: truncated: %w", ErrFrame, err)
	}
	return body, nil
}
