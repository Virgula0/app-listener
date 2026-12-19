package editbackend

import (
	"errors"

	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// Caller is what ForensicsClient sends through: a Client, or the GUI's link to one.
type Caller interface {
	Call(req *Request) (Message, error)
}

// ForensicsClient is a view.Client over a backend: each frame goes out as OpForensics.
type ForensicsClient struct{ C Caller }

// Do relays req and returns the daemon's frame.
func (f ForensicsClient) Do(req *wire.Request) (*wire.Response, error) {
	m, err := f.C.Call(&Request{Op: OpForensics, Forensics: req})
	if err != nil {
		return nil, err
	}
	if m.Forensics == nil {
		return nil, errors.New("the edit-protected backend returned no forensics reply")
	}
	return m.Forensics, nil
}
