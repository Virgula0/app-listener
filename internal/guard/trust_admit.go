package guard

import (
	"errors"
	"fmt"
	"sync/atomic"

	cilium "github.com/cilium/ebpf"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/logging"
)

// admissionGate is what a config line's binary must pass before a guard hashes and admits it.
var admissionGate atomic.Pointer[struct {
	may  func(GuardInodeKey) bool
	want func()
}]

// SetAdmissionGate has the guards admit only a binary that passes may: the trust guard refuses its writers and
// judged every process that runs it (TrustGuard.MayAdmit); a hash taken before means nothing. want asks for the
// trust rows of a binary refused for lack of them; it must not block. A nil may (no trust guard) admits by hash
// alone.
func SetAdmissionGate(may func(GuardInodeKey) bool, want func()) {
	if may == nil {
		admissionGate.Store(nil)
		return
	}
	admissionGate.Store(&struct {
		may  func(GuardInodeKey) bool
		want func()
	}{may, want})
}

// errNoTrustRows: the binary can be opened, but wasn't when the trusted set was loaded.
var errNoTrustRows = errors.New("its launches and writers are not judged yet")

func gateAdmission(key GuardInodeKey) error {
	g := admissionGate.Load()
	if g == nil || g.may(key.Real()) {
		return nil
	}
	g.want()
	return errNoTrustRows
}

// MayAdmit: k is a trusted binary, and no process running it escaped its launch rules (JudgeEarlier).
func (t *TrustGuard) MayAdmit(k GuardInodeKey) bool {
	t.judgedMu.Lock()
	judged := t.judged[k]
	t.judgedMu.Unlock()
	return judged && t.trustedBinary(k)
}

func (t *TrustGuard) trustedBinary(k GuardInodeKey) bool {
	var f uint8
	return t.objs.GuardTrustedFiles.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &f) == nil && f&trustedBinary != 0
}

func (t *TrustGuard) noteJudged(k GuardInodeKey) {
	t.judgedMu.Lock()
	defer t.judgedMu.Unlock()
	if t.judged == nil {
		t.judged = make(map[GuardInodeKey]bool)
	}
	t.judged[k] = true
}

// forgetUntrusted runs before a new trusted set is written: a binary that had lost its row, and gets one
// again, was started unjudged meanwhile. It returns those binaries.
func (t *TrustGuard) forgetUntrusted() (lost []GuardInodeKey) {
	t.judgedMu.Lock()
	defer t.judgedMu.Unlock()
	for k := range t.judged {
		if !t.trustedBinary(k) {
			delete(t.judged, k)
			lost = append(lost, k)
		}
	}
	return lost
}

// blockUntrusted runs after a new trusted set is written: a guard may have passed the gate while a row was
// going. It looks for the guard's row after the trust row went, Guard.recheckGate the other way round.
func (t *TrustGuard) blockUntrusted() {
	for _, k := range t.forgetUntrusted() {
		if sharedEngine.admitsExe(k) {
			sharedEngine.blockExe(k)
		}
	}
}

// recheckGate blocks key, just admitted for path, if its trust row went meanwhile. It stays blocked until a
// reload.
func (g *Guard) recheckGate(key GuardInodeKey, path string) error {
	if gateAdmission(key) == nil {
		return nil
	}
	log.Errorf("guard %s: %s lost its trust rows while it was admitted: blocked until a reload", g.path,
		logging.SanitizeText(path))
	if err := g.putExeAction(key, uint8(GUARD_BLOCK)); err != nil {
		return fmt.Errorf("blocking %s: %w", path, err)
	}
	return nil
}

// AcceptEarlier admits the binaries at paths with no look at the processes already running them: what ran
// before the daemon, or before the user whitelisted it.
func (t *TrustGuard) AcceptEarlier(paths []string) {
	for k := range t.keysOf(paths) {
		if t.trustedBinary(k) {
			t.noteJudged(k)
		}
	}
}

// JudgeEarlier is for the binaries at paths that got their rows late: it refuses every protected file to the
// processes running one already (RefusePrior), then lets the guards admit them. An error: they stay out.
func (t *TrustGuard) JudgeEarlier(paths []string) error {
	unjudged := map[GuardInodeKey]string{}
	for k, path := range t.keysOf(paths) {
		if !t.trustedBinary(k) || t.MayAdmit(k) {
			continue
		}
		var id uint64
		if err := t.objs.GuardBinRules.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &id); errors.Is(err, cilium.ErrKeyNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("reading the launch rules of %s: %w", path, err)
		}
		unjudged[k] = path
	}
	if err := t.refuseUnjudged(unjudged, nil); err != nil {
		return err
	}
	for k := range unjudged {
		t.noteJudged(k)
	}
	return nil
}
