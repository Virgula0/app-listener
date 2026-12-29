package graph

import "github.com/Virgula0/app-listener/internal/forensics"

// FileClass is a file's sensitivity class (File node attr "class").
type FileClass string

const (
	ClassSecret FileClass = "secret"
	ClassOther  FileClass = "other"
)

// ClassifyFunc names the class of a record's file.
type ClassifyFunc func(r *forensics.Record) FileClass

// DefaultClassify counts every file inside a protected resource as secret: the catalog already
// narrows watches to a resource's sensitive subtrees.
func DefaultClassify(r *forensics.Record) FileClass {
	if r.Resource != "" && !r.File.IsZero() {
		return ClassSecret
	}
	return ClassOther
}

// IsSecretRead reports an allowed read of a secret-class file; nil classify = DefaultClassify.
func IsSecretRead(r *forensics.Record, classify ClassifyFunc) bool {
	if classify == nil {
		classify = DefaultClassify
	}
	return r.Kind != forensics.KindLineage && r.Op == "READ" && r.Outcome == forensics.OutcomeAllowed &&
		classify(r) == ClassSecret
}

// Gate labels (GATE edges): process gates and the guard's resource-less fs gates.
const (
	GatePtrace     = "PTRACE"
	GateTracedExec = "TRACED_EXEC"
	GateProcMem    = "PROC_MEM"
	GateCoredump   = "COREDUMP"
	GateRawDevice  = "RAW_DEVICE"
	GateBtrfsIoctl = "BTRFS_IOCTL"
)

var gateLabels = map[string]string{
	GatePtrace: GatePtrace, GateTracedExec: GateTracedExec, GateProcMem: GateProcMem,
	GateCoredump: GateCoredump, GateRawDevice: GateRawDevice, GateBtrfsIoctl: GateBtrfsIoctl,
	"PERF": GatePtrace, // memory read through a perf event
	// guard.RawDeviceResourceLabel / BtrfsIoctlResourceLabel, as a gate denial's Resource.
	"raw-block-device": GateRawDevice, "btrfs-ioctl": GateBtrfsIoctl,
}

// GateOf is the gate a denied record hit, from its Op, Reason or gate Resource; "" for none.
func GateOf(r *forensics.Record) string {
	if r.Outcome != forensics.OutcomeDenied {
		return ""
	}
	for _, s := range [...]string{r.Op, r.Reason, r.Resource} {
		if g, ok := gateLabels[s]; ok {
			return g
		}
	}
	return ""
}
