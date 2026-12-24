// Package features turns one episode into a fixed-length vector for the phase 3 models. The
// schema is versioned: a model states the version it was trained on, and a vector of another
// version is refused, never reinterpreted. High-cardinality ids are never features: identities
// become rarities, counts and booleans. Clock time is never a feature (no hour or weekday), only
// intervals between events.
package features

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// SchemaVersion changes with any change to Schema (TestFeatures_SchemaStable).
const SchemaVersion = 2

// Group is a feature's family (the issue's feature groups).
type Group string

const (
	GroupIdentity Group = "identity"
	GroupFile     Group = "file"
	GroupDenial   Group = "denial"
	GroupNetwork  Group = "network"
	GroupCausal   Group = "causal"
)

// Kind is how a raw value is encoded into the vector.
type Kind uint8

const (
	// KindBool is 0 or 1.
	KindBool Kind = iota + 1
	// KindCount is log1p of a count, a byte total or an unbounded ratio.
	KindCount
	// KindFraction is a share in [0, 1].
	KindFraction
	// KindRarity is -log P (nats), P smoothed so it is never 0.
	KindRarity
	// KindMillis is log1p of an interval in milliseconds.
	KindMillis
)

var kindNames = map[Kind]string{
	KindBool: "bool", KindCount: "count", KindFraction: "fraction", KindRarity: "rarity", KindMillis: "millis",
}

func (k Kind) String() string { return kindNames[k] }

// Feature is one column of the vector. A value that can be missing has a has_* bool before it:
// a missing value is 0 with its has_* at 0, never NaN.
type Feature struct {
	Name  string
	Group Group
	Kind  Kind
}

// Column indexes, in Schema order.
const (
	hasBaseline = iota
	exeUnseen
	hasExeAge
	exeAgeDays
	hasTrust
	actorsAllowed
	actorsBlocked
	actorsUnlisted
	actorConfined
	exeSuperseded
	hasRootPlaced
	exeNotRootPlaced
	exeInHome
	exeUnnamed
	exeTmpOrigin
	hasLineage
	lineageRarity
	parentRarity
	treeDepth
	treeProcs
	uidRoot
	uidSystem

	resourcesTouched
	guardedFiles
	hasSecretBytes
	secretBytesRead
	secretFilesRead
	hasBulkFraction
	bulkFraction
	secretReadRate
	statCount
	guardedWrites
	guardedRenames
	guardedUnlinks
	guardedMmaps
	newExeResourcePairs

	denialsTotal
	denyOpen
	denyBtrfsIoctl
	denyHandle
	denyIOUring
	denyPtrace
	denyProcessVM
	denyCopy
	denyRawBlock
	denyCoredump
	deniedClasses
	denialBurst
	suspectPreloaded
	suspectLaunch
	suspectArgv

	netConnects
	netEndpoints
	newEndpointsExe
	newEndpointsGlobal
	bytesSent
	bytesRecv
	hasSendRecvRatio
	sendRecvRatio
	dnsLookups
	newDomains
	nonstdPorts
	agentConnects

	hasReadToSend
	readToSendMillis
	readToSendExact
	bytesSentAfterRead
	hasSentReadRatio
	sentReadRatio
	readThenNewEndpoint
	childrenAfterRead
	childShell
	childInterpreter
	childDownloader
	childArchiver
	childEncoder
	stagingMatch
	selfDelete
	hasReadContact
	readContactRarity
	hasSentSize
	sentSizeRarity

	numFeatures
)

// Schema is the v2 column list.
var Schema = [numFeatures]Feature{
	hasBaseline:      {"has_baseline", GroupIdentity, KindBool},
	exeUnseen:        {"exe_unseen", GroupIdentity, KindBool},
	hasExeAge:        {"has_exe_age", GroupIdentity, KindBool},
	exeAgeDays:       {"exe_age_days", GroupIdentity, KindCount},
	hasTrust:         {"has_trust", GroupIdentity, KindBool},
	actorsAllowed:    {"actors_allowed", GroupIdentity, KindCount},
	actorsBlocked:    {"actors_blocked", GroupIdentity, KindCount},
	actorsUnlisted:   {"actors_unlisted", GroupIdentity, KindCount},
	actorConfined:    {"actor_confined", GroupIdentity, KindBool},
	exeSuperseded:    {"exe_superseded", GroupIdentity, KindBool},
	hasRootPlaced:    {"has_root_placed", GroupIdentity, KindBool},
	exeNotRootPlaced: {"exe_not_root_placed", GroupIdentity, KindBool},
	exeInHome:        {"exe_in_home", GroupIdentity, KindBool},
	exeUnnamed:       {"exe_unnamed", GroupIdentity, KindBool},
	exeTmpOrigin:     {"exe_tmp_origin", GroupIdentity, KindBool},
	hasLineage:       {"has_lineage", GroupIdentity, KindBool},
	lineageRarity:    {"lineage_rarity", GroupIdentity, KindRarity},
	parentRarity:     {"parent_rarity", GroupIdentity, KindRarity},
	treeDepth:        {"tree_depth", GroupIdentity, KindCount},
	treeProcs:        {"tree_procs", GroupIdentity, KindCount},
	uidRoot:          {"uid_root", GroupIdentity, KindBool},
	uidSystem:        {"uid_system", GroupIdentity, KindBool},

	resourcesTouched:    {"resources_touched", GroupFile, KindCount},
	guardedFiles:        {"guarded_files", GroupFile, KindCount},
	hasSecretBytes:      {"has_secret_bytes", GroupFile, KindBool},
	secretBytesRead:     {"secret_bytes_read", GroupFile, KindCount},
	secretFilesRead:     {"secret_files_read", GroupFile, KindCount},
	hasBulkFraction:     {"has_bulk_fraction", GroupFile, KindBool},
	bulkFraction:        {"bulk_fraction", GroupFile, KindFraction},
	secretReadRate:      {"secret_read_rate", GroupFile, KindCount},
	statCount:           {"stat_count", GroupFile, KindCount},
	guardedWrites:       {"guarded_writes", GroupFile, KindCount},
	guardedRenames:      {"guarded_renames", GroupFile, KindCount},
	guardedUnlinks:      {"guarded_unlinks", GroupFile, KindCount},
	guardedMmaps:        {"guarded_mmaps", GroupFile, KindCount},
	newExeResourcePairs: {"new_exe_resource_pairs", GroupFile, KindCount},

	denialsTotal:     {"denials_total", GroupDenial, KindCount},
	denyOpen:         {"deny_open", GroupDenial, KindCount},
	denyBtrfsIoctl:   {"deny_btrfs_ioctl", GroupDenial, KindCount},
	denyHandle:       {"deny_handle", GroupDenial, KindCount},
	denyIOUring:      {"deny_io_uring", GroupDenial, KindCount},
	denyPtrace:       {"deny_ptrace", GroupDenial, KindCount},
	denyProcessVM:    {"deny_process_vm", GroupDenial, KindCount},
	denyCopy:         {"deny_copy", GroupDenial, KindCount},
	denyRawBlock:     {"deny_raw_block", GroupDenial, KindCount},
	denyCoredump:     {"deny_coredump", GroupDenial, KindCount},
	deniedClasses:    {"denied_classes", GroupDenial, KindCount},
	denialBurst:      {"denial_burst", GroupDenial, KindCount},
	suspectPreloaded: {"suspect_preloaded", GroupDenial, KindBool},
	suspectLaunch:    {"suspect_launch", GroupDenial, KindBool},
	suspectArgv:      {"suspect_argv", GroupDenial, KindBool},

	netConnects:        {"net_connects", GroupNetwork, KindCount},
	netEndpoints:       {"net_endpoints", GroupNetwork, KindCount},
	newEndpointsExe:    {"new_endpoints_exe", GroupNetwork, KindCount},
	newEndpointsGlobal: {"new_endpoints_global", GroupNetwork, KindCount},
	bytesSent:          {"bytes_sent", GroupNetwork, KindCount},
	bytesRecv:          {"bytes_recv", GroupNetwork, KindCount},
	hasSendRecvRatio:   {"has_send_recv_ratio", GroupNetwork, KindBool},
	sendRecvRatio:      {"send_recv_ratio", GroupNetwork, KindCount},
	dnsLookups:         {"dns_lookups", GroupNetwork, KindCount},
	newDomains:         {"new_domains", GroupNetwork, KindCount},
	nonstdPorts:        {"nonstd_ports", GroupNetwork, KindCount},
	agentConnects:      {"agent_connects", GroupNetwork, KindCount},

	hasReadToSend:       {"has_read_to_send", GroupCausal, KindBool},
	readToSendMillis:    {"read_to_send_ms", GroupCausal, KindMillis},
	readToSendExact:     {"read_to_send_exact", GroupCausal, KindBool},
	bytesSentAfterRead:  {"bytes_sent_after_read", GroupCausal, KindCount},
	hasSentReadRatio:    {"has_sent_read_ratio", GroupCausal, KindBool},
	sentReadRatio:       {"sent_read_ratio", GroupCausal, KindCount},
	readThenNewEndpoint: {"read_then_new_endpoint", GroupCausal, KindBool},
	childrenAfterRead:   {"children_after_read", GroupCausal, KindCount},
	childShell:          {"child_shell", GroupCausal, KindBool},
	childInterpreter:    {"child_interpreter", GroupCausal, KindBool},
	childDownloader:     {"child_downloader", GroupCausal, KindBool},
	childArchiver:       {"child_archiver", GroupCausal, KindBool},
	childEncoder:        {"child_encoder", GroupCausal, KindBool},
	stagingMatch:        {"staging_match", GroupCausal, KindBool},
	selfDelete:          {"self_delete", GroupCausal, KindBool},
	hasReadContact:      {"has_read_contact", GroupCausal, KindBool},
	readContactRarity:   {"read_contact_rarity", GroupCausal, KindRarity},
	hasSentSize:         {"has_sent_size", GroupCausal, KindBool},
	sentSizeRarity:      {"sent_size_rarity", GroupCausal, KindRarity},
}

// Describe is the schema as text: version, hash, then one "group name kind" line per column.
func Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "v%d %s\n", SchemaVersion, SchemaHash())
	for _, f := range &Schema {
		fmt.Fprintf(&b, "%s %s %s\n", f.Group, f.Name, f.Kind)
	}
	return b.String()
}

// SchemaHash is the sha256 of the columns' names and kinds, in order: a model card records it.
func SchemaHash() string {
	h := sha256.New()
	for _, f := range &Schema {
		fmt.Fprintf(h, "%s\x00%s\x00", f.Name, f.Kind)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Index is name's column, -1 for none.
func Index(name string) int {
	for i, f := range &Schema {
		if f.Name == name {
			return i
		}
	}
	return -1
}
