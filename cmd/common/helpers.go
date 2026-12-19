package common

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/charmbracelet/x/term"

	"github.com/Virgula0/app-listener/internal/infrastructure"
)

const defaultServeAddress = "127.0.0.1:9999"

// ServeConfig is the validated CLI configuration for the browser TUI.
type ServeConfig struct {
	Enabled  bool
	Address  string
	Username string
	Password string
}

// FileEventList and NetEventList name the -e values in help texts.
const (
	FileEventList = "OPEN,READ,WRITE,DELETE,RENAME,SYMLINK,HARDLINK,MKDIR,MMAP,ATTR,STAT,MKNOD"
	NetEventList  = "CONNECT,ACCEPT,SEND,RECV,CLOSE,DNS,BIND,LISTEN"
)

// AddServeFlags adds the browser TUI flags to commands that expose a TUI.
func AddServeFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("serve", "", "Also mirror the TUI read-only to a browser at host:port (bare --serve: "+
		defaultServeAddress+"; needs --user and --password)")
	flags.Lookup("serve").NoOptDefVal = defaultServeAddress
	flags.String("user", "", "HTTP Basic Auth username for --serve")
	flags.String("password", "", "HTTP Basic Auth password for --serve")
}

// AddHeadlessFlag adds --headless, which the root's --verbose check reads by name.
func AddHeadlessFlag(cmd *cobra.Command, v *bool) {
	cmd.Flags().BoolVar(v, "headless", false, "Print events to stderr instead of the TUI (scripts, services)")
}

// ParseServeFlags validates flags shared by the five monitoring and guarding modes.
func ParseServeFlags(cmd *cobra.Command) (ServeConfig, error) {
	serveFlag := cmd.Flags().Lookup("serve")
	if serveFlag == nil {
		return ServeConfig{}, nil
	}

	config := ServeConfig{Enabled: serveFlag.Changed}
	config.Address, _ = cmd.Flags().GetString("serve")
	config.Username, _ = cmd.Flags().GetString("user")
	config.Password, _ = cmd.Flags().GetString("password")

	credentialsSet, _ := credentialFlagState(cmd)
	if !config.Enabled {
		if credentialsSet {
			return ServeConfig{}, errors.New("--user and --password require --serve")
		}
		return config, nil
	}

	if err := validateEnabledServe(cmd, config); err != nil {
		return ServeConfig{}, err
	}

	host, _, _ := net.SplitHostPort(config.Address)
	// A command with a --tls-cert flag (forensics analyze) serves TLS off loopback itself.
	if !isLoopbackHost(host) && cmd.Flags().Lookup("tls-cert") == nil {
		log.Warn("browser TUI is bound outside loopback; HTTP traffic and Basic Auth credentials are not encrypted, use a TLS reverse proxy")
	}
	return config, nil
}

// validateEnabledServe enforces the rules that apply only with --serve: presentation conflicts,
// credential pairing, address syntax, and the interactive-terminal requirement of the dual
// local+browser TUI.
func validateEnabledServe(cmd *cobra.Command, config ServeConfig) error {
	if requestedBoolFlag(cmd, "headless") {
		return errors.New("--serve and --headless are mutually exclusive")
	}
	if requestedBoolFlag(cmd, "genkey") || requestedBoolFlag(cmd, "check") || requestedBoolFlag(cmd, "lockdown") {
		return errors.New("--serve only applies when the daemon runs")
	}
	if requestedBoolFlag(cmd, "blocked-only") {
		return errors.New("--blocked-only is only available with --headless")
	}
	if requestedBoolFlag(cmd, "no-log-metadata-blocks") {
		return errors.New("--no-log-metadata-blocks is only available with --headless")
	}
	// Credentials are mandatory: the browser TUI mirrors the root daemon's live event stream
	// (guarded paths, comms, PIDs, peers) over a loopback TCP socket, which carries no OS-level uid
	// restriction, so any local user could otherwise connect with a non-browser WebSocket client
	// (the Origin/Host checks only constrain browsers) and read it. Require --user/--password.
	credentialsSet, mixedCredentials := credentialFlagState(cmd)
	if !credentialsSet {
		return errors.New("--serve requires --user and --password: the browser TUI exposes the daemon's " +
			"event stream to any local user without them")
	}
	if mixedCredentials || config.Username == "" || config.Password == "" {
		return errors.New("--user and --password must be non-empty and specified together")
	}
	if err := validateServeAddress(config.Address); err != nil {
		return err
	}
	if !term.IsTerminal(os.Stdin.Fd()) {
		return errors.New("--serve needs an interactive terminal for the local TUI; use --headless without --serve for services")
	}
	return nil
}

// credentialFlagState reports whether any credential flag was set explicitly
// and whether the two flags disagree (one given without the other).
func credentialFlagState(cmd *cobra.Command) (set, mixed bool) {
	userFlag := cmd.Flags().Lookup("user")
	passwordFlag := cmd.Flags().Lookup("password")
	if userFlag == nil || passwordFlag == nil {
		return false, false
	}
	return userFlag.Changed || passwordFlag.Changed, userFlag.Changed != passwordFlag.Changed
}

func requestedBoolFlag(cmd *cobra.Command, name string) bool {
	flag := cmd.Flags().Lookup(name)
	return flag != nil && flag.Value.String() == "true"
}

func validateServeAddress(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return fmt.Errorf("invalid --serve address %q: expected host:port", address)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid --serve address %q: port must be between 1 and 65535", address)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type RawTarget struct {
	AbsPath string
	IsDir   bool
}

func ResolveTargets(paths []string) ([]RawTarget, error) {
	seen := make(map[string]bool)
	var targets []RawTarget

	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			log.Errorf("Invalid path %q: %v", p, err)
			return nil, err
		}

		if seen[abs] {
			return nil, fmt.Errorf("duplicate watch path: %s", abs)
		}
		seen[abs] = true

		info, err := os.Stat(abs)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				log.Errorf("Path does not exist: %s", abs)
			} else {
				log.Errorf("Cannot access path %s: %v", abs, err)
			}
			return nil, err
		}

		targets = append(targets, RawTarget{AbsPath: abs, IsDir: info.IsDir()})
	}

	return targets, nil
}

func ValidateTargets(targets []RawTarget) error {
	for i, a := range targets {
		for j, b := range targets {
			if i == j {
				continue
			}
			if err := validatePair(a, b); err != nil {
				return err
			}
		}
	}
	return nil
}

func validatePair(a, b RawTarget) error {
	if a.IsDir && b.IsDir {
		if isSubDir(a.AbsPath, b.AbsPath) {
			return fmt.Errorf(
				"%q is a subdirectory of %q \u2014 remove the more specific path",
				b.AbsPath, a.AbsPath)
		}
		if isSubDir(b.AbsPath, a.AbsPath) {
			return fmt.Errorf(
				"%q is a subdirectory of %q \u2014 remove the more specific path",
				a.AbsPath, b.AbsPath)
		}
	}

	if !a.IsDir && b.IsDir && pathWithinDir(a.AbsPath, b.AbsPath) {
		return fmt.Errorf(
			"%q is already covered by directory %q \u2014 remove the redundant file path",
			a.AbsPath, b.AbsPath)
	}
	if a.IsDir && !b.IsDir && pathWithinDir(b.AbsPath, a.AbsPath) {
		return fmt.Errorf(
			"%q is already covered by directory %q \u2014 remove the redundant file path",
			b.AbsPath, a.AbsPath)
	}
	return nil
}

func isSubDir(child, parent string) bool {
	return strings.HasPrefix(child+"/", parent+"/")
}

func pathWithinDir(path, dir string) bool {
	return strings.HasPrefix(path+"/", dir+"/")
}

func BuildEBPFTargets(rawTargets []RawTarget) []ebpf.Target {
	targets := make([]ebpf.Target, len(rawTargets))
	for i, rt := range rawTargets {
		t := ebpf.Target{Path: rt.AbsPath, IsDir: rt.IsDir}
		if rt.IsDir {
			t.Dir = rt.AbsPath
		} else {
			t.Dir = filepath.Dir(rt.AbsPath)
			t.File = filepath.Base(rt.AbsPath)
		}
		targets[i] = t
	}
	return targets
}

func MakeDisplayPaths(rawTargets []RawTarget) []string {
	paths := make([]string, len(rawTargets))
	for i, rt := range rawTargets {
		paths[i] = rt.AbsPath
	}
	return paths
}

func CheckEBPF() error {
	log.Info("Checking eBPF availability...")
	if err := ebpf.Check(); err != nil {
		log.Errorf("eBPF check failed: %v", err)
		return err
	}
	log.Info("eBPF available")
	return nil
}

// CheckBPFLSM verifies the active LSM stack includes BPF LSM. Required by every LSM-hook mode
// (guard, network guard, daemon); kprobe-based monitor and network monitor must not call it.
func CheckBPFLSM() error {
	if err := ebpf.CheckBPFLSM(); err != nil {
		log.Errorf("BPF LSM check failed: %v", err)
		return err
	}
	log.Info("BPF LSM available")
	return nil
}

func ParseEventsFlag(eventsFlag []string) ([]ebpf.EventType, error) {
	return parseTypesFlag(eventsFlag, ebpf.EventTypes, ebpf.ParseEventType,
		"unknown event type %q (valid: OPEN, READ, WRITE, DELETE, RENAME, SYMLINK, HARDLINK, MKDIR, MMAP, ATTR, STAT, MKNOD; for network mode: CONNECT, ACCEPT, SEND, RECV, CLOSE, DNS)")
}

// ParseNetEventsFlag parses the network --events flag; an empty list means
// every network event type.
func ParseNetEventsFlag(netEventsFlag []string) ([]ebpf.NetEventType, error) {
	return parseTypesFlag(netEventsFlag, ebpf.NetEventTypes, ebpf.ParseNetEventType,
		"unknown network event type %q (valid: CONNECT, ACCEPT, SEND, RECV, CLOSE, DNS, BIND, LISTEN)")
}

// parseTypesFlag parses an --events list; empty means all(). unknown formats the bad entry.
func parseTypesFlag[T any](flag []string, all func() []T, parse func(string) (T, bool), unknown string) ([]T, error) {
	if len(flag) == 0 {
		return all(), nil
	}
	var parsed []T
	for _, s := range flag {
		et, ok := parse(strings.TrimSpace(s))
		if !ok {
			return nil, fmt.Errorf(unknown, s)
		}
		parsed = append(parsed, et)
	}
	return parsed, nil
}

func WarnIgnoredFlags(rawTargets []RawTarget, recursive bool, depth int) {
	for _, rt := range rawTargets {
		if !rt.IsDir && recursive {
			log.Warnf("--recursive is ignored when monitoring a single file (%s)", rt.AbsPath)
		}
		if !rt.IsDir && depth > 0 {
			log.Warnf("--depth is ignored when monitoring a single file (%s)", rt.AbsPath)
		}
	}
}

// UIDResolver caches UID → username lookups to avoid per-event syscalls.
// Create once at startup and reuse for every event.
type UIDResolver struct {
	mu    sync.Mutex
	cache map[uint32]string
}

// NewUIDResolver returns a resolver ready for use.
func NewUIDResolver() *UIDResolver {
	return &UIDResolver{cache: make(map[uint32]string)}
}

// Resolve returns the username for uid, falling back to the numeric string.
func (r *UIDResolver) Resolve(uid uint32) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	if name, ok := r.cache[uid]; ok {
		return name
	}

	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		name = u.Username
	}
	r.cache[uid] = name
	return name
}
