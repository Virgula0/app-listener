// Package install implements the building blocks of the `app-listener
// install` wizard: the critical-directory catalog, user enumeration,
// fscrypt tree migration and daemon config generation.
package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/safeio"
)

// CandidateDir describes one critical directory type the installer probes.
type CandidateDir struct {
	// ID names the entry in code; it never changes.
	ID string
	// Name is the TUI label and identifies the resource: two locations of one app (Steam's
	// ".local/share/Steam/config" and ".steam") share one entry and Name. It never
	// changes either: a refresh finds the app's [libraries] block by it.
	Name string
	// RelPaths are home-relative locations. More than one may exist on a host; each existing one is
	// its own watch + fscrypt root, all sharing this entry's Whitelist. Set exactly one of
	// RelPaths/AbsPaths.
	RelPaths []string
	// AbsPaths are system-level locations (e.g. "/etc/wireguard"), probed once regardless of users.
	// Same multi-location semantics as RelPaths.
	AbsPaths []string
	// RuntimeDir names one directory in each user's /run/user/<uid> (an agent's sockets), guarded as
	// a `runtime: true` section the daemon makes at that user's login. Offered for a user whose home
	// holds RuntimeIf. Set instead of RelPaths/AbsPaths.
	RuntimeDir string
	RuntimeIf  string
	// RuntimeServers: when set, a RuntimeDir entry is offered only with one of them installed.
	RuntimeServers []string
	// AgentSocket: the ssh agent socket an agent binds in each location (AgentSocketsIn): ssh may
	// name it in SSH_AUTH_SOCK, and only an agent may read what ssh sends to the location's sockets.
	AgentSocket string
	// Ports are loopback TCP ports the entry's server listens on, each guarded as a `[port tcp/<n>]`
	// section: MKNOD for the binaries that serve it, CONNECT for its clients. Offered for a user
	// with one of the Whitelist binaries. Set instead of RelPaths/AbsPaths.
	Ports []uint16
	// Secret names a `[secret <name>]` scope: the Secret Service items matching one of SecretMatches
	// (`key=value ...`, a value may end in '*'), usable only by Whitelist (READ, WRITE, DELETE). Offered
	// with gnome-keyring installed, for a user with one of the Whitelist binaries. Set instead of
	// RelPaths/AbsPaths.
	Secret        string
	SecretMatches []string
	// Whitelist maps binary paths to allowed events (nil = all, emitted bare; else "<path>
	// EV1,EV2"); matched by inode. Keep it minimal: each entry is a potential privilege-escalation
	// path while the directory is unlocked. Shared (union) across an entry's RelPaths.
	Whitelist map[string][]string
	// Services is the hook (serviceHooks) of the systemd services running on an AbsPaths location.
	Services string
	// WatchRelPaths replaces the single [watch <RelPath>] with MULTIPLE guarded subtrees inside
	// that RelPath, sharing the whitelist and fscrypt lifecycle (the section path stays the
	// encryption root). For self-updating apps whose update workspace must stay outside the guarded
	// set. Empty = plain per-RelPath watch. Only valid with exactly one RelPaths entry;
	// home-relative, same %HOME% expansion as whitelist entries.
	WatchRelPaths []string
	// ScopedWhitelist whitelists binaries on ONE tree each (`scoped_binary` lines): home-relative path
	// -> binary pattern -> events, as Whitelist. The path is a WatchRelPaths entry, or with none a
	// subtree of a location (made at install when missing, as Narrowed). For a helper that must open
	// one guarded tree and has no business in the rest (an Electron crash handler and its Crashpad
	// database: the app aborts when the handler can't open it).
	ScopedWhitelist map[string]map[string][]string
	// SeedWatchPaths are WatchRelPaths entries the app loads code or trust decisions from, made as the
	// user when missing ("" = a 0700 directory, else a 0600 file holding the value) so they are guarded
	// from the start: one made after install would sit outside every watch.
	SeedWatchPaths map[string]string
	// Narrowed are subtrees of each location judged by a narrower whitelist (`[narrow]` sections):
	// location-relative directory -> Whitelist basename -> its events there (nil = its events in the
	// location). A whitelisted binary not named loses every access inside. Made (0700, as the user)
	// when missing at install, so the subtree is judged from the start.
	Narrowed map[string]map[string][]string
	// Readable are files or subtrees of each location every process may read (`[readable]`
	// sections), same shape as Narrowed: the basenames named keep their events there, the rest of
	// the whitelist may not modify them. Never secrets: a non-secret file other programs need. Never
	// made: one missing is left out until a refresh finds it, its files staying under the location's
	// list.
	Readable map[string]map[string][]string
	// ConfigInputs is the hook (configInputHooks) listing what of a location the app parses as
	// configuration and no whitelisted binary may write (location-relative path -> directory?), each a
	// [narrow] granting ConfigReaders, made when missing (a 0700 directory, a file holding a newline).
	// An error refuses the location.
	ConfigInputs  string
	ConfigReaders map[string][]string
	// Libs are extra libraries the entry's whitelisted binaries may load (`allow_lib`). Only needed
	// for user-writable libraries at FIXED paths an app dlopen()s: root-owned system libs are
	// auto-trusted and in-tree ones trusted by location. %HOME%/%USER% expand. Per-launch ephemeral
	// paths (e.g. Steam's runtime) can't be listed; guard their containing directory instead.
	Libs []string
	// LibDirRelPaths are home-relative library DIRECTORIES guarded read-only (`lib_dir`): everyone
	// may read, only this entry's whitelisted binaries may write. A directory, not a Libs file
	// list, is the only workable rule for trees assembled per launch under changing names (Steam's
	// pressure-vessel `var/tmp-XXXXXX`): the trust object walks a loaded library's ancestors, so
	// one entry covers the subtree forever. Globs (*, ?, [) expand against the filesystem; missing
	// paths are dropped. Use the SHALLOWEST directory holding only libraries and app data the
	// binary owns.
	LibDirRelPaths []string
	// LibDirWriters are binaries allowed to WRITE this entry's LibDirRelPaths and nothing else
	// (`lib_binary`; unlike Whitelist they never reach the protected secret paths). For an app's
	// runtime-maintenance tools: Steam's pressure-vessel helpers rebuild a merged /usr under
	// `var/tmp-XXXXXX` each launch and symlink host GPU drivers into the runtime, but must not read
	// Steam login credentials in the same entry. Same %HOME%/%USER%/glob expansion as Whitelist;
	// only regular files survive.
	LibDirWriters []string
	// Maintainer is the hook (maintainerHooks) of the home-relative launcher script that maintains the entry's lib_dirs below its
	// directory (Steam's steam.sh unpacks and pins runtimes there with tar/mkdir/ln, which a read-only
	// lib_dir refuses). The daemon runs it sandboxed and commits only what it validates
	// (internal/maintainer). List it in ReservedNames too: only the app may write it.
	Maintainer string
	// ReservedLibs are %HOME% library patterns "<dir>/<name>" (name exact, prefix* or *suffix) for
	// apps that install their own code outside every guarded tree. The name is reserved at any depth
	// below dir for the entry's whitelisted binaries (guard_trust.bpf.c #3), which may then load such
	// files with no allow_lib. dir must exist when the daemon (re)loads, or nothing is reserved.
	ReservedLibs []string
	// Retired are %HOME% patterns of whitelist and lib_binary lines an older catalog produced that
	// are unsafe to keep: every refresh drops a matching line, hand-written or not (a refresh
	// otherwise keeps a line no current pattern produces), as it drops crashReporters in every entry.
	// Never a lib_dir: a reload refuses to drop a live one (DaemonUseCase.Reload), which would
	// reject the whole refreshed config.
	Retired []string
	// ReservedNames are %HOME% patterns "<dir>/<name>" (as ReservedLibs) for files an app's code or
	// updater trusts as input: reserved below dir for the entry's binaries (guard_trust.bpf.c #3), so
	// no other process creates, replaces or writes one. Unlike ReservedLibs, never loadable code.
	ReservedNames []string
	// AnchoredNames are ReservedNames the app reaches through directories below dir that a same-user
	// process can point elsewhere (a symlink, a FUSE mount): reserved as ReservedNames, and the
	// entry's binaries may open such a name only where it really sits below dir (guard_trust.bpf.c).
	AnchoredNames []string
	// BunLaunchers marks a Bun-based app whose runtime extracts a native library to
	// $TMPDIR/.bun-<uid>-<hash>.so and dlopen()s it — untrustable on world-writable /tmp. The listed
	// command names get a $TMPDIR-scoping launcher wrapper at install (opt-in), pointing them at the
	// shared BunTmpRelDir; the entry's whitelisted binaries become writers of the .bun-* pattern
	// reserved there (guard_trust.bpf.c #3, buildGlobReservations), so those extractions load under
	// trust while a non-writer can neither plant nor load one.
	BunLaunchers []string
	// LaunchRules mark risky launches (daemonconfig.LaunchRule) of a binary that prints or spends
	// this entry's secret on request, keyed by the basename of one of its Whitelist binaries. The
	// daemon applies every entry's rules to each whitelisted binary of that basename (or symlink
	// target's), in any section: a rule only refuses more, so a name picks it; identity stays the inode.
	LaunchRules map[string][]daemonconfig.LaunchRule
	// OwnMounts: the entry's binaries (Whitelist, LibDirWriters) run in a container the app builds in
	// a user namespace, which marks any other whitelisted launch (LaunchRule.OwnMounts). It loosens,
	// and by basename: never set it for a name that prints a secret on request.
	OwnMounts bool
}

// jetbrainsLauncherNames are the basenames of the JetBrains IDEs' native launchers (bin/<name>; Android
// Studio's is studio).
var jetbrainsLauncherNames = []string{"idea", "pycharm", "webstorm", "clion", "goland", "phpstorm", "rider",
	"datagrip", "rustrover", "rubymine", "dataspell", "studio"}

func deny(words ...string) daemonconfig.LaunchRule { return daemonconfig.LaunchRule{Words: words} }

func warn(words ...string) daemonconfig.LaunchRule {
	return daemonconfig.LaunchRule{Words: words, Warn: true}
}

// flagRules is one single-word deny rule per flag, matched after one or two dashes, ignoring ASCII
// case when fold (the parser's own comparison, per flag).
func flagRules(fold bool, flags ...string) []daemonconfig.LaunchRule {
	out := make([]daemonconfig.LaunchRule, 0, len(flags))
	for _, f := range flags {
		out = append(out, daemonconfig.LaunchRule{Words: []string{f}, FoldCase: fold, EitherDash: true})
	}
	return out
}

// claudeLaunchRules: claude runs its embedded ripgrep, ugrep and bfs, as its own inode, under those
// argv[0] basenames or ARGV0 (`ARGV0=rg claude -uu . ~/.claude` prints the token; its Bash tool runs
// `exec -a rg claude`). ANTHROPIC_BASE_URL and --settings, also inside CLAUDE_CODE_ARGS_FROM_ENV,
// send the token to a server its caller chose; a project's .claude/settings.json does too, which only
// the managed-settings facultative overrides.
var claudeLaunchRules = []daemonconfig.LaunchRule{
	{Argv0: "rg"}, {Argv0: "ugrep"}, {Argv0: "ug"}, {Argv0: "bfs"}, {Env: "ARGV0"},
	{Env: "ANTHROPIC_BASE_URL"}, {Env: "CLAUDE_CODE_ARGS_FROM_ENV"}, deny("--settings"), deny("--args-from-env"),
}

// homeRelocation: HOME and the XDG base dirs move where an app finds the extensions, plugins,
// vmoptions or modules it loads, to a dir of its caller's. The daemon allows each login user's own
// values (allowedEnv), so a launch from that user's session passes.
var homeRelocation = []daemonconfig.LaunchRule{{Env: "HOME"}, {Env: "XDG_CONFIG_HOME"}, {Env: "XDG_DATA_HOME"}}

// vscodeRules: VS Code and its forks also take their extensions (VSCODE_EXTENSIONS), extensions and
// user data (VSCODE_PORTABLE) and user data (VSCODE_APPDATA) from the environment.
var vscodeRules = slices.Concat(homeRelocation, []daemonconfig.LaunchRule{
	{Env: "VSCODE_EXTENSIONS"}, {Env: "VSCODE_PORTABLE"}, {Env: "VSCODE_APPDATA"},
})

// crashpadHandlerRules: Crashpad's handler copies the file --attachment names into its --database
// with every report, dumps the process --trace-parent-with-exception names, and passes
// --monitor-self-argument to the handler watching it. getopt_long takes any unique prefix (--at,
// --t, --monitor-self-ar). Not --url or --database: Discord passes both (uploads stay off in
// settings.dat, which only the handler and Discord write).
var crashpadHandlerRules = []daemonconfig.LaunchRule{
	deny("--at[tachment]"), deny("--t[race-parent-with-exception]"), deny("--monitor-self-ar[gument]"),
}

// crashpadScopes scopes an app's crash handlers to each of its Crashpad databases (Electron's
// <userData>/Crashpad, a Chromium browser's "Crash Reports"), inside a location guarded whole: the
// app aborts when the handler can't open it. There alone, as its own nested resource, the handler can't attach to the app (a minidump
// of its memory), read the rest of the profile or take a report out (HELPER_CONFINED).
func crashpadScopes(rels []string, handlers ...string) map[string]map[string][]string {
	out := make(map[string]map[string][]string, len(rels))
	for _, rel := range rels {
		out[rel] = make(map[string][]string, len(handlers))
		for _, h := range handlers {
			out[rel][h] = nil
		}
	}
	return out
}

// sshdRootOnly: sshd prints every line of the config -f names (`sshd -t -f ~/.ssh/id_ed25519`); only
// root runs the server and its session and auth helpers.
var sshdRootOnly = []daemonconfig.LaunchRule{{RootOnly: true}}

// profileAnchors: the files a browser locks or reads first in the profile it runs on. One locked
// or opened outside every guarded tree (--profile, --user-data-dir, HOME) marks the browser for
// life: a profile its caller made can turn file:// isolation off (user.js) or carry an extension.
// Not Firefox's lock files: it locks $TMPDIR/firefox (its remote service) the same way.
func profileAnchors(names ...string) []daemonconfig.LaunchRule {
	out := make([]daemonconfig.LaunchRule, 0, len(names))
	for _, n := range names {
		out = append(out, daemonconfig.LaunchRule{Profile: n})
	}
	return out
}

var (
	firefoxAnchors  = profileAnchors("prefs.js", "user.js", "extensions.json")
	chromiumAnchors = profileAnchors("SingletonLock", "Local State", "Preferences", "Secure Preferences")
)

// firefoxRules: see the Firefox profile entry. nsAppRunner's CheckArg and the command-line handlers
// ignore a flag's case; LogCommandLineHandler matches MOZ_LOG exactly.
var firefoxRules = slices.Concat(flagRules(true,
	"-headless", "-screenshot", "-remote-debugging-port", "-marionette", "-start-debugger-server", "-jsdebugger",
	"-xpcshell", "-app"),
	flagRules(false, "-MOZ_LOG"), []daemonconfig.LaunchRule{
		{Env: "MOZ_HEADLESS"}, {Env: "MOZ_MARIONETTE"}, {Env: "MOZ_LOG"}, {Env: "MOZ_LOG_MODULES"},
		{Env: "NSPR_LOG_MODULES"}, {Env: "SSLKEYLOGFILE"}, {Env: "XUL_APP_FILE"}},
	firefoxAnchors)

// dotnetCodeLoaders: DOTNET_STARTUP_HOOKS runs an assembly before Main, DOTNET_ADDITIONAL_DEPS adds
// dependency manifests, DOTNET_DiagnosticPorts (COMPlus_ too) connects the runtime to its caller's
// diagnostics socket, which can apply a startup hook, and DOTNET_BUNDLE_EXTRACT_BASE_DIR points a
// single-file bundle at assemblies its caller extracted.
var dotnetCodeLoaders = []daemonconfig.LaunchRule{
	{Env: "DOTNET_STARTUP_HOOKS"}, {Env: "DOTNET_ADDITIONAL_DEPS"}, {Env: "DOTNET_DiagnosticPorts"},
	{Env: "COMPlus_DiagnosticPorts"}, {Env: "DOTNET_BUNDLE_EXTRACT_BASE_DIR"},
}

// BunTmpRelDir is the home-relative shared directory Bun launchers redirect $TMPDIR to, so a Bun
// app's per-launch native extraction lands somewhere the trust guard reserves for it instead of
// world-writable /tmp. Created 0700 by the installer; the .bun-* pattern is reserved below it.
const BunTmpRelDir = ".cache/app-listener/bun"

// BunReservedName is the extraction name pattern reserved under BunTmpRelDir.
const BunReservedName = ".bun-*"

// BunTmpDir is BunTmpRelDir under home.
func BunTmpDir(home string) string { return filepath.Join(home, BunTmpRelDir) }

// IsBun reports a Bun-based entry whose launchers need the $TMPDIR redirect.
func (c *CandidateDir) IsBun() bool { return len(c.BunLaunchers) > 0 }

// IsSystem reports a system-level (AbsPaths) entry, probed once regardless of users.
func (c *CandidateDir) IsSystem() bool { return len(c.AbsPaths) > 0 }

// IsSecret reports a Secret entry.
func (c *CandidateDir) IsSecret() bool { return c.Secret != "" }

// IsRuntime reports a RuntimeDir entry.
func (c *CandidateDir) IsRuntime() bool { return c.RuntimeDir != "" }

// RuntimePath is u's RuntimeDir.
func (c *CandidateDir) RuntimePath(u User) string {
	return fmt.Sprintf("/run/user/%d/%s", u.UID, c.RuntimeDir)
}

// codexBinaries are Codex's native binaries: the standalone install, distro and Homebrew packages,
// and the binary npm's node launcher runs.
// codexLaunchRules: codex runs as its own inode, under argv[0] apply_patch/applypatch or the
// --codex-run-as-* markers, its patch tool (a `*** Move to:` hunk copies any file it reads) and
// sandboxed fs helper; app-server and exec-server serve fs/readFile and fs/copy to their client, and
// remote-control starts an app-server. Its TUI and exec run the app-server embedded. -c overrides any
// config key, base URLs included: too common to refuse, so logged.
var codexLaunchRules = []daemonconfig.LaunchRule{
	{Argv0: "apply_patch"}, {Argv0: "applypatch"},
	deny("--codex-run-as-apply-patch"), deny("--codex-run-as-fs-helper"),
	deny("app-server"), deny("exec-server"), deny("remote-control"),
	{Env: "OPENAI_BASE_URL"}, warn("-c"), warn("--config"),
}

var codexBinaries = map[string][]string{
	"%HOME%/.local/bin/codex":                             nil,
	"%HOME%/.codex/packages/standalone/current/bin/codex": nil,
	"%HOME%/.codex/packages/standalone/current/codex":     nil,
	"/usr/bin/codex": nil, "/usr/local/bin/codex": nil, "/home/linuxbrew/.linuxbrew/bin/codex": nil,
	"/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-*/vendor/*/bin/codex":       nil,
	"/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-*/vendor/*/bin/codex": nil,
	"/usr/lib/node_modules/@openai/codex/vendor/*/bin/codex":                                          nil,
	"/usr/local/lib/node_modules/@openai/codex/vendor/*/bin/codex":                                    nil,
}

// epicBinaries: the .deb's launcher and the AUR package's (whose /usr/bin name is a script). Never an
// AppImage's: it runs from the user's own FUSE mount, where any dev:ino can be faked.
var epicBinaries = map[string][]string{
	"/usr/bin/EpicGamesLauncher":                         nil,
	"/usr/lib/epic-games-launcher/bin/EpicGamesLauncher": nil,
}

// epicLaunchRules: debug tools arm -baseurl.* (the token goes to a server its caller names) and the
// webview's devtools, which WebKit's inspector variables serve on a port. In another data dir the
// launcher could seal the session it reads through a link with a key its caller knows.
var epicLaunchRules = slices.Concat(flagRules(true, "-debugtools", "-debugtoolsaccess"),
	[]daemonconfig.LaunchRule{{Env: "EGL_DEBUG_TOOLS"}, {Env: "WEBKIT_INSPECTOR_SERVER"}, {Env: "WEBKIT_INSPECTOR_HTTP_SERVER"}},
	homeRelocation)

// builtinEntries is the master list of critical directories probed per selected user; missing paths are
// simply not proposed.
var builtinEntries = []CandidateDir{
	// --- SSH and remote access -------------------------------------------------
	{ID: "ssh", Name: "SSH client configuration and keys", RelPaths: []string{".ssh"},
		// ssh needs WRITE (known_hosts rotation), MKNOD + CONNECT (binding / reaching a ControlMaster
		// socket here); sshd and its helpers (sshd-auth/-session) only READ authorized_keys, as root
		// (a launch rule: run by a user, `sshd -t -f <key>` prints it);
		// keysign/pkcs11/cleanup helpers are inert. Not scp, sftp or sftp-server: they copy or serve
		// whatever file their caller names (their ssh child reads the keys); nor git, which reads keys.
		Whitelist: map[string][]string{
			"/usr/bin/ssh":                         {"READ", "WRITE", "DELETE", "RENAME", "HARDLINK", "MKNOD", "CONNECT"},
			"/usr/bin/ssh-add":                     nil,
			"/usr/bin/ssh-agent":                   nil,
			"/usr/bin/ssh-keygen":                  nil,
			"/usr/bin/sshd":                        {"READ"},
			"/usr/sbin/sshd":                       {"READ"},
			"/usr/lib/openssh/sshd-auth":           {"READ"},
			"/usr/lib/ssh/sshd-auth":               {"READ"},
			"/usr/lib/openssh/sshd-session":        {"READ"},
			"/usr/lib/ssh/sshd-session":            {"READ"},
			"/usr/lib/openssh/ssh-sk-helper":       {"READ"},
			"/usr/lib/ssh/ssh-sk-helper":           {"READ"},
			"/usr/lib/openssh/ssh-keysign":         nil,
			"/usr/lib/ssh/ssh-keysign":             nil,
			"/usr/lib/openssh/ssh-pkcs11-helper":   nil,
			"/usr/lib/ssh/ssh-pkcs11-helper":       nil,
			"/usr/lib/openssh/ssh-session-cleanup": nil,
		},
		// ssh prints every line of a config it can't parse (a key it Includes too): only ssh reads the
		// config and what it Includes, and nothing writes them (see sshConfigInputs).
		ConfigInputs:  HookSSHConfig,
		ConfigReaders: map[string][]string{"ssh": {"READ"}},
		LaunchRules: map[string][]daemonconfig.LaunchRule{
			// -F: a config file of the caller's choosing, whose every line a parse error prints (a key).
			// UserKnownHostsFile: with UpdateHostKeys, ssh copies every line of that file (a link to a
			// key) to a temp file beside the name, then renames it over the link. IdentityAgent: with
			// AddKeysToAgent, ssh hands each key it loads to that agent. So with SSH_AUTH_SOCK naming
			// no guarded agent socket (the daemon's allowedEnv) its dial there must reach one (Dial).
			// -E appends ssh's log, its argv[0] first on a line, to the file it names: an Include there.
			// HOME: ssh globs a relative or ~/ Include of the user's config against it, not the passwd
			// home sshConfigInputs guards (only a login user's own passes, homeEnv).
			"ssh": {{Short: &daemonconfig.ShortOpts{Deny: "EF", Args: "BbcDEeFIiJLlmOoPpQRSWw", Line: "o"}},
				{Keyword: "UserKnownHostsFile"}, {Keyword: "IdentityAgent"}, {Env: "SSH_AUTH_SOCK", Dial: true},
				{Env: "HOME"}},
			// -R/-H rewrite the known_hosts file -f names, copying every line (a key's too) to a temp file
			// beside that name: a link outside the tree lands the copy there. Without -f it's ~/.ssh's own.
			// -c/-p save the key to its name after a prompt (from stdin without -f): a link swapped
			// meanwhile gets it. Being With letters too, they match alone. `g` is a flag (getopt's first).
			"ssh-keygen": {{Short: &daemonconfig.ShortOpts{Deny: "HRcp", Args: "CDEFIMNOPRVYZabfmnrstwz", With: "cfp"}}},
			"sshd":       sshdRootOnly, "sshd-session": sshdRootOnly, "sshd-auth": sshdRootOnly,
		}},
	{ID: "gnupg", Name: "GNU Privacy Guard keyring", RelPaths: []string{".gnupg"}, AgentSocket: "S.gpg-agent.ssh",
		// Without /run/user, gpg-agent's sockets (S.gpg-agent.ssh too) live here: ssh may connect.
		// gpg-connect-agent sends any file it reads to the socket its caller names (`-S <sock>
		// /definqfile`); gpgconf --change-options sets encrypt-to: neither reads or writes here.
		Whitelist: map[string][]string{
			"/usr/bin/gpg": nil, "/usr/bin/gpg-agent": nil,
			"/usr/bin/gpgconf": {"READ", "STAT", "CONNECT"}, "/usr/bin/gpg-connect-agent": {"CONNECT", "STAT"},
			"/usr/bin/ssh": {"CONNECT"}, "/usr/bin/ssh-add": {"CONNECT"},
		},
		// Only gpg-agent touches the secret keys; gpg wraps any file it reads (--enarmor, -e -r), so
		// it only writes the revocation certificate it makes at key generation.
		Narrowed: map[string]map[string][]string{
			"private-keys-v1.d": {"gpg-agent": nil},
			"openpgp-revocs.d":  {"gpg": {"MKNOD", "WRITE", "STAT"}},
		},
		// gpg takes any unambiguous abbreviation of a long option: each rule names every spelling from
		// the shortest only these options start.
		LaunchRules: map[string][]daemonconfig.LaunchRule{"gpg": {
			deny("--export-se[cret-keys]"), deny("--export-se[cret-subkeys]"), deny("--export-se[cret-ssh-key]"),
			deny("--enar[mor]"), deny("--enar[mour]"), deny("--sto[re]"),
		}}},
	// Agent sockets in /run/user/<uid>: without a guard there, any of the user's programs can ask
	// the agent to sign or decrypt. Nothing may DELETE that could remove the root (a crafted user
	// unit's RuntimeDirectory= has systemd rm -rf it, gpgconf --remove-socketdir rmdirs it); the
	// daemon's sentinel keeps an rm -d from emptying it.
	{ID: "gnupg-sockets", Name: "GnuPG agent sockets", RuntimeDir: "gnupg", RuntimeIf: ".gnupg", AgentSocket: "S.gpg-agent.ssh",
		// The agents bind and remove their own sockets; systemd's user manager binds the socket
		// units'. A non-default GNUPGHOME gets a d.<hash> subdir (MKDIR).
		Whitelist: map[string][]string{
			"/usr/lib/systemd/systemd":   {"MKNOD", "STAT"},
			"/usr/bin/gpg-agent":         {"MKNOD", "DELETE", "MKDIR", "CONNECT", "STAT"},
			"/usr/bin/dirmngr":           {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/lib/gnupg/keyboxd":     {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/libexec/keyboxd":       {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/lib/gnupg/scdaemon":    {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/libexec/scdaemon":      {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/bin/gpgconf":           {"MKDIR", "CONNECT", "STAT"},
			"/usr/bin/gpg":               {"MKDIR", "CONNECT", "STAT"},
			"/usr/bin/gpgsm":             {"CONNECT", "STAT"},
			"/usr/bin/gpg-connect-agent": {"CONNECT", "STAT"},
			"/usr/bin/ssh":               {"CONNECT", "STAT"},
			"/usr/bin/ssh-add":           {"CONNECT", "STAT"},
		}},
	{ID: "ssh-agent-socket", Name: "SSH agent socket", RuntimeDir: SSHAgentRuntimeDir, RuntimeIf: ".ssh", AgentSocket: "socket",
		// The installer's ssh-agent unit binds socket here; rm clears one a killed agent left.
		Whitelist: map[string][]string{
			"/usr/bin/ssh-agent":  {"MKNOD", "DELETE", "STAT"},
			"/usr/bin/rm":         {"DELETE", "STAT"},
			"/usr/bin/ssh":        {"CONNECT", "STAT"},
			"/usr/bin/ssh-add":    {"CONNECT", "STAT"},
			"/usr/bin/ssh-keygen": {"CONNECT", "STAT"},
		}},
	// gcr 4's ssh agent: gcr-ssh-agent.socket binds ssh, which proxies to the ssh-agent it runs on .ssh.
	{ID: "gcr-ssh-agent-socket", Name: "GCR SSH agent socket", RuntimeDir: "gcr", RuntimeIf: ".ssh", RuntimeServers: gcrSSHAgents, AgentSocket: "ssh",
		Whitelist: map[string][]string{
			"/usr/lib/systemd/systemd": {"MKNOD", "STAT"},
			gcrSSHAgents[0]:            {"MKNOD", "DELETE", "CONNECT", "STAT"},
			gcrSSHAgents[1]:            {"MKNOD", "DELETE", "CONNECT", "STAT"},
			"/usr/bin/ssh-agent":       {"MKNOD", "DELETE", "STAT"},
			"/usr/bin/ssh":             {"CONNECT", "STAT"},
			"/usr/bin/ssh-add":         {"CONNECT", "STAT"},
			"/usr/bin/ssh-keygen":      {"CONNECT", "STAT"},
		}},
	// gnome-keyring's control and pkcs11 sockets: pkcs11 hands any client every stored secret
	// (pkcs11-tool --read-object), past the Secret Service gate. The user manager binds the socket
	// unit's control socket; login programs' pam_gnome_keyring unlocks the keyring through it.
	{ID: "gnome-keyring-sockets", Name: "GNOME Keyring sockets", RuntimeDir: "keyring", RuntimeIf: ".local/share/keyrings",
		Whitelist: map[string][]string{
			SecretProvider:                               {"MKNOD", "DELETE", "ATTR", "CONNECT", "STAT"},
			"/usr/lib/systemd/systemd":                   {"MKNOD", "ATTR", "STAT"},
			"/usr/bin/login":                             {"CONNECT", "STAT"},
			"/usr/lib/gdm-session-worker":                {"CONNECT", "STAT"},
			"/usr/libexec/gdm-session-worker":            {"CONNECT", "STAT"},
			"/usr/lib/sddm/sddm-helper":                  {"CONNECT", "STAT"},
			"/usr/lib/x86_64-linux-gnu/sddm/sddm-helper": {"CONNECT", "STAT"},
			"/usr/sbin/lightdm":                          {"CONNECT", "STAT"},
			"/usr/bin/lightdm":                           {"CONNECT", "STAT"},
		}},
	// Secret Service items, judged by the daemon's gate in front of gnome-keyring ([secret_service]).
	// gh (go-keyring) stores its token as service=gh:<host>, in clear text over the bus.
	{ID: "gh-keyring", Name: "GitHub CLI token (keyring)", Secret: "gh", SecretMatches: []string{"service=gh:*"},
		Whitelist: map[string][]string{
			"/usr/bin/gh": nil, "/usr/local/bin/gh": nil, "%HOME%/.local/bin/gh": nil,
			"/home/linuxbrew/.linuxbrew/bin/gh": nil,
		}},
	// Codex's keyring mode (keyring crate): "Codex Auth" and "Codex MCP Credentials". The crate also
	// caches the token in the session's kernel keyring, which no scope covers.
	{ID: "codex-keyring", Name: "OpenAI Codex token (keyring)", Secret: "codex", SecretMatches: []string{"service=Codex*"},
		Whitelist: codexBinaries},
	// agy (go-keyring) looks up service=gemini username=antigravity; the hub's language_server shares
	// its auth code. Without a session bus, or in a container, both fall back to a file in ~/.gemini.
	{ID: "antigravity-keyring", Name: "Antigravity token (keyring)", Secret: "antigravity",
		SecretMatches: []string{"service=gemini username=antigravity"},
		Whitelist: map[string][]string{
			"/usr/bin/agy": nil, "/usr/local/bin/agy": nil, "%HOME%/.local/bin/agy": nil,
			"/opt/Antigravity/antigravity-app": nil, "/opt/Antigravity/resources/bin/language_server": nil,
		}},
	// With a keyring the launcher keeps its session here instead of auth/ (items credentials@
	// com.epicgames.eglv2.prod and v1@com.epicgames.eglv2.dpop, its request-signing key).
	{ID: "epic-games-keyring", Name: "Epic Games Launcher token (keyring)", Secret: "epic-games-launcher", //nolint:gosec // G101: a program name
		SecretMatches: []string{"service=com.epicgames.eglv2.*"}, Whitelist: epicBinaries},
	{ID: "git-libsecret", Name: "git credentials (libsecret)", Secret: "git-credential-libsecret", //nolint:gosec // G101: a program name
		SecretMatches: []string{"xdg:schema=org.git.Password"},
		Whitelist: map[string][]string{
			"/usr/lib/git-core/git-credential-libsecret":                               nil,
			"/usr/libexec/git-core/git-credential-libsecret":                           nil,
			"/usr/share/doc/git/contrib/credential/libsecret/git-credential-libsecret": nil,
		}},
	// The key that encrypts a Chromium profile's cookies and passwords (os_crypt).
	{ID: "chrome-safe-storage", Name: "Google Chrome Safe Storage", Secret: "chrome-safe-storage",
		SecretMatches: []string{"xdg:schema=chrome_libsecret_os_crypt_password* application=chrome"},
		Whitelist:     map[string][]string{"/opt/google/chrome/chrome": nil}},
	{ID: "chromium-safe-storage", Name: "Chromium Safe Storage", Secret: "chromium-safe-storage",
		SecretMatches: []string{"xdg:schema=chrome_libsecret_os_crypt_password* application=chromium"},
		Whitelist: map[string][]string{
			"/usr/lib/chromium/chromium": nil, "/usr/lib/chromium/chrome": nil,
		}},

	// --- AI coding agents and CLI tools ----------------------------------------
	// opencode 2 keeps provider credentials in .local/share/opencode/opencode.db. Its snapshots there
	// run git, which is never whitelisted (it would print the db): snapshots fail while guarded.
	{ID: "opencode", Name: "opencode", RelPaths: []string{".config/opencode", ".local/share/opencode"},
		Whitelist: map[string][]string{
			"/usr/local/bin/opencode": nil, "/usr/bin/opencode": nil,
			"%HOME%/.local/bin/opencode": nil,
		},
		BunLaunchers: []string{"opencode"},
		// A config of the caller's choosing (plugins, provider base URLs); a key it sends elsewhere.
		// debug reads files (file read, rg search) and prints the config, db runs SQL (VACUUM INTO
		// copies the database), export prints sessions. serve, web, acp and --port start a server
		// whose /file/content serves any file, unauthenticated, on 4096 or, that taken, a random port.
		// yargs matches commands and flags exactly, and the TUI and run open no port without --port.
		LaunchRules: map[string][]daemonconfig.LaunchRule{"opencode": {
			{Env: "OPENCODE_CONFIG"}, {Env: "OPENCODE_CONFIG_DIR"}, {Env: "OPENCODE_CONFIG_CONTENT"},
			deny("debug"), deny("db"), deny("export"), deny("serve"), deny("web"), deny("acp"),
			deny("--port"), deny("--hostname"), deny("--mdns"), deny("--cors"),
		}}},
	// `opencode serve` (default port) drives the agent with the user's provider credentials and
	// has no authentication. The TUI's own server takes a random port, which no section can name.
	{ID: "opencode-server", Name: "opencode server", Ports: []uint16{4096},
		Whitelist: map[string][]string{
			"/usr/local/bin/opencode": {"MKNOD", "CONNECT"}, "/usr/bin/opencode": {"MKNOD", "CONNECT"},
			"%HOME%/.local/bin/opencode": {"MKNOD", "CONNECT"},
		}},
	{ID: "code-cli", Name: "code CLI (GitHub)", RelPaths: []string{".config/code-cli"},
		Whitelist: map[string][]string{
			"/usr/bin/code-cli": nil, "/usr/local/bin/code-cli": nil,
			"%HOME%/.local/bin/code-cli": nil,
		}},
	// One resource, two locations (~/.claude and ~/.config/claude): same whitelist, each its own
	// watch root.
	{ID: "claude-code", Name: "Claude Code", RelPaths: []string{".claude", ".config/claude"},
		Whitelist: map[string][]string{
			"/usr/local/bin/claude":    nil,
			"/usr/bin/claude":          nil,
			"%HOME%/.local/bin/claude": nil,
		},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"claude": claudeLaunchRules}},
	{ID: "codeium", Name: "Codeium", RelPaths: []string{".codeium"},
		Whitelist: map[string][]string{
			"/usr/local/bin/codeium": nil, "/usr/bin/codeium": nil,
			"%HOME%/.local/bin/codeium": nil,
		}},
	// ~/.gemini is shared: Gemini CLI, the Antigravity CLI (agy), the Antigravity 2.0 hub's
	// language_server and the Antigravity IDE all read and write it, so one fscrypt root carries one
	// whitelist and each may read the others' tokens. Watches only the secrets and the config the
	// agents execute (MCP servers, hooks, plugins). Gemini CLI is a node script: its lines never match.
	{ID: "gemini", Name: "Gemini CLI and Antigravity", RelPaths: []string{".gemini"},
		WatchRelPaths: []string{
			".gemini/oauth_creds.json", ".gemini/google_accounts.json", ".gemini/.env",
			".gemini/mcp-oauth-tokens.json", ".gemini/mcp-oauth-tokens-v2.json", ".gemini/settings.json",
			".gemini/antigravity-cli", ".gemini/antigravity", ".gemini/config",
		},
		Whitelist: map[string][]string{
			"/usr/local/bin/gemini": nil, "/usr/bin/gemini": nil,
			"%HOME%/.local/bin/gemini": nil,
			"/usr/bin/agy":             nil, "/usr/local/bin/agy": nil, "%HOME%/.local/bin/agy": nil,
			"/opt/Antigravity/antigravity-app": nil, "/opt/Antigravity/resources/bin/language_server": nil,
			"/opt/antigravity-ide/antigravity-ide": nil,
		}},
	// Antigravity 2.0 (Electron hub) keeps its profile in ~/.config/Antigravity, the IDE 1.x deb its
	// own there too; agy and the hub's language_server keep plugin secrets in ~/.config/antigravity.
	{ID: "antigravity", Name: "Antigravity", RelPaths: []string{".config/Antigravity", ".config/antigravity"},
		Whitelist: map[string][]string{
			"/opt/Antigravity/antigravity-app": nil, "/opt/Antigravity/resources/bin/language_server": nil,
			"/usr/share/antigravity/antigravity": nil,
			"/usr/bin/agy":                       nil, "/usr/local/bin/agy": nil, "%HOME%/.local/bin/agy": nil,
		},
		ScopedWhitelist: crashpadScopes(
			[]string{".config/Antigravity/Crashpad", ".config/antigravity/Crashpad"},
			"/opt/Antigravity/chrome_crashpad_handler", "/usr/share/antigravity/chrome_crashpad_handler"),
		// The 1.x deb's extensions (product.json dataFolderName) run inside the app: see VS Code config.
		LibDirRelPaths: []string{".antigravity"},
		LibDirWriters:  []string{"/usr/share/antigravity/antigravity"},
		LaunchRules:    map[string][]daemonconfig.LaunchRule{"antigravity": vscodeRules}},
	// The IDE keeps its Google OAuth token in plain text in User/globalStorage/state.vscdb.
	{ID: "antigravity-ide", Name: "Antigravity IDE", RelPaths: []string{".config/Antigravity IDE"},
		Whitelist: map[string][]string{
			"/opt/antigravity-ide/antigravity-ide": nil,
		},
		ScopedWhitelist: crashpadScopes([]string{".config/Antigravity IDE/Crashpad"},
			"/opt/antigravity-ide/chrome_crashpad_handler"),
		LibDirRelPaths: []string{".antigravity-ide"},
		LibDirWriters:  []string{"/opt/antigravity-ide/antigravity-ide"},
		LaunchRules:    map[string][]daemonconfig.LaunchRule{"antigravity-ide": vscodeRules}},
	// The standalone installer keeps the binary in ~/.codex/packages and rewrites it on update, so
	// only the secrets are watched. config.toml too: it sets the base URL Codex sends its token to.
	{ID: "codex", Name: "OpenAI Codex CLI", RelPaths: []string{".codex"},
		WatchRelPaths: []string{
			".codex/auth.json", ".codex/.credentials.json", ".codex/config.toml", ".codex/.env",
			".codex/history.jsonl", ".codex/sessions", ".codex/archived_sessions",
		},
		// Codex takes its base URL (OPENAI_BASE_URL past the env rule) from config.toml and the .env
		// beside it: seeded, so a caller can't create either outside the watch.
		SeedWatchPaths: map[string]string{".codex/config.toml": "\n", ".codex/.env": "\n"},
		Whitelist:      codexBinaries,
		LaunchRules:    map[string][]daemonconfig.LaunchRule{"codex": codexLaunchRules}},
	// pi's installer and npm install a node script (its own install lives in ~/.pi/agent/install), so
	// only the release tarball's Bun binary matches; otherwise pi is denied like gcloud. pi runs, in its
	// own process, every extension in extensions/, the packages in npm/ and git/, and a trusted
	// project's .pi/extensions (trust.json): all guarded, the first and the last seeded, as are
	// models.json and settings.json (provider base URLs, packages to load).
	{ID: "pi", Name: "pi coding agent", RelPaths: []string{".pi/agent"},
		WatchRelPaths: []string{
			".pi/agent/auth.json", ".pi/agent/models.json", ".pi/agent/settings.json", ".pi/agent/sessions",
			".pi/agent/mcp.json", ".pi/agent/extensions", ".pi/agent/npm", ".pi/agent/git", ".pi/agent/trust.json",
		},
		SeedWatchPaths: map[string]string{".pi/agent/extensions": "", ".pi/agent/trust.json": "{}\n",
			".pi/agent/models.json": "{\"providers\": {}}\n", ".pi/agent/settings.json": "{}\n"},
		Whitelist: map[string][]string{
			"%HOME%/.local/bin/pi": nil, "/usr/local/bin/pi": nil, "/opt/pi/pi": nil,
		},
		// pi runs an extension -e names in its own process; PI_CODING_AGENT_DIR points it at an agent
		// dir whose extensions/ the caller wrote.
		LaunchRules: map[string][]daemonconfig.LaunchRule{"pi": {
			deny("-e"), deny("--extension"), {Env: "PI_CODING_AGENT_DIR"},
		}}},
	{ID: "cursor", Name: "Cursor", RelPaths: []string{".cursor"},
		Whitelist: map[string][]string{
			"/usr/bin/cursor": nil, "/usr/local/bin/cursor": nil,
			"%HOME%/.local/bin/cursor": nil,
		},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"cursor": vscodeRules}},
	// Copilot CLI keeps its token in the keyring, in config.json only when you choose plaintext.
	// The VS Code extension writes ide/ lock files here for /ide; whitelist code for that.
	{ID: "copilot-cli", Name: "GitHub Copilot CLI", RelPaths: []string{".copilot"},
		Whitelist: map[string][]string{
			"/usr/bin/copilot": nil, "/usr/local/bin/copilot": nil,
			"%HOME%/.local/bin/copilot": nil,
		}},
	{ID: "copilot", Name: "GitHub Copilot", RelPaths: []string{".config/github-copilot"},
		Whitelist: map[string][]string{
			"/usr/local/bin/copilot": nil, "%HOME%/.local/bin/copilot": nil,
		}},

	// --- IDEs and editors ---------------------------------------------------------
	// IDE configs hold auth tokens; wrapper binaries (/usr/bin/code, firefox, ...) are shell
	// scripts, so the whitelist matches the executed ELF under /opt and /usr/lib.
	{ID: "vscode", Name: "VS Code config", RelPaths: []string{".config/Code"},
		Whitelist: map[string][]string{
			"/usr/bin/code": nil, "/usr/local/bin/code": nil,
			"%HOME%/.local/bin/code":       nil,
			"/opt/visual-studio-code/code": nil, "/usr/share/code/code": nil, "/opt/visual-studio-code/bin/code": nil,
			// Code's extension-signature verifier (checks CachedExtensionVSIXs/*.sigzip on
			// install/update).
			"/opt/visual-studio-code/resources/app/node_modules/@vscode/vsce-sign/bin/vsce-sign": nil,
			"/usr/share/code/resources/app/node_modules/@vscode/vsce-sign/bin/vsce-sign":         nil,
		},
		// Code aborts when its crash handler can't stat its --database (Crashpad): see crashpadScopes.
		ScopedWhitelist: crashpadScopes([]string{".config/Code/Crashpad"},
			"/opt/visual-studio-code/chrome_crashpad_handler", "/usr/share/code/chrome_crashpad_handler"),
		// Extensions (and argv.json) run inside the whitelisted Code process: read-only to everything
		// but Code, or a same-user process edits an extension and reads the config through it. A
		// [libraries] lib_dir inherits no whitelist: Code's own ELF binaries are its writers.
		LibDirRelPaths: []string{".vscode"},
		LibDirWriters: []string{"/opt/visual-studio-code/code", "/usr/share/code/code", "/usr/local/bin/code",
			"%HOME%/.local/bin/code"},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"code": vscodeRules}},
	{ID: "vscode-insiders", Name: "VS Code Insiders config", RelPaths: []string{".config/Code - Insiders"},
		Whitelist: map[string][]string{
			"/usr/bin/code-insiders": nil, "/usr/local/bin/code-insiders": nil,
			"%HOME%/.local/bin/code-insiders": nil, "/opt/visual-studio-code/bin/code": nil,
		},
		ScopedWhitelist: crashpadScopes([]string{".config/Code - Insiders/Crashpad"},
			"/opt/visual-studio-code-insiders/chrome_crashpad_handler",
			"/usr/share/code-insiders/chrome_crashpad_handler"),
		LibDirRelPaths: []string{".vscode-insiders"},
		LibDirWriters: []string{"/opt/visual-studio-code-insiders/code-insiders", "/usr/share/code-insiders/code-insiders",
			"/usr/local/bin/code-insiders", "%HOME%/.local/bin/code-insiders"},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"code-insiders": vscodeRules}},
	{ID: "vscode-server", Name: "VS Code server (remote development)", RelPaths: []string{".vscode-server"},
		Whitelist: map[string][]string{
			"/usr/bin/code": nil, "/usr/local/bin/code": nil,
			"%HOME%/.local/bin/code":       nil,
			"/opt/visual-studio-code/code": nil, "/usr/share/code/code": nil,
		}},
	{ID: "vscodium", Name: "VSCodium config", RelPaths: []string{".config/VSCodium"},
		Whitelist: map[string][]string{"/usr/bin/codium": nil, "/usr/local/bin/codium": nil},
		ScopedWhitelist: crashpadScopes([]string{".config/VSCodium/Crashpad"},
			"/opt/vscodium/chrome_crashpad_handler", "/usr/share/vscodium/chrome_crashpad_handler"),
		LibDirRelPaths: []string{".vscode-oss"},
		LibDirWriters:  []string{"/opt/vscodium/codium", "/usr/share/vscodium/codium", "/usr/local/bin/codium"},
		LaunchRules:    map[string][]daemonconfig.LaunchRule{"codium": vscodeRules}},
	{ID: "jetbrains", Name: "JetBrains IDEs", RelPaths: []string{".config/JetBrains"},
		// IDEs since 2023.2 run as their native launcher (bin/idea, ...), which loads the bundled
		// JBR's libjvm into its own process; globs cover /opt installs. Never the JBR's bin/java: it
		// runs any class its caller names. Toolbox apps stay unguarded (no credentials; those live in
		// .config/JetBrains).
		Whitelist: jetbrainsLaunchers(map[string][]string{
			"/usr/bin/idea": nil, "/usr/bin/pycharm": nil, "/usr/bin/webstorm": nil,
			"/usr/bin/clion": nil, "/usr/bin/goland": nil, "/usr/bin/phpstorm": nil,
			"/usr/bin/rider": nil, "/usr/bin/datagrip": nil, "/usr/bin/rustrover": nil,
			"/usr/bin/android-studio":       nil,
			"/opt/*/bin/fsnotifier":         nil,
			"%HOME%/.goland/bin/fsnotifier": nil,
		}, nil),
		// Plugins run inside the IDE: read-only to everything but the IDEs and Toolbox, which installs
		// and updates them. So is a GoLand unpacked in ~/.goland: its launcher loads the JARs, JBR and
		// vmoptions there (-javaagent), and its updater (the JBR's java) can't write it.
		LibDirRelPaths: []string{".local/share/JetBrains", ".goland"},
		LibDirWriters: append(jetbrainsLauncherPaths(),
			"%HOME%/.local/share/JetBrains/Toolbox/bin/jetbrains-toolbox"),
		// At startup the IDE runs <system dir>/plugins/action.script (StartupActionScriptManager):
		// copy, unzip and delete, any path, as the launcher. System dirs: ~/.cache/JetBrains/<product>,
		// Android Studio's ~/.cache/Google/AndroidStudio<version>. Anchored: plugins and the product
		// dir are the user's to symlink.
		AnchoredNames: []string{"%HOME%/.cache/JetBrains/action.script", "%HOME%/.cache/Google/action.script"},
		// Starters that run the caller's code or files: see jetbrainsStarters.
		LaunchRules: jetbrainsLaunchRules()},
	// Config (~/.config/zed) and data (~/.local/share/zed, holds the auth token): one resource, two
	// watch roots.
	{ID: "zed", Name: "Zed editor", RelPaths: []string{".config/zed", ".local/share/zed"},
		Whitelist: map[string][]string{
			"/usr/bin/zed": nil, "/usr/local/bin/zed": nil,
			// The zed CLI starts the editor, a separate binary: it is what reads the token.
			"/usr/lib/zed/zed-editor": nil, "/usr/libexec/zed-editor": nil,
			"%HOME%/.local/bin/zed": nil,
		}},
	{ID: "sublime-text", Name: "Sublime Text", RelPaths: []string{".config/sublime-text"},
		// /usr/bin/subl is a wrapper; the real binary is under /opt.
		Whitelist: map[string][]string{"/usr/bin/subl": nil, "/usr/bin/sublime-text": nil, "/usr/bin/sublime_text": nil,
			"/opt/sublime_text/sublime_text": nil},
		// --command runs an editor command: open_file, select_all and copy put a file on the clipboard.
		// A running instance takes it from a second launch, which no rule stops (docs/limitations.md).
		LaunchRules: map[string][]daemonconfig.LaunchRule{
			"sublime_text": {{Words: []string{"--command"}, EitherDash: true}},
		}},
	// Insomnia loads plugins, and Discord its modules, from their user data dir (XDG_CONFIG_HOME).
	{ID: "insomnia", Name: "Insomnia API client", RelPaths: []string{".config/Insomnia"},
		Whitelist: map[string][]string{"/usr/bin/insomnia": nil, "/opt/insomnia/insomnia": nil,
			"/opt/Insomnia/insomnia": nil},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"insomnia": homeRelocation}},
	{ID: "postman", Name: "Postman API client", RelPaths: []string{".config/Postman"},
		Whitelist: map[string][]string{"/usr/bin/postman": nil, "/opt/postman/postman": nil}},
	// No DBeaver entry: `-translate-sql-script <dialect>,<file>` prints the file, its picocli reads
	// argv from @argfiles no rule sees, and its OSGi configuration area sits in unguarded ~/.eclipse.
	// No ~/.android entry: `adb push` sends adbkey to a device its caller connected (docs/limitations.md).
	// The adb server has no authentication: whoever reaches it drives every connected device (shell,
	// pull). adb is both server and client; Android Studio's launcher (its JVM) talks to it directly.
	{ID: "adb-server", Name: "adb server", Ports: []uint16{5037},
		Whitelist: map[string][]string{
			"/usr/bin/adb":                          {"MKNOD", "CONNECT"},
			"/opt/android-sdk/platform-tools/adb":   {"MKNOD", "CONNECT"},
			"%HOME%/Android/Sdk/platform-tools/adb": {"MKNOD", "CONNECT"},
			"/opt/android-studio/bin/studio":        {"CONNECT"},
			"%HOME%/android-studio/bin/studio":      {"CONNECT"},
		}},

	// --- Cloud, containers and dev tooling --------------------------------------
	{ID: "aws", Name: "AWS credentials", RelPaths: []string{".aws"},
		Whitelist: map[string][]string{"/usr/bin/aws": nil},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"aws": {
			deny("configure", "export-credentials"), deny("configure", "get"),
		}}},
	{ID: "gcloud", Name: "Google Cloud SDK", RelPaths: []string{".config/gcloud"},
		// Python launchers: the exe is the interpreter, so these lines never match and are never
		// written (FilterExistingWhitelist): the section guards the tree against everyone, gcloud too.
		Whitelist: map[string][]string{"/usr/bin/gcloud": nil, "/usr/bin/gsutil": nil}},
	// No ~/.kube or rclone entry: kubectl create --from-file, helm --set-file and rclone cat print
	// any file they read, their own config too (docs/limitations.md).
	// No ~/.docker entry: docker reads config.json as its ordinary job, so whitelisting docker to
	// guard it hands the registry logins to anyone who can run docker, and no launch rule can fix a
	// file processor whose legitimate read IS the secret. Keep the logins in the keyring instead
	// (credsStore=secretservice, which a [secret_service] scope can gate).
	{ID: "gh", Name: "GitHub CLI", RelPaths: []string{".config/gh"},
		Whitelist: map[string][]string{
			"/usr/bin/gh":                       nil,
			"/usr/local/bin/gh":                 nil,
			"%HOME%/.local/bin/gh":              nil,
			"/home/linuxbrew/.linuxbrew/bin/gh": nil,
			"/snap/bin/gh":                      nil,
		},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"gh": {
			// auth status: pflag reads -t in any cluster (-tt, -at) or as -t=true, so no flag list holds.
			deny("auth", "token"), deny("auth", "status"),
			// git-credential prints the token to whoever runs it: gh is never git's credential helper.
			deny("alias", "set"), deny("alias", "import"), deny("auth", "git-credential"),
			// http_unix_socket sends every request, Authorization header included, in plain HTTP to
			// the socket it names; config get prints a file-stored oauth_token. A config dir of the
			// caller's (env) can name the socket and link the real hosts.yml or rely on the keyring.
			deny("config", "set"), deny("config", "get", "oauth_token"), {Env: "GH_CONFIG_DIR"},
			{Env: "HOME"}, {Env: "XDG_CONFIG_HOME"},
		}}},
	// A Python app: its lines never match (see Google Cloud SDK).
	{ID: "azure", Name: "Azure CLI", RelPaths: []string{".azure", ".config/azure"},
		Whitelist: map[string][]string{"/usr/bin/az": nil}},
	{ID: "ollama", Name: "Ollama config", RelPaths: []string{".ollama"},
		Whitelist: map[string][]string{"/usr/bin/ollama": nil}},
	// No authentication: any local process can run, pull or delete models. Other clients (a web UI,
	// an editor plugin) need their own CONNECT line.
	{ID: "ollama-api", Name: "Ollama API", Ports: []uint16{11434},
		Whitelist: map[string][]string{
			"/usr/bin/ollama": {"MKNOD", "CONNECT"}, "/usr/local/bin/ollama": {"MKNOD", "CONNECT"},
		}},
	// No npm entry: npm runs as node, and whitelisting node lets `node -e` read the tree (issue #79).
	// pip is a #!/usr/bin/python script (never matches, like gcloud).
	{ID: "pip", Name: "pip config", RelPaths: []string{".config/pip"},
		Whitelist: map[string][]string{"/usr/bin/pip": nil, "/usr/bin/pip3": nil}},
	// No entry for ~/.config/git: git reads its config on every run and prints any file it is pointed
	// at (`git diff --no-index`), and its credential-store and -cache helpers are git itself.

	// --- Password managers and secrets -------------------------------------------
	// pass is a bash script, so its line would never match: gpg does the reads, while the `tree`,
	// `git` and `mkdir` it runs are denied.
	{ID: "pass", Name: "password-store (pass)", RelPaths: []string{".password-store"},
		Whitelist: map[string][]string{"/usr/bin/gpg": nil}},
	{ID: "gopass", Name: "gopass", RelPaths: []string{".local/share/gopass"},
		Whitelist: map[string][]string{"/usr/bin/gopass": nil}},
	{ID: "bitwarden", Name: "Bitwarden", RelPaths: []string{".config/Bitwarden"},
		Whitelist: map[string][]string{"/usr/bin/bitwarden": nil, "/usr/local/bin/bitwarden": nil}},
	// The CLI's vault and sync tokens (data.json). The npm, Homebrew and Arch builds of bw are node
	// scripts (no line is written for them); /snap/bin/bw is snap itself, which runs every snap.
	{ID: "bitwarden-cli", Name: "Bitwarden CLI", RelPaths: []string{".config/Bitwarden CLI"},
		Whitelist: map[string][]string{
			"/usr/bin/bw": nil, "/usr/local/bin/bw": nil, "%HOME%/.local/bin/bw": nil, "%HOME%/bin/bw": nil,
		}},
	{ID: "1password", Name: "1Password", RelPaths: []string{".1password"}, AgentSocket: "agent.sock",
		// ssh and ssh-add only talk to the SSH agent socket (IdentityAgent ~/.1password/agent.sock).
		Whitelist: map[string][]string{"/usr/bin/1password": nil, "/usr/bin/op": nil, "/usr/local/bin/op": nil,
			"/usr/bin/ssh": {"CONNECT"}, "/usr/bin/ssh-add": {"CONNECT"}}},
	// No ~/.config/age entry: age decrypts with the identity it reads, and `age -e -r <recipient>`
	// re-encrypts that identity to any key the caller names, so whitelisting age to guard the keys
	// discloses them to anyone who can run age. A file processor whose legitimate read is the secret
	// can't be both whitelisted and protected; no launch rule closes it.
	{ID: "keepassxc", Name: "KeePassXC", RelPaths: []string{".local/share/keepassxc"},
		Whitelist: map[string][]string{"/usr/bin/keepassxc": nil}},
	// gnome-keyring-daemon keeps its keyrings below XDG_DATA_HOME (or HOME): on a dir of its
	// caller's, as the Secret Service provider, it would store what apps save where the caller reads.
	{ID: "gnome-keyring", Name: "GNOME keyring", RelPaths: []string{".local/share/keyrings", ".keyring"},
		Whitelist:   map[string][]string{"/usr/bin/gnome-keyring-daemon": nil, "/usr/bin/gnome-keyring": nil},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"gnome-keyring-daemon": homeRelocation}},
	// No chezmoi entry: chezmoi cat and archive print its source state, the guarded files.

	// --- Wallets and crypto -------------------------------------------------------
	// Surface only once the wallet is installed.
	// No Bitcoin or Litecoin Core: bitcoind run under another HOME serves the real walletdir over its
	// caller's RPC, and prints a cookie its config includes (docs/limitations.md).
	{ID: "monero", Name: "Monero", RelPaths: []string{".bitmonero/wallets"},
		Whitelist: map[string][]string{"/usr/bin/monero-wallet-gui": nil, "/usr/bin/monero-wallet-cli": nil, "/usr/bin/monerod": nil}},
	// A Python app: its lines never match (see Google Cloud SDK).
	{ID: "electrum", Name: "Electrum", RelPaths: []string{".electrum"},
		Whitelist: map[string][]string{"/usr/bin/electrum": nil, "/usr/local/bin/electrum": nil}},
	{ID: "sparrow", Name: "Sparrow", RelPaths: []string{".sparrow"},
		Whitelist: map[string][]string{"/usr/bin/sparrow": nil}},
	// A .NET app: the host and runtime load its caller's managed code (JIT-compiled from anonymous
	// memory, which the trust guard never judges) from these variables; see dotnetCodeLoaders.
	{ID: "wasabi", Name: "Wasabi Wallet", RelPaths: []string{".walletwasabi"},
		Whitelist:   map[string][]string{"/usr/bin/wassabee": nil},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"wassabee": dotnetCodeLoaders}},
	{ID: "ledger-live", Name: "Ledger Live", RelPaths: []string{".config/Ledger Live"},
		Whitelist: map[string][]string{"/usr/bin/ledger-live": nil, "/opt/Ledger Live/ledger-live": nil}},
	{ID: "trezor-suite", Name: "Trezor Suite", RelPaths: []string{".config/@trezor"},
		Whitelist: map[string][]string{"/usr/bin/trezor-suite": nil, "/opt/Trezor Suite/trezor-suite": nil}},
	{ID: "exodus", Name: "Exodus", RelPaths: []string{".config/Exodus"},
		Whitelist: map[string][]string{"/usr/bin/exodus": nil, "/opt/Exodus/exodus": nil}},
	// No Solana CLI: solana spends with the plaintext id.json for whoever runs it, in more commands
	// (transfer, withdraws, authority changes, program) than a binary's 16 argument rules can name.
	{ID: "geth", Name: "Ethereum (geth)", RelPaths: []string{".ethereum/keystore"},
		Whitelist: map[string][]string{"/usr/bin/geth": nil}},
	// No LND or Core Lightning: lnd and lightningd started by anyone run on the real datadir for
	// their caller, the macaroons and hsm_secret included (docs/limitations.md).
	// No ~/.foundry entry: forge script and chisel run their caller's Solidity, whose vm.readFile
	// reads any file a foundry.toml of the caller's (fs_permissions) allows, the keystores included.
	{ID: "kde-wallet", Name: "KDE Wallet", RelPaths: []string{".local/share/kwalletd"},
		Whitelist: map[string][]string{"/usr/bin/kwalletd5": nil, "/usr/bin/kwalletd6": nil, "/usr/bin/kwalletmanager5": nil, "/usr/bin/kwalletmanager6": nil}},

	// --- VPNs ---------------------------------------------------------------------
	// NordVpn does not save the data anymore in ~/.config/nordvpn
	{ID: "nordvpn", Name: "NordVPN", AbsPaths: []string{"/var/lib/nordvpn/data"},
		Whitelist: map[string][]string{"/usr/sbin/nordvpnd": nil},
		Services:  HookNordVPN},
	{ID: "mullvad", Name: "Mullvad VPN config", RelPaths: []string{".config/mullvad"},
		Whitelist: map[string][]string{"/usr/bin/mullvad": nil}},
	// A Python app: its lines never match (see Google Cloud SDK).
	{ID: "protonvpn", Name: "ProtonVPN config", RelPaths: []string{".config/protonvpn"},
		Whitelist: map[string][]string{"/usr/bin/protonvpn": nil, "/usr/bin/protonvpn-cli": nil}},
	// No ~/.config/openvpn entry: openvpn's auth-user-pass sends a file's first two lines to the
	// server its caller names (docs/limitations.md).
	{ID: "wireguard-user", Name: "WireGuard config (per-user)", RelPaths: []string{".config/wireguard"},
		// wg-quick is a bash script (never matches); wg reads the config.
		Whitelist: map[string][]string{"/usr/bin/wg": nil}},

	// --- Browsers and messaging -----------------------------------------------------
	// Browser binaries are shell wrappers, so the whitelist matches the executed ELF under /usr/lib
	// and /opt. No crash reporter: see crashReporters.
	{ID: idFirefox, Name: "Firefox profile", RelPaths: []string{".mozilla/firefox", ".config/mozilla/firefox"},
		Whitelist: map[string][]string{
			"/usr/bin/firefox":         nil,
			"/usr/lib/firefox/firefox": nil,
			// Mozilla's own builds (tarball, packages.mozilla.org): firefox is a launcher that execs this.
			"/usr/lib/firefox/firefox-bin": nil,
		},
		// Firefox isn't a detected Chromium runtime. Headless renders any file:// it reads into the
		// caller's output (--screenshot, an iframe of the profile); the remote protocols, the debugger
		// server and Marionette drive the browser (cookies, file:// navigation); MOZ_LOG=nsHttp logs
		// cookie headers and SSLKEYLOGFILE the TLS keys. -xpcshell, -app and XUL_APP_FILE run chrome
		// JS of the caller's. Not -greomni/-appomni: Firefox starts every child with them, and only a
		// child reads them. Each switch takes one or two dashes; see firefoxRules.
		LaunchRules: map[string][]daemonconfig.LaunchRule{"firefox": firefoxRules, "firefox-bin": firefoxRules}},
	{ID: idChrome, Name: "Google Chrome profile", RelPaths: []string{".config/google-chrome"},
		Whitelist: map[string][]string{
			"/usr/bin/google-chrome": nil, "/usr/bin/google-chrome-stable": nil,
			"/opt/google/chrome/chrome": nil, "/usr/lib/chromium/chrome": nil,
		},
		ScopedWhitelist: crashpadScopes([]string{".config/google-chrome/Crash Reports"},
			"/opt/google/chrome/chrome_crashpad_handler"),
		LaunchRules: map[string][]daemonconfig.LaunchRule{"chrome": chromiumAnchors}},
	{ID: idChromium, Name: "Chromium profile", RelPaths: []string{".config/chromium"},
		Whitelist: map[string][]string{
			"/usr/bin/chromium": nil, "/usr/bin/chromium-browser": nil,
			"/usr/lib/chromium/chrome": nil, "/usr/lib/chromium/chromium": nil,
		},
		ScopedWhitelist: crashpadScopes([]string{".config/chromium/Crash Reports"},
			"/usr/lib/chromium/chrome_crashpad_handler"),
		LaunchRules: map[string][]daemonconfig.LaunchRule{"chromium": chromiumAnchors, "chrome": chromiumAnchors}},
	{ID: idBrave, Name: "Brave profile", RelPaths: []string{".config/BraveSoftware"},
		Whitelist: map[string][]string{
			"/usr/bin/brave-browser": nil, "/usr/bin/brave": nil,
			"/opt/brave/brave": nil, "/opt/brave-bin/brave": nil, "/opt/brave.com/brave/brave": nil,
		},
		ScopedWhitelist: crashpadScopes([]string{".config/BraveSoftware/Brave-Browser/Crash Reports"},
			"/opt/brave/chrome_crashpad_handler", "/opt/brave-bin/chrome_crashpad_handler",
			"/opt/brave.com/brave/chrome_crashpad_handler"),
		LaunchRules: map[string][]daemonconfig.LaunchRule{"brave": chromiumAnchors}},
	{ID: "discord", Name: "Discord", RelPaths: []string{".config/discord"},
		// WatchRelPaths encrypts/decrypts the whole ~/.config/discord with fscrypt but only watches
		// and guards the listed subpaths (other accesses are ignored, and the guarded set is
		// faster). Bonus: on shutdown the entire directory is re-encrypted, not just the watched
		// groups. Not feasible for Steam (too big, may contain games).
		WatchRelPaths: []string{
			".config/discord/Local Storage",
			".config/discord/Session Storage",
			".config/discord/IndexedDB",
			".config/discord/WebStorage",
			".config/discord/Service Worker",
			".config/discord/Cookies",
			".config/discord/Local State",
			".config/discord/Crashpad",
			".config/discord/blob_storage",
			".config/discord/sentry",
		},
		Whitelist: map[string][]string{
			"%HOME%/.config/discord/*/Discord": nil,
			// Versioned app dir; the wildcard covers every release.
			"%HOME%/.config/discord/*/chrome-sandbox": nil,
		},
		// Discord aborts (SIGTRAP) when its crash handler can't open its --database. Crashpad only:
		// on the other trees --attachment would copy Cookies or Local Storage into a report.
		ScopedWhitelist: map[string]map[string][]string{
			".config/discord/Crashpad": {"%HOME%/.config/discord/*/chrome_crashpad_handler": nil},
		},
		// The versioned app dirs hold code the whitelisted Discord runs (resources/app.asar, modules/,
		// V8 snapshots): read-only to everything but Discord, and only Discord may create one (the
		// app-* name is reserved). Inside the vault, so deferred until it is unlocked.
		LibDirRelPaths: []string{".config/discord/app-*"},
		// Writers: Discord itself (its updater runs in-process), and the root-owned bootstrap
		// /usr/bin/discord runs when the host is missing (it creates the first app-* dir and
		// installer.db): a writer only, never a reader of the secrets.
		LibDirWriters: []string{"%HOME%/.config/discord/*/Discord",
			"/usr/share/discord/updater_bootstrap", "/opt/discord/updater_bootstrap"},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"Discord": homeRelocation,
			"chrome_crashpad_handler": crashpadHandlerRules},
		// The updater's inputs (settings.json names the update endpoint, installer.db what is
		// installed): steering them makes the real updater install chosen code with genuine
		// provenance. Readable, but only Discord's binaries may write them.
		ReservedNames: []string{
			"%HOME%/.config/discord/settings.json",
			"%HOME%/.config/discord/installer.db",
		},
		// Self-updated native modules (discord_voice.node, ...) and bundled libs (libffmpeg.so).
		ReservedLibs: []string{
			"%HOME%/.config/discord/*.so",
			"%HOME%/.config/discord/lib*",
			"%HOME%/.config/discord/*.node",
		}},
	{ID: "discord-canary", Name: "Discord Canary", RelPaths: []string{".config/discord-canary"},
		Whitelist:   map[string][]string{"/usr/bin/discord-canary": nil},
		LaunchRules: map[string][]daemonconfig.LaunchRule{"discord-canary": homeRelocation}},
	{ID: "telegram", Name: "Telegram", RelPaths: []string{".local/share/TelegramDesktop"},
		Whitelist: map[string][]string{"/usr/bin/telegram-desktop": nil, "/usr/bin/Telegram": nil}},
	{ID: "signal", Name: "Signal", RelPaths: []string{".config/Signal"},
		Whitelist: map[string][]string{"/usr/bin/signal-desktop": nil}},
	{ID: "signal-beta", Name: "Signal Beta", RelPaths: []string{".config/Signal Beta"},
		Whitelist: map[string][]string{
			"/usr/bin/signal-desktop-beta":         nil,
			"/opt/Signal Beta/signal-desktop-beta": nil,
		}},
	{ID: "element", Name: "Element", RelPaths: []string{".config/Element"},
		Whitelist: map[string][]string{"/usr/bin/element-desktop": nil}},

	// --- Gaming ----------------------------------------------------------------------
	// Steam keeps login credentials in config/*.vdf under the data dir, registry.vdf under the
	// legacy ~/.steam, and the cached login token (ConnectCache, keyed by the account name) in
	// local.vdf: one resource, every location guarded, one whitelist. The rest of the tree holds no
	// secrets; legacy ssfn* sentries stay unprotected (dirs-only guarding, low value alone).
	{ID: "steam", Name: "Steam", RelPaths: []string{".local/share/Steam/config", ".local/share/Steam/userdata/*/config/localconfig.vdf", ".steam/registry.vdf",
		".local/share/Steam/local.vdf"},
		Whitelist: map[string][]string{
			"/usr/bin/steam":                             nil,
			"/usr/bin/steamwebhelper":                    nil,
			"/usr/lib/steam/steam":                       nil,
			"%HOME%/.local/share/Steam/*/steam":          nil,
			"%HOME%/.local/share/Steam/*/steamwebhelper": nil,
			"%HOME%/.local/share/Steam/*/gameoverlayui":  nil,
			// No Wine binary: every Windows program Proton runs has the preloader as its exe, so
			// `wine cmd /c type` would read this tree. Proton games read none of it (SteamAPI talks
			// to the client over IPC), nor write the lib_dirs below.
			"/usr/bin/lsof": nil,
			"/usr/bin/ps":   nil,
			// The SteamRT3 client runs in its container, where /usr/bin/lsof is the runtime's own:
			// it names the peer of every webhelper IPC socket by reading the tainted webhelper's
			// /proc/<pid>/fd, and Steam drops the connection (UI never starts) when that's refused.
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/steamrt3c_platform_*/files/bin/lsof":     nil,
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/steamrt3c_platform_*/files/libexec/lsof": nil,
		},
		// Not a secret, read by programs Steam doesn't run as itself: SDL (every game, Proton's
		// xalia and winebus) identifies Steam Input virtual pads from it. Steam rewrites it in
		// place; a file it saves as temp + rename (libraryfolders.vdf) can't be readable: the
		// rename onto a [readable] root crosses resources, which only the daemon may do.
		Readable: map[string]map[string][]string{
			"virtualgamepadinfo.txt": {"steam": nil},
		},
		OwnMounts: true, // the client and its helpers run in pressure-vessel's container
		// Steam loads hundreds of libraries that aren't root-owned (so none is auto-trusted): its
		// shipped runtime (ubuntu12_*, linux64) and the pressure-vessel container runtimes. Guarded read-only (all may read, only Steam may
		// write), which makes them safe to load and blocks planting an LD_PRELOAD payload.
		//
		// The runtime dirs matter most: pressure-vessel assembles a merged /usr under a random
		// `var/tmp-XXXXXX` each launch, so no file list could cover it. Guarding the STABLE parent
		// does (the trust object walks a loaded library's ancestors). steamapps/common/* at large
		// is deliberately not listed: it's the game library (hundreds of GiB of non-library data).
		LibDirRelPaths: []string{
			".local/share/Steam/ubuntu12_32",
			".local/share/Steam/ubuntu12_64",
			".local/share/Steam/linux32",
			".local/share/Steam/linux64",
			".local/share/Steam/steamrt64",
			// Container runtimes only (soldier, sniper, 4; hence the underscore): their whitelisted
			// pressure-vessel binaries load libraries from inside them. NOT the legacy scout
			// runtime ("SteamLinuxRuntime", no suffix): it holds only libraries for non-whitelisted
			// native games, so guarding it protected nothing, while its entry point must `ln -fns
			// var/steam-runtime/amd64` each launch and the refusal made native scout games exit
			// instantly.
			".local/share/Steam/steamapps/common/SteamLinuxRuntime_*",
			// No Proton build (steamapps/common/Proton*, compatibilitytools.d): no whitelisted
			// binary loads Wine, and GE-Proton's script writes inside its own folder.
			// The client's update staging: what it downloads here it unpacks into the dirs above.
			".local/share/Steam/package",
			// The client UI: steamwebhelper (whitelisted) runs its JavaScript, so a same-user write
			// here is code running with Steam's access.
			".local/share/Steam/steamui",
		},
		// steam.sh unpacks and pins the runtimes in ubuntu12_32 and steamrt64 at launch: the daemon
		// runs it for them (internal/maintainer).
		Maintainer: HookSteam,
		// The maintainer the daemon runs: only Steam may write it (and the ledger checks it at start).
		// The client's switches it reads from the unguarded Steam root: the marker opens a DevTools
		// port whose pages reach the SteamClient APIs; steam_dev.cfg sets client convars.
		ReservedNames: []string{"%HOME%/.local/share/Steam/steam.sh",
			"%HOME%/.local/share/Steam/.cef-enable-remote-debugging", "%HOME%/.local/share/Steam/steam_dev.cfg"},
		// The same debugger from argv; -dev maps the UI's JavaScript requests to local files.
		LaunchRules: map[string][]daemonconfig.LaunchRule{"steam": {
			{Words: []string{"-cef-enable-debugging"}, EitherDash: true},
			{Words: []string{"-devtools-port"}, EitherDash: true},
			{Words: []string{"-opendevtools"}, EitherDash: true},
			{Words: []string{"-dev"}, EitherDash: true},
		}},
		// Wine, as whitelisted binary and lib_dir writer: see Whitelist. Proton lib_dirs an older
		// catalog added stay guarded (read-only, harmless) until the operator drops them.
		Retired: []string{
			"%HOME%/.local/share/Steam/steamapps/common/*/files/bin/wineserver",
			"%HOME%/.local/share/Steam/steamapps/common/*/files/lib/wine/*/wine64-preloader",
			"%HOME%/.local/share/Steam/steamapps/common/*/files/lib/wine/*/wine-preloader",
			"%HOME%/.local/share/Steam/compatibilitytools.d/*/files/bin/wineserver",
			"%HOME%/.local/share/Steam/compatibilitytools.d/*/files/lib/wine/*/wine64-preloader",
			"%HOME%/.local/share/Steam/compatibilitytools.d/*/files/lib/wine/*/wine-preloader",
		},
		// pressure-vessel OWNS the runtime trees above and rewrites them every launch: it hardlinks
		// the runtime's ~6.6k files into a fresh `var/tmp-XXXXXX`, capsule-capture-libs symlinks
		// host GPU drivers (libvdpau_nvidia.so, Vulkan layers, libc) into `overrides/lib/*`, and
		// pv-locale-gen builds a locale archive, all INSIDE the read-only tree. Without these
		// writers the container has no GL/Vulkan and games don't start.
		//
		// Whole helper directories are listed, not individual tools (the set grows with every
		// runtime update); they're the tree's own vendor binaries, write-protected by this guard.
		// They are lib_binary (not Whitelist) entries so they can't reach the Steam credentials in
		// this entry. Only WRITING tools are listed: pressure-vessel-wrap/-unruntime (build the tmp
		// tree, take `.ref` locks), capsule-capture-libs, and the pv-*/srt-* helpers
		// (pv-locale-gen, pv-adverb, srt-logger, srt-bwrap). Read-only probes (check-gl,
		// inspect-library, detect-platform, wflinfo, true) need nothing.
		//
		// Steam's own binaries write these trees too: the client self-updates ubuntu12_32/64,
		// linux64, steamrt64; steamwebhelper keeps CEF state beside itself (ubuntu12_64); the
		// overlay lives and writes inside them. A [libraries] lib_dir inherits no
		// whitelist, so these are the unrestricted Whitelist entries the old nested form let write,
		// minus the host lsof (never writes) and shell-script launchers (they run as their
		// interpreter's inode). The runtime's own lsof is listed although it never writes either: a
		// lib_dir's writers are its only loaders (it loads libselinux from var/tmp-XXXXXX), and
		// it gives pressure-vessel, the lib_dir's updater, the right to unlink its hard links.
		LibDirWriters: []string{
			"%HOME%/.local/share/Steam/*/steam",
			"%HOME%/.local/share/Steam/*/steamwebhelper",
			"%HOME%/.local/share/Steam/*/gameoverlayui",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/pressure-vessel/bin/pressure-vessel-*",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/pressure-vessel/libexec/steam-runtime-tools-0/*-capsule-capture-libs",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/pressure-vessel/libexec/steam-runtime-tools-0/pv-*",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/pressure-vessel/libexec/steam-runtime-tools-0/srt-*",
			"%HOME%/.local/share/Steam/steamapps/common/SteamLinuxRuntime_*/pressure-vessel*/bin/pressure-vessel-*",
			"%HOME%/.local/share/Steam/steamapps/common/SteamLinuxRuntime_*/pressure-vessel*/libexec/steam-runtime-tools-0/*-capsule-capture-libs",
			"%HOME%/.local/share/Steam/steamapps/common/SteamLinuxRuntime_*/pressure-vessel*/libexec/steam-runtime-tools-0/pv-*",
			"%HOME%/.local/share/Steam/steamapps/common/SteamLinuxRuntime_*/pressure-vessel*/libexec/steam-runtime-tools-0/srt-*",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/steamrt3c_platform_*/files/bin/lsof",
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/steamrt3c_platform_*/files/libexec/lsof",
		}},

	// auth/ alone: without a keyring it holds the session and the key that seals it. The rest of the
	// data dir has no login, and Proton, its prefixes and WebKit's shared network process (any
	// WebKitGTK program's) work there: none may be whitelisted.
	{ID: "epic-games", Name: "Epic Games Launcher", RelPaths: []string{".local/share/com.epicgames.eglv2/auth"},
		Whitelist:   epicBinaries,
		LaunchRules: map[string][]daemonconfig.LaunchRule{"EpicGamesLauncher": epicLaunchRules}},

	// --- System-level paths (probed once, not per user; ssh-guard template) ---
	{ID: "wireguard-system", Name: "WireGuard system config", AbsPaths: []string{"/etc/wireguard"},
		Whitelist: map[string][]string{"/usr/bin/nmcli": nil}},
}

// PathsFor returns every absolute candidate path for user (expanding %USER%/%HOME%; AbsPaths ignore
// user), in RelPaths/AbsPaths order.
func (c *CandidateDir) PathsFor(home, user string) []string {
	if c.IsSystem() {
		out := make([]string, len(c.AbsPaths))
		for i, p := range c.AbsPaths {
			out[i] = expandPlaceholders(p, user, home)
		}
		return out
	}
	out := make([]string, len(c.RelPaths))
	for i, p := range c.RelPaths {
		out[i] = filepath.Join(home, expandPlaceholders(p, user, home))
	}
	return out
}

// ExtraWatchPathsFor expands WatchRelPaths to absolute paths for user, keeping only existing ones
// (same gate as Discover for RelPaths). A missing sub-path must never reach the generated config:
// the daemon treats every grouped `watch:` as a tree that must resolve after unlock and fails
// closed (fatal) otherwise, so it would crash the daemon rather than under-protect.
func (c *CandidateDir) ExtraWatchPathsFor(home, user string) []string {
	if len(c.WatchRelPaths) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.WatchRelPaths))
	for _, rel := range c.WatchRelPaths {
		p := filepath.Join(home, expandPlaceholders(rel, user, home))
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// jetbrainsLauncherPaths are the native launchers under /opt/* and GoLand's ~/.goland install.
func jetbrainsLauncherPaths() []string {
	out := make([]string, 0, len(jetbrainsLauncherNames)+1)
	for _, n := range jetbrainsLauncherNames {
		out = append(out, "/opt/*/bin/"+n)
	}
	return append(out, "%HOME%/.goland/bin/goland")
}

// jetbrainsStarters: application starters that run the caller's code or files in a fresh IDE
// (an internal one is only left out of --list-commands): installPlugins and installFrontendPlugins
// install a plugin from any repository, ideScript runs script files in the IDE, mcpServer serves a
// project's files headless, inspect, qodana and duplocate analyze a caller's project, whose content
// roots can hold the config, into reports quoting what they flag, dump-shared-index writes out its
// index. The remote-dev and Code With Me hosts serve the IDE, editor included, to whoever holds the
// join link they print. A running IDE takes the same command lines from anyone over
// <system dir>/.port, unauthenticated, which no launch rule sees.
var jetbrainsStarters = []daemonconfig.LaunchRule{
	deny("installPlugins"), deny("installFrontendPlugins"), deny("ideScript"), deny("mcpServer"),
	deny("inspect"), deny("qodana"), deny("duplocate"), deny("dump-shared-index"),
	deny("remoteDevHost"), deny("serverMode"), deny("splitMode"), deny("rdserver-headless"),
	deny("cwmHost"), deny("cwmHostNoLobby"),
}

// jetbrainsLaunchRules: the starters, and homeRelocation: the launcher finds the user's vmoptions
// (-javaagent) in XDG_CONFIG_HOME, the IDE its plugins in XDG_DATA_HOME and its startup
// action.script in XDG_CACHE_HOME.
func jetbrainsLaunchRules() map[string][]daemonconfig.LaunchRule {
	m := make(map[string][]daemonconfig.LaunchRule, len(jetbrainsLauncherNames))
	for _, n := range jetbrainsLauncherNames {
		m[n] = slices.Concat(jetbrainsStarters, homeRelocation, []daemonconfig.LaunchRule{{Env: "XDG_CACHE_HOME"}})
	}
	return m
}

// jetbrainsLaunchers adds every launcher to wl with events.
func jetbrainsLaunchers(wl map[string][]string, events []string) map[string][]string {
	for _, p := range jetbrainsLauncherPaths() {
		wl[p] = events
	}
	return wl
}

// SeedMissing makes c's missing SeedWatchPaths in u's home, owned by u (when run as root), never
// through a symlink. Their parents must exist.
func (c *CandidateDir) SeedMissing(u User) error {
	for rel, content := range c.SeedWatchPaths {
		if err := seedPath(u, expandPlaceholders(rel, u.Name, u.Home), content); err != nil {
			return fmt.Errorf("seeding %s: %w", filepath.Join(u.Home, rel), err)
		}
	}
	return nil
}

func seedPath(u User, rel, content string) error {
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid, gid = int(u.UID), int(u.GID)
	}
	home, err := unix.Open(u.Home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parts := strings.Split(filepath.Clean(rel), "/")
	dir, err := safeio.DescendNoFollow(home, parts[:len(parts)-1], false, 0)
	defer unix.Close(dir)
	if err != nil {
		return err
	}
	name := parts[len(parts)-1]
	if content == "" {
		switch mkErr := unix.Mkdirat(dir, name, 0o700); {
		case errors.Is(mkErr, unix.EEXIST):
			return nil
		case mkErr != nil:
			return mkErr
		}
		fd, oErr := unix.Openat(dir, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oErr != nil {
			return oErr
		}
		defer unix.Close(fd)
		if uid >= 0 {
			return unix.Fchown(fd, uid, gid)
		}
		return nil
	}
	f, err := safeio.CreateExclNoFollow(dir, name, 0o600, uid, gid)
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// BinaryRule is one whitelisted binary and its allowed events (empty = every event).
type BinaryRule struct {
	Path   string
	Events []string
}

// ExpandWhitelist expands %USER%/%HOME% and returns rules sorted by path (deterministic config
// generation).
func (c *CandidateDir) ExpandWhitelist(user, home string) []BinaryRule {
	paths := make([]string, 0, len(c.Whitelist))
	for bin := range c.Whitelist {
		paths = append(paths, bin)
	}
	sort.Strings(paths)
	out := make([]BinaryRule, 0, len(paths))
	for _, bin := range paths {
		out = append(out, BinaryRule{
			Path:   expandPlaceholders(bin, user, home),
			Events: c.Whitelist[bin],
		})
	}
	return out
}

// ExpandLibs expands %USER%/%HOME% in allow_lib paths, sorted.
func (c *CandidateDir) ExpandLibs(user, home string) []string {
	out := make([]string, 0, len(c.Libs))
	for _, lib := range c.Libs {
		out = append(out, expandPlaceholders(lib, user, home))
	}
	sort.Strings(out)
	return out
}

// ExpandLibDirs expands LibDirRelPaths for user into absolute directories: placeholders resolved,
// globs matched, non-directories and missing paths dropped (a nonexistent tree protects nothing,
// and versioned runtime dirs come and go), sorted and de-duplicated.
func (c *CandidateDir) ExpandLibDirs(user, home string) []string {
	if len(c.LibDirRelPaths) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(c.LibDirRelPaths))
	for _, rel := range c.LibDirRelPaths {
		pattern := filepath.Join(home, expandPlaceholders(rel, user, home))
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			m, err := boundedGlob(pattern)
			if err != nil {
				continue
			}
			matches = m
		}
		for _, p := range matches {
			if seen[p] || !confSafeMatch(p) || !homeMatchConfined(home, pattern, p) {
				continue
			}
			info, err := os.Lstat(p)
			if err != nil || !info.IsDir() {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// ExpandMaintainer is Maintainer for user as an absolute path, "" when the entry has none.
func (c *CandidateDir) ExpandMaintainer(user, home string) string {
	script := maintainerHooks[c.Maintainer]
	if script == "" {
		return ""
	}
	return filepath.Join(home, expandPlaceholders(script, user, home))
}

// ExpandLibDirWriters expands %USER%/%HOME% in LibDirWriters, matches globs, and keeps only
// existing REGULAR files, sorted and de-duplicated. Globbing a whole helper directory is the
// intended use (tool dirs gain binaries each update), so directories, dangling symlinks and "#!"
// scripts (they run as their interpreter) are dropped rather than written as writers that can
// never match.
func (c *CandidateDir) ExpandLibDirWriters(user, home string) []string {
	if len(c.LibDirWriters) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(c.LibDirWriters))
	for _, bin := range c.LibDirWriters {
		pattern := expandPlaceholders(bin, user, home)
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			m, err := boundedGlob(pattern)
			if err != nil {
				continue // malformed pattern: skip the whole entry
			}
			matches = m
		}
		for _, p := range matches {
			if seen[p] || !confSafeMatch(p) || !homeMatchConfined(home, pattern, p) {
				continue
			}
			// Stat, not Lstat: a symlinked helper resolves like any whitelisted binary (the daemon
			// records the target's inode).
			info, err := os.Stat(p)
			if err != nil || !info.Mode().IsRegular() || ebpf.IsScript(p) {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// LibraryBlockFor builds this entry's `[libraries "<name> (<user>)"]` block for one user. The user
// is in the name because library trees are per-user (own runtime, own writers) and the installer
// finds the block by name on refresh.
func (c *CandidateDir) LibraryBlockFor(user, home string) LibraryBlock {
	name := c.Name
	if user != "" {
		name += " (" + user + ")"
	}
	b := LibraryBlock{Name: name, Libs: c.ExpandLibs(user, home), LibDirs: c.ExpandLibDirs(user, home)}
	if len(b.LibDirs) > 0 {
		b.LibWriters = c.ExpandLibDirWriters(user, home) // a writer of no lib_dir grants nothing
	}
	return b
}

// homeMatchConfined reports whether match, expanded from a catalog pattern under home, stays below
// the roots the trust guard reserves names in (#3). Each name the pattern leaves to the filesystem
// — a wildcard, or a fixed component missing at the last reload (~/.local/bin) — is creatable by
// any same-user process, and a symlink there (bin -> /tmp/y) would get a planted binary trusted:
// so every symlinked directory below home must resolve inside its own parent, and a glob match
// inside the glob's fixed root. Patterns outside home need root to plant.
func homeMatchConfined(home, pattern, match string) bool {
	home = strings.TrimSuffix(home, "/")
	rel, ok := strings.CutPrefix(match, home+"/")
	if home == "" || !ok {
		return true
	}
	dir := home
	for c := range strings.SplitSeq(filepath.Dir(rel), "/") {
		if c == "." {
			break
		}
		next := filepath.Join(dir, c)
		if !symlinkStaysInParent(dir, next) {
			log.Warnf("catalog: skipping %s: %s is a symlink leaving %s — whitelist it by hand in a "+
				"non-catalog section if intended", match, next, dir)
			return false
		}
		dir = next
	}
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		return true
	}
	root, err := filepath.EvalSymlinks(filepath.Dir(pattern[:i]))
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(match)
	return err == nil && strings.HasPrefix(resolved, strings.TrimSuffix(root, "/")+"/")
}

// confSafeMatch drops a glob match daemon.conf can't hold (see ConfSafePath).
func confSafeMatch(match string) bool {
	if ConfSafePath(match) {
		return true
	}
	log.Warnf("catalog: skipping %q: a quote or control character in its name cannot be written to daemon.conf", match)
	return false
}

func symlinkStaysInParent(parent, path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return true
	}
	p, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return false
	}
	t, err := filepath.EvalSymlinks(path)
	return err == nil && strings.HasPrefix(t, strings.TrimSuffix(p, "/")+"/")
}

func expandPlaceholders(s, user, home string) string {
	s = strings.ReplaceAll(s, "%USER%", user)
	return strings.ReplaceAll(s, "%HOME%", home)
}

// Candidate is a discovered, existing path belonging to a specific user.
type Candidate struct {
	User  User
	Entry CandidateDir
	Path  string
	// Port is a Ports entry's port (Path is then its anchor).
	Port uint16
}

// Label names the candidate in a picker: its path, tcp/<port> or secret <name>.
func (c *Candidate) Label() string {
	if c.Port != 0 {
		return fmt.Sprintf("tcp/%d", c.Port)
	}
	if c.Entry.IsSecret() {
		return "secret " + c.Entry.Secret
	}
	return c.Path
}

// Discover probes the catalog for a user, returning existing per-user paths (AbsPaths skipped: see
// DiscoverSystem/DiscoverForUsers). An entry with several RelPaths yields one Candidate per
// existing location.
func (cat *Catalog) Discover(user User) []Candidate {
	home := user.Home
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if entry.IsSystem() {
			continue
		}
		for _, path := range entry.PathsFor(home, user.Name) {
			if _, err := os.Lstat(path); err != nil {
				continue
			}
			if err := entry.vetConfigInputs(path); err != nil {
				log.Warnf("not guarding %s: %v", path, err)
				continue
			}
			out = append(out, Candidate{User: user, Entry: *entry, Path: path})
		}
	}
	return out
}

// AgentSocketsIn returns the AgentSocket paths in a section rooted at root: a RuntimeDir entry's in a
// user's runtime directory, a RelPaths entry's at any home.
func (cat *Catalog) AgentSocketsIn(root string) []string {
	var out []string
	for i := range cat.entries {
		e := &cat.entries[i]
		if e.AgentSocket == "" {
			continue
		}
		_, runtime := daemonconfig.RuntimeDirFor(root)
		match := e.RuntimeDir != "" && runtime && filepath.Base(root) == e.RuntimeDir
		for _, rel := range e.RelPaths {
			match = match || strings.HasSuffix(root, "/"+rel)
		}
		if match {
			out = append(out, filepath.Join(root, e.AgentSocket))
		}
	}
	return out
}

// gcrSSHAgents are gcr-ssh-agent's paths (Arch, Debian/Fedora).
var gcrSSHAgents = []string{"/usr/lib/gcr-ssh-agent", "/usr/libexec/gcr-ssh-agent"}

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// DiscoverRuntime proposes each RuntimeDir entry for every user whose home holds its RuntimeIf.
// Kept out of Discover: those directories exist only while the user is logged in and are never
// encrypted, so no fscrypt scan may address them.
func (cat *Catalog) DiscoverRuntime(users []User) []Candidate {
	var out []Candidate
	for _, u := range users {
		for i := range cat.entries {
			entry := &cat.entries[i]
			if !entry.IsRuntime() {
				continue
			}
			if len(entry.RuntimeServers) > 0 && !slices.ContainsFunc(entry.RuntimeServers, isRegularFile) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(u.Home, entry.RuntimeIf)); err == nil {
				out = append(out, Candidate{User: u, Entry: *entry, Path: entry.RuntimePath(u)})
			}
		}
	}
	return out
}

// DiscoverPorts proposes each Ports entry's ports for every user with one of its binaries (a %HOME%
// line expands per user). Candidates of one port become one section (install's
// sectionsFromCandidates merges their whitelists).
func (cat *Catalog) DiscoverPorts(users []User) []Candidate {
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if len(entry.Ports) == 0 {
			continue
		}
		for _, u := range users {
			c := Candidate{User: u, Entry: *entry}
			if len(c.existingWhitelist()) == 0 {
				continue
			}
			for _, p := range entry.Ports {
				c.Path, c.Port = daemonconfig.PortAnchor(p), p
				out = append(out, c)
			}
		}
	}
	return out
}

// SecretProvider is the Secret Service provider the catalog's secret scopes are written for.
const SecretProvider = "/usr/bin/gnome-keyring-daemon" //nolint:gosec // a path, not a credential

// secretRoleCandidates are gnome-keyring's prompter (gcr 3) and Seahorse, the keyring manager.
var (
	secretPrompters = []string{"/usr/libexec/gcr-prompter", "/usr/lib/gcr-prompter"}
	secretManagers  = []string{"/usr/bin/seahorse"}
)

// DiscoverSecrets proposes each Secret entry for every user with one of its binaries, when
// gnome-keyring is installed. Candidates of one scope become one section.
func (cat *Catalog) DiscoverSecrets(users []User) []Candidate {
	if _, err := os.Stat(SecretProvider); err != nil {
		return nil
	}
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if !entry.IsSecret() {
			continue
		}
		for _, u := range users {
			c := Candidate{User: u, Entry: *entry, Path: daemonconfig.SecretAnchor(entry.Secret)}
			if len(c.existingWhitelist()) > 0 {
				out = append(out, c)
			}
		}
	}
	return out
}

// SecretServiceBlock renders the [secret_service] block for the catalog's provider: its prompter
// and manager lines name only binaries installed here.
func SecretServiceBlock() string {
	var b strings.Builder
	b.WriteString("\n# The Secret Service gate: gnome-keyring reaches the session bus only through the\n")
	b.WriteString("# daemon, which judges every call touching a [secret] scope's items.\n")
	b.WriteString("[secret_service]\n\n")
	fmt.Fprintf(&b, "provider %s\n", SecretProvider)
	for _, role := range []struct {
		kw    string
		paths []string
	}{{"prompter", secretPrompters}, {"manager", secretManagers}} {
		for _, p := range role.paths {
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(&b, "%s %s\n", role.kw, p)
			}
		}
	}
	return b.String()
}

// DiscoverSystem probes the system-level (AbsPaths) entries, user-independent.
func (cat *Catalog) DiscoverSystem() []Candidate {
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if !entry.IsSystem() {
			continue
		}
		for _, path := range entry.PathsFor("", "") {
			if _, err := os.Lstat(path); err == nil {
				out = append(out, Candidate{User: User{}, Entry: *entry, Path: path})
			}
		}
	}
	return out
}

// DiscoverForUsers probes every selected user's paths plus system-level entries, deduplicated by
// path.
func (cat *Catalog) DiscoverForUsers(users []User) []Candidate {
	var out []Candidate
	seen := make(map[string]bool)
	system := cat.DiscoverSystem()
	for i := range system {
		c := &system[i]
		seen[c.Path] = true
		out = append(out, *c)
	}
	for _, u := range users {
		found := cat.Discover(u)
		for i := range found {
			c := &found[i]
			if seen[c.Path] {
				continue
			}
			seen[c.Path] = true
			out = append(out, *c)
		}
	}
	return out
}

// FilterExistingWhitelist is existingWhitelist without "#!" scripts: one runs as its interpreter, so
// its line never matches. Checked per host (a launcher is a script on one distro, an ELF on another).
// Sorted by path (SortWhitelist): the installer, `catalog diff` and both refreshes write one order.
func (c *Candidate) FilterExistingWhitelist() []BinaryRule {
	return SortWhitelist(slices.DeleteFunc(c.existingWhitelist(), func(r BinaryRule) bool {
		return ebpf.IsScript(r.Path)
	}))
}

// SortWhitelist sorts rules by path, in place: every writer of a catalog section uses this order,
// else each rewrites the other's (a refresh proposing a pure reorder).
func SortWhitelist(rules []BinaryRule) []BinaryRule {
	slices.SortStableFunc(rules, func(a, b BinaryRule) int { return strings.Compare(a.Path, b.Path) })
	return rules
}

// ScopedRule is one `scoped_binary` line: the rule whitelisted on the Watch path alone.
type ScopedRule struct {
	Watch string
	BinaryRule
}

// FilterExistingScoped expands the entry's ScopedWhitelist as FilterExistingWhitelist does, for the
// watch paths among watchPaths only, or with none the directories inside c.Path: a scope its
// section doesn't declare would not parse.
func (c *Candidate) FilterExistingScoped(watchPaths []string) []ScopedRule {
	rels := make([]string, 0, len(c.Entry.ScopedWhitelist))
	for rel := range c.Entry.ScopedWhitelist {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	var out []ScopedRule
	for _, rel := range rels {
		watch := filepath.Join(c.User.Home, expandPlaceholders(rel, c.User.Name, c.User.Home))
		if !scopeFits(watch, c.Path, watchPaths) || len(watchPaths) == 0 && !scopeDir(watch) {
			continue
		}
		one := Candidate{User: c.User, Entry: CandidateDir{Name: c.Entry.Name, Whitelist: c.Entry.ScopedWhitelist[rel]}}
		for _, r := range one.FilterExistingWhitelist() {
			out = append(out, ScopedRule{Watch: watch, BinaryRule: r})
		}
	}
	return out
}

// existingWhitelist drops missing entries and expands globs (*, ?, [) to existing matches,
// re-evaluated every install so relocated apps are found; matches inherit the pattern's events.
// Discovery keys on it, so an app installed only as a script is still proposed.
func (c *Candidate) existingWhitelist() []BinaryRule {
	var out []BinaryRule
	for _, rule := range c.Entry.ExpandWhitelist(c.User.Name, c.User.Home) {
		if strings.ContainsAny(rule.Path, "*?[") {
			matches, err := boundedGlob(rule.Path)
			if err != nil {
				continue // malformed pattern: skip the whole entry
			}
			for _, m := range matches {
				if _, err := os.Stat(m); err == nil && confSafeMatch(m) && homeMatchConfined(c.User.Home, rule.Path, m) {
					out = append(out, BinaryRule{Path: m, Events: rule.Events})
				}
			}
			continue
		}
		if _, err := os.Stat(rule.Path); err == nil && homeMatchConfined(c.User.Home, rule.Path, rule.Path) {
			out = append(out, rule)
		}
	}
	// A multicall the daemon can't key per applet would be dropped at load: never write it.
	return slices.DeleteFunc(out, func(r BinaryRule) bool {
		err := guard.MulticallRefusal(r.Path)
		if err != nil {
			log.Warnf("%s: whitelist entry skipped — %v", c.Entry.Name, err)
		}
		return err != nil
	})
}
