# CLAUDE.md

## What this is

A single Go binary (`app-listener`) that monitors or **denies** filesystem and network
operations with eBPF, to protect credential directories (SSH keys, GPG, browser
profiles, AI-agent tokens) from info-stealers and supply-chain attacks. Runs as root
on Linux only; `linux/amd64` and `linux/arm64` are released (amd64 assets keep the unsuffixed
names older `update` binaries fetch; arm64's carry `-arm64`). A "vibe-coding experiment, not for
production".

`README.md` is the short user-facing tour; `docs/` (index `docs/README.md`) is the reference for
every subcommand, flag and config option. Consult it before changing CLI surface, and update the
matching `docs/*.md` page (and the tree in `docs/README.md`) with any flag or behavior change.
Docs prose avoids em/en dashes.

**CLI shape.** A cobra subcommand tree (`docs/README.md#command-tree`): options that only work
together get their own subcommand (`edit-protected forward`, `install catalog refresh`), never a
mode flag on the parent. A removed flag goes into `cmd/root.go`'s `movedFlags` (the error names
its replacement). **Never rename or drop a spelling that a binary of another version runs**: the
`daemon --check/--verifier-only/--lockdown/--genkey`, `daemon-unit`, `edit-protected
--backend`, `install --mark-complete`, and `app-listener-gui --gui` (installed units' ExecStopPost,
`install.sh`/`check-compatibility.sh` against a release, older `update`s, the installer against the
installed binary). They stay listed in `--help` as aliases, never hidden. Call sites that may hit
another version keep those spellings, and the shipped daemon unit stays byte-identical (any
change prompts a unit diff on every `update`).

**TUI and GUI parity.** Every interactive feature exists twice: the terminal UI (`internal/tui`,
`internal/codeedit`, the `internal/install` wizard, `cmd/functions/*`) and the fyne window
(`internal/gui`, which drives the same commands through `edit-protected --backend`). A fix or
feature on one side means checking the other and making the same change where it applies; put
shared logic in a non-gui package both import (`internal/vaultfs`, `internal/editbackend`,
`internal/usersession`), and update both docs pages (`docs/<mode>.md` and `docs/gui.md`). Where
the other side needs nothing (a fyne widget already behaves), say so in the PR.

## Security is the product — do not regress it

This is a **security enforcement module**. `guard` and `daemon` mode are the parts users
trust to *deny* access to secrets; a bug there is a vulnerability, not a defect. Treat
every change to enforcement paths as security-sensitive:

- **Fail closed.** On any error — a hook that won't attach, an unreadable inode map, a
  malformed config, a race during unlock — the correct outcome is "deny / refuse to
  start", never "continue unprotected". Preserve existing fail-closed checks
  (`CheckBPFLSM`, the attach-before-unlock ordering, deferred-binary resolution,
  `/sys/fs/bpf` link pinning, `internal/protected` daemon-alive gates, the trust guard
  attaching before any unlock with the daemon refusing to start — exit 78 — if it can't).
- **No TOCTOU windows.** The daemon's invariant is that a resource is never readable
  without a live guard attached. Keep the `attach → claim → unlock → populate → resolve →
  re-sync` order (claim: `ClaimLockedTree`, every locked file's row and a mark on
  each file missing since the stop, `vaultfiles.go`, else no unlock); never move an unlock earlier
  or a detach earlier. A guard is on an inode, a vault is named by a path: unlock through `UnlockHeld` +
  `Guard.HoldsRoot`, never unseal onto an inode someone may have mapped before the guard (a page fault runs no hook:
  `fscrypt/vaultcopy.go`), and never write a file vault's plaintext in a lock (`daemon lockdown` has no guard on).
- **A new daemon binary under a killed one's pins** (`admitUnderLeftGuards`, `guard.LeftGuards`) is admitted only
  once `guard_owner`, which the kernel empties when the owner is gone, or an openable ledger proves that no daemon
  runs; never on a pid file.
- **Identity stays inode-based.** Any new policy check must key on `dev:ino` of the
  executable, never on path, name, comm, argv, or a caller-supplied string — those are
  all attacker-controlled.
- **New syscall / kernel path = new bypass surface.** When you add or change an LSM hook
  or a guarded operation, add a matching `integrationtests/exploits/*.c` case that proves
  the operation is denied, and run `make test-integration` locally. A new guard hook also needs its
  record probe (`Monitor.AttachRecordProbes`) and a `recordops.c` op, or `config record` proposes masks
  the guard denies: `TestGuardHookCoverage` fails until then, `TestRecord_GuardParity` proves it.
- **Every new dependency is a supply-chain risk: vet it for malware before adding it.** This covers
  Go modules (direct, or promoted from indirect), `go install`ed tools, Docker base images, GitHub
  Actions, apt/pip/npm packages in scripts. Prefer the stdlib or an existing dep. Before
  `go get`: check the module path is the canonical repo (typosquats), the maintainer and recent
  ownership/release history, OSV/GitHub advisories and malware reports; read the pinned version's
  source for `init()`, cgo, `os/exec`, network, file writes outside its purpose, and obfuscated or
  embedded blobs. Pin exact versions (Actions by commit SHA); `go.sum` must come from sum.golang.org.
  Record the check (what, version, findings) in the PR. A dep that fails or can't be checked is
  not added.
- **Watch the well-known bypass classes** already defended against (see `memory/*` and the
  exploit corpus): io_uring, `open_by_handle_at`, `copy_file_range`/`splice`/`sendfile`,
  `process_vm_readv`, raw block-device reads, btrfs copy ioctls (snapshot / `SEND` /
  `TREE_SEARCH`, gated superblock-wide), bind-mount / rename-over-watchroot,
  `SCM_RIGHTS` fd passing, `ptrace`, core dumps (`cred_prepare`), stat/metadata leaks. Don't
  reintroduce a gap a past commit closed.
- **The live-edit grant is a real escalation path — keep it narrow.** `edit-protected`
  live mode (`cmd/functions/editprotected` + `cmd/functions/daemon/control.go`)
  authenticates over a `0600` root-only unix socket that *also* checks `SO_PEERCRED`
  uid 0 **and** that the peer's exe inode is the daemon's own binary. The protocol is
  two-phase — `AUTH` (password) must succeed **before** the daemon discloses any
  watch path, then `SELECT <resource>` or `FORWARD` activates the grant — so an
  unauthenticated caller learns nothing about the protected directories. `SELECT`
  transiently widens **only** that one resource's `GUARD_ALLOW_ROOT` self event-mask.
  `FORWARD` (`edit-protected forward -w/-b [-e]`, `internal/guard/tempgrant.go`) is the
  one path that writes **whitelist rows** for other binaries: `-w` only where the resource
  has no row (never over a tamper-demoted `GUARD_BLOCK`, never the self key or an
  inspector), `-b` only over an existing `GUARD_ALLOW`. The daemon resolves every path
  itself (`OpenConfined`) and holds the inode open for the session, and the use case
  revokes the whole grant when a granted binary's content changes in place. Revoke is
  compare-and-swap: it restores a row only while it still holds what the grant wrote and the
  permanent whitelist hasn't claimed (or the tamper detector demoted) the key. `-w` rows are
  journaled to `/etc/app-listener/temp-grants.json` **before** the write, so
  `daemon lockdown` / the next start strip them from a SIGKILLed daemon's pinned maps
  (strip-only: a forged journal can deny, never admit). Both kinds: one session at a time,
  revoked on disconnect / SIGHUP / an idle timeout (`TIMEOUT`, default 30m, daemon-capped at
  24h) that only client `PING`s and, for `FORWARD`, the granted binaries' own events reset.
  `FORWARD` streams those events (`EVENT` lines, via `Guard.SetEventTap`, matched by
  `/proc/<pid>/exe` inode for display only — never a policy input). `CONFIG`
  (`edit-protected config`, `configedit.go`) is the other post-AUTH path: the daemon writes
  daemon.conf only while it still holds what it sent (compare-and-swap), reloads, and puts
  the old bytes back if the reload fails; refused while a grant session is active.
  `edit-protected config record` (`internal/recorder`, `record*.go`) rides CONFIG: a monitor learns
  accessors by kernel-reported exe `dev:ino`, classify re-verifies each by inode, then apply runs
  encrypt (ends locked) → ledger pin (`RecordIfAbsent`, never over a verdict) → CAS PUT, rolling
  back both on failure. Target paths are validated only after AUTH. `PASSWORD`
  is the third post-AUTH path: the daemon validates and stores the new password itself. The
  password is mandatory at install and can only be changed (never removed), proving the current
  one: over the socket while the daemon runs, else `CheckPassword`. Its PBKDF2 hash lives in the
  `edit_auth` table of `/etc/app-listener/binaries.db`, which the daemon seals (with its
  journal) like `fscrypt.key`; a legacy `edit-auth.hash` is imported only into an empty table.
  Every verifier draws on the persistent guess budget in that DB (`binledger.BeginAuthAttempt`).
  Don't loosen any of: the peer-exe check, AUTH-before-disclosure, the single-session lock,
  the auth lockout and the persistent budget, current-password proof on change, the first-time
  `edit-protected password` refusal while a daemon runs, the mask being restored in
  `RevokeSelfEditAccess`, or the journal-before-write and CAS-restore rules above.
- **The GUI drives edit-protected through `edit-protected --backend`** (`cmd/functions/editprotected/
  backend.go`, client `internal/editbackend`): the window runs the installed headless binary
  (root-placed, same inode as the running daemon, re-checked on the started pid, allowlisted env,
  Pdeathsig) and only renders. Keep: per-op state gating (nothing that opens a caller-named path
  before AUTH: this binary has a root READ baseline on guarded trees), password only over the pipe
  (never argv/env, no line breaks), file ops only through `internal/vaultfs` (shared with the TUI),
  EOF = end (revoke / re-lock). The GUI process never opens a protected path or the control socket
  and never gets a guard row; it refuses to `forward -w` its own exe. The Trust page uses it for
  `trust` (`backendtrust.go`, core `internal/bintrust`): `trust_list`/`trust_confirm` run pre-AUTH
  because they open only ledger-named lines; `trust_inspect`/`trust_add` take caller-named paths, so
  only after AUTH or with the daemon stopped, and record only inspected lines whose hash still matches.
  The Update page's catalog card uses `catalog_*` ops (`backend_catalog.go`), pre-AUTH like `update catalog`
  itself: they take no path, and `catalog_use` only the version this session offered.
  The Forensics page relays an allowlist of frames after AUTH (`backend_forensics.go`: never a dataset
  write). A review or training is `forensics_job`: a second connection with the password the session
  proved, beside the request loop, dropped (the daemon then stops the work) on cancel and on EOF.
- **A kept forensics password lives in one process only** (`forensics console`, `analyze`, the window's
  backend) and goes with it after `view.IdleLimit`: pings never count as use, a running job does. Never
  a ticket or a daemon-side session another process could pick up; each console command does its own AUTH.
- **The daemon self-protects.** It guards its own `/etc/app-listener` config + fscrypt
  key + `binaries.db` (password hash) (`selfguards.go`) and drops to `guard.ModeReadOnly` where appropriate — keep those
  guarantees intact.
- Run `/security-review` on diffs that touch `internal/guard`, `internal/networkguard`,
  `internal/usecase/daemon.go`, `internal/fscrypt`, `internal/protected`, or any
  `*.bpf.c`. Its scope excludes `graphify-out/` (generated, `-diff`): never review, report on or
  read its diff. Use `graphify query/path/explain` to find callers, then confirm each in source.

## Build

`CGO_ENABLED=1` is mandatory everywhere — the daemon links `google/fscrypt`, which
needs cgo (`mlock`). A `CGO_ENABLED=0` build no longer compiles.

| Command | Use |
|---|---|
| `make build` | Full pipeline in a **rootful Docker** container: dumps `vmlinux.h` from the host BTF, regenerates BPF bindings, builds to `build/linux/app-listener`. Nothing but Docker needed on the host. |
| `make build-host` | Same pipeline on the host — needs a **recent** `clang`/LLVM (`docker/builder.Dockerfile` pins clang 22; clang 14 emits a `guard_path_rename` that overflows the BPF verifier's 1M-insn budget on modern kernels — issue #45), `bpftool`, Go 1.27.0+, GCC. |
| `make build-linux` | Go compile only (assumes generated files exist). `GUI=1` adds `-tags gui`: the `app-listener-gui` build, which only opens the fyne window (~20 MiB larger, X11/OpenGL deps). Off by default: the default build is the headless CLI the daemon runs. |
| `make generate` | Regenerate BPF bindings (`bpf2go`). Needs `bpftool` + readable `/sys/kernel/btf/vmlinux`. `ARCH` (amd64/arm64) defaults to the host's and must equal it: vmlinux.h and `__TARGET_ARCH_*` (PT_REGS layout) are the host's, so the eBPF never cross-builds. |
| `make vuln` | govulncheck (pinned `GOVULNCHECK_VERSION`) over the module; `GUI=1` scans the `-tags gui` build. Needs generated bindings. |
| `make check-compatibility` | Static host check (kernel version, `.config`, BTF, BPF-LSM activation, fscrypt prereqs). Run before building/running on a new host. `--binary <path>` (as root) also loads that binary's guard eBPF into the running verifier (`daemon check`), catching a prebuilt/kernel mismatch; `scripts/install.sh` runs this against the downloaded release before installing anything. |

BPF C sources live in `internal/<mode>/bpf/*.bpf.c`. `make generate` compiles each with
clang and, via `bpf2go`, emits `internal/<mode>/<name>_bpf.go` plus
`internal/<mode>/embeds/<name>_bpf.o`, which is `//go:embed`ed into the binary. These
generated files and `internal/bpf/vmlinux.h` are gitignored — regenerate, don't edit.

`internal/constants.Version` is overwritten at release time via `-ldflags -X`; leave the
`dev` default in the source.

## The verifier complexity budget — read before touching any `*.bpf.c`

`BPF program is too large. Processed 1000001 insn` (reported as `E2BIG`, "argument list
too long") is the single most common way a BPF change fails here. It is **not** memory
and **not** program size. `BPF_COMPLEXITY_LIMIT_INSNS` (1,000,000, `kernel/bpf/verifier.c`)
caps how many instruction-steps the *verifier* walks while proving the program safe.

**Why a 2k-instruction program costs ~1M steps.** The verifier symbolically executes
*every path*, tracking each register's state. Every `if`, and every
`bpf_map_lookup_elem` (returns NULL-or-valid = a branch), multiplies the paths after it;
a fixed-bound `for` is unrolled, and each copy branches again. The guard hooks walk
dentry chains with a map lookup per step, and `path_rename`/`path_link` run those walks
several times, so they are always the first to blow.

**Why unrelated-looking edits break it.** The verifier prunes: reaching an instruction
in a state it already proved safe from stops re-exploration. Pruning is heuristic and
brittle — make two states differ in any tracked detail and a whole subtree is re-walked.
Two calls with *identical* arguments prune; threading a differing argument through them
does not. Same reason clang 14 and clang 22 disagree on the same source (issue #45):
different instruction order, different pruning.

**The dominant cost is `__always_inline` on a big helper, not loop bounds.** A helper
marked `__always_inline` is re-explored at every call site. `check_and_emit_ex` (the
decision + ringbuf emit) was inlined at 43 sites, five inside `path_rename` alone;
making it one shared body took `path_rename` from 959,231 to 704,352 processed insns
(96% -> 70% of budget) and cut `path_link` and `path_symlink` by ~68%. By contrast,
shrinking the ancestor-walk bound from 16 to 4 changed `path_link` by ~1% and nothing
else at all. **Look at inlined helper expansions before touching traversal bounds** —
bounds cost real coverage and, here, bought nothing.

**A tracked scalar that differs per path is the other big one.** `fill_path`'s write offset, kept in a
local, forked every step of its walk; kept in its scratch map (the verifier forgets a map value) it took
`path_rename` from 590k to 100k and made 6.1 load.

**Measure, never guess.** Neither object size nor intuition predicts verifier cost (a
22%-smaller object still blew the budget). `tools/bpfstats` loads each program
separately, prints the real `processed N insns`, diffs two objects per program, and
dumps the full verifier log for rejects:

```sh
go build -o build/bpfstats ./tools/bpfstats/
sudo ./build/bpfstats new.o base.o      # keep a pre-change .o; make build overwrites it
```

Read the FULL log, not the one-line tail: the tail is usually the verifier's stats
line (`stack depth ...`), not the rejection. `%+v` on a `*ebpf.VerifierError` prints
everything; `%v` truncates.

When the log doesn't say *which* part is expensive (low `total_states` with
`processed 1000001` = one long re-walk, not a state explosion), **bisect by ablation**:
build one `.o` per candidate piece removed, keep them outside `build/` (`make generate-guard`
wipes `build/generated`), and measure them in one sweep. The first that loads names the cost.
One trap: deleting a call whose results feed a later branch lets clang store-forward through
the scratch map and fold that branch away, silently deleting more than intended — an ablation
that gets *much* cheaper than its neighbours is usually that, not a finding.

**Making a helper out-of-line**
- `static __noinline` turns it into a BPF-to-BPF call: one body, explored per call site
  but with far less duplication. It is the biggest single lever here.
- BPF passes at most **5 arguments in registers** — a helper with more fails to compile
  (`stack arguments are not supported`). Pack them in a `struct` and pass a pointer, with
  an `__always_inline` filler so call sites keep their argument list (see `emit_with`).
- Give each hook **one** args struct and reuse it. A compound literal per call site adds
  its size to the caller's frame every time: five sites took `path_rename` to 336 bytes
  and blew the limit.
- Stack is capped at **512 bytes across the whole call chain**, not per function
  (`stack depth 336+168+96` = 600 = rejected). Frames of callees add up.
- It is not free: out-of-lining the ancestor walk cut `path_link` by 55k while adding
  209k to `path_unlink`. Measure both ways.
- **Two calls to it back-to-back on one path cost far more than two in sibling branches.**
  The second is re-explored from every state the first one forked. `path_symlink` ran three
  `check_and_emit` sites at 105k; adding a fourth *after* one of them on the same path went
  over 1M. Branches are cheap, sequences are not — emit one decision per path.

**Changing a map's key or value type: grep every access.** The verifier checks that a
`bpf_map_lookup/update_elem` argument points at initialized stack of *at least* the map's
key/value size — not that it *is* that type. A 16-byte `struct inode_key` passed to a map
keyed by a 24-byte struct, or a `__u8` written into a `__u32`-valued map, loads fine
whenever the neighbouring stack happens to be initialized, then silently reads garbage:
lookups never match, stored values are random. Both happened here and both passed
`daemon check`. Userspace has the same trap — `cilium/ebpf` iteration with a wrong
value type fails at the first row. After changing a layout, `grep -n '(&<map>,'` every
site and check each argument's declared type.

**`path_rename` is at the stack limit, not the insn one.** Its chain (hook frame, `check_and_emit_args`, that
body's deepest callee) is 496 of 512 bytes, and compilers differ by 8-16 bytes per frame: anything it needs
after the decision goes in `rename_allowed`, and nothing below `check_and_emit_args` may grow a buffer.

**Other levers**
- Don't carry extra live state through a bounded walk; decide it once after the loop.
- Shrinking a map's value type helps: it is copied at every walk step.
- `bpf_loop()` replaces an unrolled loop's per-iteration cost with one callback body — but
  it does **not** verify that body once: since kernel 6.7 the verifier re-simulates the
  callback until its state converges. Precisely tracked stack scalars in the callback's
  context may never converge; keep carried state in a per-CPU map and re-look it up inside
  the callback (see `symlink_scan_step`).
  A `bpf_loop` that won't verify is usually *not* why a program is over budget — measure
  before assuming it is, which here was wrong twice.
- **The kernel floor is 6.1** (5.17 and 5.19 reject `inode_rename`), and CI's oldest runner is 6.17: older
  verifiers know less, so load a BPF change on a 6.1, 6.8 and 6.12 kernel too (a VM: `bpfstats` as root).
  Return a verdict through `deny_if` (`verdict.h`): clang folds `x ? -EPERM : 0` to `-(x)`, unbounded
  before 6.17. They also round each stack frame up to 32 bytes, and miss a mask clang dropped as redundant.
- `daemon check` is the gate: it loads every guard program into this kernel's verifier.
  Rootless Docker **cannot** load BPF at all (capabilities do not cross the user
  namespace), so verifier work needs host root or rootful Docker.

## Test

- `make test` → `CGO_ENABLED=1 go test $(go list ./... | grep -v /integrationtests) --count=1 -p 4`
  (`TEST_PARALLEL`). Packages run side by side, in CI too: a test uses no fixed port or path, no other
  host-wide state, and no deadline a busy runner could miss. Timer waits go in `testing/synctest` (fake
  time) where they can. After changing a test with goroutines, run its package with `-race`.
- Single unit test: `CGO_ENABLED=1 go test ./internal/guard/ -run TestName -count=1`.
- **Unit tests must not need root.** A test that needs root (BPF, fscrypt, chown to another uid) is
  an integration test, never a unit test that skips unless run with `sudo go test`. When it must
  call package internals, put it in an env-gated harness suite in that package
  (`internal/fscrypt/harness_test.go`, `internal/tui/harness_test.go`; `internal/guard`'s
  `TestGuardUnitTest` is the older uid-gated form), compile it in `integrationtests/main_test.go`
  (`go test -tags ci -c`, static), and add an `IntegrationSuite` wrapper that runs one subtest.
- `make test-integration` → builds the C exploit corpus (`make -C integrationtests/exploits`),
  then `go test ./integrationtests/ -v --count=1 -timeout 240m`. Below kernel 7.2.10 the
  suite can panic the host (CVE-2026-98799, `docs/development.md#tests`): check `uname -r`, and run only
  single tests there. Needs **rootful Docker**;
  spins privileged testcontainers (`CAP_BPF`, `SYS_ADMIN`, host `/sys/kernel/btf` bind-mounted,
  `APPLISTENER_ASSUME_BPF_LSM=1` set inside because containers have no securityfs). Auto-skips
  when `docker` is not on PATH. It sets `APPLISTENER_BROWSER_TESTS=1` (`TestDaemon_RealBrowserProfiles`
  downloads Firefox and Chrome, ~300 MB); plain `go test` skips it. apt caches
  (`build/test/_apt-cache/<image>`) and browser downloads (`build/test/cache`, 7 days) persist.
- Single integration test: `go test ./integrationtests/ -v -run 'TestIntegrationSuite/TestGuardWhitelist' -count=1`.
- The integration suite compiles the binary under test statically with `-tags ci,osusergo,netgo`
  (`main_test.go`), and runs it against `ubuntu:latest` containers whose glibc is older than a
  typical host. `runner_test.go` runs the tests in parallel, each on its own `IntegrationSuite`: keep a
  test's state there, never in a package variable. One that acts on or measures the whole host goes in
  `exclusiveTests`; use `s.aptInstall` and `s.loopAttach`, never `losetup -f`/`-D`. Containers are
  pooled (`pool_test.go`): tests sharing a fixture are subtests of one, not a container each.
- A changed or new catalog entry needs its record in `integrationtests/testdata/catalog_expected.json`
  (`APPLISTENER_CATALOG_ACCEPT=<id>`, `docs/development.md#tests`): the `TestCatalog_*` tests fail on a
  change and only log an entry without one.

## Lint

`make lint` → golangci-lint v2.15.0 (`make install-linter`, config `.golangci.yaml`) on the default
and the `gui` build, then `tools/codecheck` (own module, keeps x/tools out of go.mod): x/tools
`deadcode` (`DEADCODE_VERSION`) intersected over tag sets `"" gui ci gui,e2e` with `-test`, plus
zero-use package symbols, identical bodies, pure forwarding wrappers, `if err := f(); … return nil`.
A deliberate hit goes in `tools/codecheck/allow.txt` with its reason; a stale entry fails too.
`run.tests: false` — test files are not linted. Notable limits: `funlen` 100 lines,
`gocyclo` 15, `gocognit` 20, `gosec` on, `dupl` on. golangci-lint typechecks the whole
module including the fyne GUI, so CI installs `libgl1-mesa-dev xorg-dev libwayland-dev
libxkbcommon-dev` — a bare box will report GUI typecheck failures that aren't your change.

CI (`.github/workflows/ci.yml`) runs `make lint` and `make test` on non-draft PRs only, on the eBPF
bindings its `bindings` job builds once (keep their `!cancelled()`: a skipped required check passes);
`vuln.yml` runs `make vuln` (default + GUI build) on non-draft PRs and weekly on main.
`verifier.yml` loads the PR's and the base's guard objects into the verifier of three runners
(`ubuntu-24.04`: 6.17, `ubuntu-26.04`: 7.0, `ubuntu-26.04-arm`: arm64) with `bpfstats` and
`daemon check --verifier-only`, and fails on any rejection; its summary has the per-program
cost deltas. Those are those kernels' verdicts only — still run bpfstats locally. Every job pins
an explicit runner label, never `ubuntu-latest`.
Integration tests are **not** in CI — run them locally when touching BPF or enforcement.

## Architecture

### Layering (ports & adapters)

```
main.go → cmd/root.go (cobra)
  cmd/functions/<mode>/   CLI wiring + TUI/headless/serve plumbing per subcommand
    internal/usecase/     one orchestrator per mode; owns lifecycle & ordering
      internal/repository/ the ports: MonitorRepository, GuardRepository,
                           NetworkMonitorRepository, NetworkGuardRepository
        internal/monitor, internal/guard,
        internal/networkmonitor, internal/networkguard   the eBPF engines (adapters)
```

`internal/infrastructure` (imported as `ebpf`) is the shared kernel below all engines:
event structs (`FileEvent`, `NetEvent`), `EventType`/`NetEventType` enums + parsing,
`BinaryEntry`/`ComputeBinaryEntry` (binary identity), `Target` (watch-path model), and
the **BPF-LSM preflight** (`CheckBPFLSM`) that every enforcing mode runs before attach —
a hook that attaches on a kernel without `bpf` in the active LSM list silently denies
nothing, so the process refuses to start instead.

### eBPF attach model

- **kprobes** (`monitor`) — observe all I/O regardless of syscall path (io_uring, splice,
  sendfile, mmap) plus metadata ops. Read/write-class probes prefer an fexit twin (return value =
  `FileEvent.Bytes`), falling back to the kprobe without bytes; `WithLineage` adds opt-in
  `tp_btf` EXEC/FORK/EXIT records (forensics only, never in `guard.bpf.c`).
- **LSM hooks** (`guard`, `network guard`, `daemon`) — the only kernel mechanism that can
  **deny**. ~30 hooks; `file_open` + `file_permission`, the superseded-key set
  (`inode_unlink`, `inode_rename`, `bprm_committed_creds`, the `sched_process_fork`
  tracepoint), `task_alloc` + `task_free` (what a fork inherits), `sb_delete` (an unmounted filesystem's
  keys), the `sched_process_exec` tracepoint (`guard_exec_applet`: multicall applet
  identity), and `file_ioctl` + `file_ioctl_compat` (the btrfs copy-ioctl gate; without
  them a snapshot copies a guarded tree unguarded) are mandatory, the rest are best-effort
  (a missing hook logs a warning, enforcement continues). A stacked filesystem (overlayfs) reaches only the `inode_*`
  hooks, so every name change is judged by one `judge_*` body from its `path_*` hook and again from its `inode_*` one;
  an exchange runs `inode_rename` twice, in both directions, with no flag. A hook newer than the
  floor (`file_ioctl_compat`, the ACL and file-flag ones) goes in `newerHooks` (`guard_spec.go`): swapped for an
  inert program where the kernel's BTF lacks it (not by version — a backport counts). A replaced binary's
  old `dev:ino` key admits only processes exec'd before the replacement and never a reused
  inode number (`exe_supersede.h`, shared by the guard and trust objects).
- **The guard and trust programs are verified in parallel** (`loadCollection`): every map is created first and each program
  gets that one set; it returns with all programs or none and attaches nothing, and the serial load decides any failure. Keep
  it a drop-in for the serial call: no attach, unlock or row write may move into it, and no map there may name a program.
- **A tracing program (tp_btf, fexit, kprobe) can be skipped**: the kernel drops a run while the same program is
  active on that CPU, and since 7.0 tracepoints are preemptible, so overlapping execs do it (`recursion_misses`).
  An LSM program never is. A decision made in one needs an LSM hook to set the refusing state first
  (`SUSPECT_UNJUDGED`: `trust_bprm_committed` sets it, `trust_exec_launch` clears it; a fork's inheritance is
  `lsm/task_alloc`'s, `proc_state.h`).
- **Per-process state is keyed by `proc_key` (start time + tgid)**, never by pid alone, and changed only in the
  kernel by 64-bit compare-and-swap (32-bit is rejected at `-mcpu=v1`): userspace marks through a syscall program
  (`guard.MarkSuspect`), since its read-then-write would lose a mark set in between. An LSM program can be
  preempted by another on the same CPU: a decision never rests on shared per-CPU scratch (`symlink_scans`).
- **tracepoints / kretprobes, and fexit (else kprobe) on `inet[6]_sendmsg`** (`network monitor`) — TCP/UDP/DNS.

**Identity is the executable's inode, never its name or comm** — renaming or comm-spoofing
a binary cannot move it past policy. Guard whitelist/blacklist entries, the network guard,
and the daemon all key on `dev:ino`. One exception, still kernel-attested: a uutils
multicall's key carries its applet in dev bits 32-47 (`guard_exec_applet` tags an exec only
when the basenames of `bprm->filename` and `argv[0]` are the same applet of that build's
`--list`; anything else is `MC_TAG_NONE`). Userspace adds the tag only via `guard.ExeKey`
(`internal/guard/multicall.go`); supersede marks, trust rows and exec-time hooks keep the
real key (`GuardInodeKey.Real()`). BusyBox/toybox are refused. A blacklisted applet also needs
its `MC_TAG_NONE` row (`Unattested()`): uutils can still run it from `argv[0]`. The network
objects share `internal/bpf/mc_tag.h` (guard.bpf.c keeps its own copy: pinned verifier cost);
writers of daemon.conf refuse new non-applet and dynamic-loader lines up front (`guard.RefuseIdentityLines`).
Stamps are per process: a multicall process exec'd before a guard (re)started keys as NONE.

### The daemon (`internal/usecase/daemon.go`, `cmd/functions/daemon`)

Config-driven (`/etc/app-listener/daemon.conf`, parsed by `internal/daemonconfig`), it
runs the guard whitelist engine over many directories plus an fscrypt lifecycle. The
invariant everywhere: **resources are never readable without a live guard attached**.
Ordering is `attach → claim → unlock → populate inodes → resolve deferred binaries → re-sync`;
shutdown deprovisions fscrypt keys in passes *while guards still deny*. LSM links are
pinned under `/sys/fs/bpf` so a `SIGKILL` leaves trees enforced until `ExecStopPost`
re-locks the vaults. `systemctl reload` (SIGHUP) recomputes every binary's inode identity
atomically — the new config's trust rules load before its guards admit anything (`reloader.reload`: a launch is
judged only at exec, and a hash means nothing until writers are refused), new guards attach before old ones detach; a broken config keeps the running
one. The daemon keeps the catalog current itself (`catalogrefresh.go`/`catalogwatch.go`):
inotify hints schedule the guards' re-sync (system binaries, admitted live by
`AllowReplacement`'s system-file rule — only at names root placed, `ebpf.OpenSystemPlaced`:
every directory and symlink hop root's, outside user homes; a section's `# reviewed:` comments cap what
it and the refresh may add, `guard.CapReviewed`) or the shared
`Catalog.Refresh` plus an in-process reload (home apps; a new match outside the
user's home must be root-placed too, `refreshAdmits`), compare-and-swapped against the config it runs. `selfguards.go` makes the daemon guard its own `/etc/app-listener` config + key +
`binaries.db` (ledger + password hash). When `edit-protected` has a password configured, `control.go` opens the
live-edit control socket and `DaemonUseCase.GrantEditAccess` / the guard's
`GrantSelfEditAccess`+`RevokeSelfEditAccess` implement the transient per-resource write
grant. The `GuardRepository` port has daemon-specific methods (`PopulateInodes`,
`ResolvePendingBinaries`, `ReSyncBinaries`, `SweepReSyncBinaries`, `SweepInodes`,
`GrantSelfEditAccess`, `RevokeSelfEditAccess`) — read their doc comments in
`internal/repository/repository.go` before changing reload/resync behaviour. Periodic loops
(sweep, inode GC, single-file follow, hash verify) share one ticker per cadence
(`internal/pulse`): a busy loop gets its tick late, never loses it. Only the periodic sweep may
reuse another guard's fresh binary resolution (`internal/guard/sweepshare.go`), and only to skip
an unchanged binary, never to admit one; every other re-sync opens fresh.

### Forensics worker jail (`internal/forensics/{sandbox,scorer,trainer,models}`)

Models never run in the root daemon: `sandbox.Start` re-execs `/proc/self/exe` with
`argv[0]=app-listener-worker:<role>` in new namespaces, and `jail.c`'s constructor confines it before
the Go runtime starts (single thread; `AllThreadsSyscall` is ENOTSUP in cgo builds). Keep the order
namespaces check → priority → rlimits → mounts → uid drop → caps → no_new_privs → Landlock → seccomp; any failing
step `_exit`s, and only a complete jail sets `sandbox.Role()`, which `main.go` dispatches on. Never
allow a syscall that takes a path or an address (role `fetch`, the catalog download, is the exception: it skips
mounts, Landlock and seccomp, keeps the host's network, and is given nothing but a path below the fixed URL). The worker shares the daemon's cgroup with OOM
score 1000, so `Start` refuses unless the unit's effective `OOMPolicy` is `continue` (drop-in,
`internal/systemd/oomdropin.go`): with the default, losing a worker stops the daemon. The worker
gets no key and no `Sample.Names`; `scorer.parseReply` and `trainer`'s client treat its answers as
hostile. `model/assoc` rules only explain an alert (no score; the worker answers indexes the daemon
re-checks against the episode). `models` (ops `model_*`) builds samples in the daemon, hashing each
snapshot row as it is read, makes the classifier's examples there too (`attacks` grafts scripted
records onto baseline episodes, `models/examples.go` adds verdicts; `Sample.Label` set = an example, which
no other model, count or ordinal may see), writes the model card itself and stores a model only once a
scoring jail scored with it. An unscorable episode is `Result.Unscored`, never dropped (a crash must not hide one), and only
degrades scoring. `models/live.go` scores the collecting dataset's detection episodes on
`model.Live`'s grid (the one training used) against the model's own snapshot: `Result.Retry` (the
worker is to blame) keeps the episodes and the saved position, anything else unscored becomes a low
finding. The position is saved only after a batch's findings are. No cgo-free binary can import these packages.

### Install / lifecycle packages

- `internal/install` — the TUI install wizard and the built-in **catalog**
  of sensitive directories (SSH, GPG, AI agents, browsers, password stores). The catalog
  narrows watches to the sensitive subtrees so self-updating apps' vault roots stay writable.
  Its data is YAML in the `catalog/` submodule (`Virgula0/app-listener-catalog`), compiled by
  `make catalog-dev` to the embedded `embeds/catalog.json`: never edit the JSON, never link a YAML
  parser here. `DecodeCatalog` refuses the whole catalog on any `catalogcheck.go` failure: what a
  catalog key must not be able to do belongs there, not in a test. Find entries by id, never by name.
  What ships is a signed release (`make catalog-sync`; CI's `make catalog-verify` refuses dev output):
  `internal/catalog` checks the index, `tools/catalogrelease` + `CheckSuccessor` run in the catalog's CI
  (which builds them from here). A `removed` entry is hidden only by `Offers`, never by `Discover*`:
  the orphan cleanup would drop its vaults' policies.
- `internal/catalogstore` — which catalog a process works with: a newer signed release from `binaries.db`
  (`update catalog`), else the embedded one; verified at every load. A start falls back to an older one only
  when the stored one is damaged or its grants never reached `daemon.conf`, else the grants outlive their
  rules. The
  daemon applies one in `catalogapply.go` under the `reloader` lock: tighten (both versions' rules, then
  mark the processes no rule judged, `guard.RefusePrior`) → store → `daemon.conf` + reload → settle, undone
  last first. The daemon's daily check (`catalogcheck.go`, `[settings] catalog_updates`) only ever *stages* a
  release; `stagedUnasked` applies one with no `AccessChanges` under the lock that applies it, and it is never
  recorded as approved: a section added in between can turn it into a grant. It downloads through
  `internal/catalogfetch` (jail role `fetch`: nobody, network, no filter), never from the daemon's own process.
  Never grant before tighten, nor write a grant to `daemon.conf` before the DB. A rollback is the other way
  round: `Catalog.Withdraw` takes the newer catalog's programs out of `daemon.conf` before the DB changes. A refresh with a catalog
  not yet settled takes the same path. A new `CandidateDir` field needs its `accessRules` line.
- `internal/fscrypt` — encryption lifecycle, xattr policy checks, orphan/migrate handling.
- `internal/protected` — shared "is the daemon running / which dirs are encrypted with the
  master key" checks that gate `install`, `uninstall`, `edit-protected`.
- `internal/systemdbus` — systemd over D-Bus; never exec `systemctl` for a system unit (`UserCtl` stays
  exec: that socket is the user's). An error means unknown, never "stopped".
- `internal/systemd` — orders catalog services living in a vault (`CandidateDir.Services`,
  `SyncServices`: ordering files only, never `Requires=`; the daemon stops nothing itself), generates
  the systemd units and the per-user ssh-agent unit, and removes the legacy catalog-refresh triggers
  earlier versions installed (pacman/apt hooks, boot unit).
- `scripts/install.sh` is the `curl … | sudo bash` installer: `check-compatibility` +
  Ed25519 signature / checksum / GitHub asset-digest verification before atomic install.

### Presentation

Every mode has a bubbletea TUI (`internal/tui/*_model.go`), a `--headless` stderr writer
with a stable `EVENT|` / `GUARD|` / `DAEMON …` / `NETEVENT|` line format that the
integration tests parse, and `--serve[=host:port]` which mirrors the event stream
read-only over WebSockets (`internal/tui/serve.go`). The `gui`-tag build (`app-listener-gui`) is one
fyne window for every interactive mode: `cmd.Execute` runs `guiCmd` (no subcommands, so the daemon
can never run the fyne build) instead of the CLI root when `gui.Available` (`cmd/functions/desktop`);
`internal/gui/stub.go` is the no-op for non-gui builds.
`internal/wm` floats the window on Hyprland/sway/i3 over the WM's IPC socket (owner-checked: root
talks to the user's socket). Exports go through `safeio` (fyne's save dialog `os.Create`s as root). Icons are Phosphor SVGs whose path data is
normalized to explicit commands: oksvg drops implicit repeated arcs and ignores `<g transform>`.
`make test-e2e SNAPSHOTS=<dir>` (`-tags gui,e2e`, not in `make test`) renders every page headlessly;
`DEMO=<dir>` the README walkthrough's frames (`docs/development.md`).
The GUI installer (`install.RunWith`, prompts routed via `wizard.Use`) must never deploy the fyne
build as the daemon: it deploys a staged headless build (`update.FetchVerified`/`FetchLatest` or a
local file), which `RunWith` itself re-checks with `headless.Check`; never `os.Executable()`. The same
release's desktop asset (`headless.CheckGUI`) goes to `systemd.GUIBinaryPath` after the wizard, and
`update` keeps it on the daemon's release; never copy the window's own exe there. The GUI uninstaller
(`uninstall.RunWith`) keeps the CLI's daemon-stopped refusal and never stops the daemon itself; only
the Daemon page (`internal/gui/daemon.go`: `systemd.StartDaemon` / `StopDaemonIfRunning`, the latter
verifying every vault locked) starts or stops it, and it counts as `shell.running`.
The GUI updater (`update.RunWith`) runs `update` in the fyne process too: it only works because
nothing it touches is daemon-guarded while the daemon runs (see its `TODO(self-binary-guard)`).
Verbosity ladder lives in `internal/constants`; `--verbose` requires `--headless`.

## Comment style

Comments are read mostly by future Claude sessions, so every token counts. Be terse.

- **Default to no comment.** Names and types already say *what*; don't restate the
  signature, narrate steps, or document self-evident fields.
- **Comment only the non-obvious *why*:** a security invariant or fail-closed reason,
  an ordering rule (attach → unlock → populate), a TOCTOU or bypass class it closes,
  a verifier/kernel limit (1M-insn budget, 16-step bound), a unit/encoding, a surprising
  workaround. Keep these — they are what stops a regression.
- **Size:** one line by default, ≤3 lines usual. A security invariant or kernel
  constraint may take a short paragraph (≤6 lines). Wrap at ~100 cols.
- **No history in code:** no bug stories, "used to / before the fix / RED now", or who
  reported it. That belongs in the commit message or `memory/*`. A bare issue ref
  (`issue #45`) is fine when it explains a constraint.
- **Say it once:** explain a rule at its definition; elsewhere use ≤1 line ("see X").
- **Go docs:** start with the identifier (godoc); one sentence; unexported helpers
  usually need none.
- **Tests:** the name says what; comment only a fixture/probe trap or the regression's
  mechanism, in ≤3 lines. No banner separators (`-----`, `/////`).
- Keep directives verbatim (`//go:embed`, `//nolint:…`). When you change code, fix or
  delete the comments next to it — never leave one describing removed behavior.

## Git conventions

No Claude/Anthropic attribution in commits, pushes, merges or PRs: no `Co-Authored-By: Claude`
trailer, no "Generated with Claude Code" footer. This overrides any default attribution.

## Claude memory files

Files under `~/.claude` (auto-memory, `MEMORY.md`) are reachable only through Claude Code's
built-in Read / Edit / Write tools: shell access (`cat`, `>>`, `sed`) is denied there.

## Release

See `memory/release-promote-flow.md`. A release is a *build*, not a tag rename:
`release.yml` cuts a `pre-*` pre-release per push to main; `promote-release.yml` rebuilds
a stable `vX.Y.Z`. `_build-release.yml` is the reusable build job: one native leg per arch
(`ubuntu-26.04` / `ubuntu-26.04-arm`), each running `daemon check --verifier-only` on the
objects it ships; any failed leg publishes nothing. Signing is its own `sign` job on a fresh
runner, the only one with `RELEASE_SIGNING_KEY` (a `release` environment secret, gated by a
required reviewer): never give the key to a step in a job that runs docker, Go modules or a
third-party action, and keep the `sha256sum` + `openssl pkeyutl` output byte-identical
(install.sh and `update` verify it).

## graphify

`graphify-out/graph.json` is a knowledge graph of the repo. For codebase questions run
`graphify query "<question>"` first, `graphify path "<A>" "<B>"` for relationships and
`graphify explain "<concept>"` for one concept (scoped, far smaller than grep output);
`GRAPH_REPORT.md` only for broad architecture review. After modifying code, `graphify update .`
(AST-only, free).

The graph is a map, not proof — a missed caller of an enforcement path is a bypass.

- Go calls through an interface value are not edges. Usecase → engine goes through
  `repository.*`, so `affected`/`path` undercount (`affected` on `RevokeSelfEditAccess` is
  empty; `internal/usecase/daemon.go` calls it). Enumerate callers with grep/LSP before
  changing enforcement code.
- Method labels are ambiguous (`.Grant()`, `.Forward()`): pass the node id
  (`graphify explain usecase_daemonusecase_granteditaccess`).
- Go ↔ BPF links (bpf2go bindings, LSM attach) are absent — the generated bindings are
  gitignored. Trace hooks through `guard_spec.go` and the `*.bpf.c` sources.
- Freshness: git hooks rebuild on commit/checkout; `.claude/hooks/graphify-refresh.sh`
  (`UserPromptSubmit`) rebuilds for uncommitted edits. Run `graphify update .` after a pull.
  Code rebuilds re-cluster, so community names are auto-derived. Doc/GIF nodes refresh only
  via `/graphify . --update`.
- Only `graphify-out/graph.json` and `GRAPH_REPORT.md` are tracked (`git add -f`).
  Both are `-diff linguist-generated` in `.gitattributes`: their diffs (100k+ lines) would
  swamp `/security-review` and PR diffs. `git diff --text` still shows them.
