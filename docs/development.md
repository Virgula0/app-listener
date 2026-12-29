# Development

`CGO_ENABLED=1` is required for every build: the daemon links `google/fscrypt`, which needs cgo.
Contributor-oriented notes (architecture, the BPF verifier budget, test conventions) live in
[`CLAUDE.md`](../CLAUDE.md).

## Makefile targets

| Target | Description |
|--------|-------------|
| `make build` | Dockerized build (rootful Docker): dump `vmlinux.h` from the host BTF, regenerate BPF bindings, build `build/linux/app-listener`. `GUI=1` links the desktop GUI |
| `make build-host` | Same on the host; needs a recent clang/LLVM, `bpftool`, Go 1.27.0+, GCC. Also takes `GUI=1` |
| `make build-linux` | Go compile only, assuming generated files exist. `GUI=1` links the desktop GUI |
| `make generate` | Regenerate BPF bindings (needs `bpftool` and a readable `/sys/kernel/btf/vmlinux`) |
| `make check-compatibility` | Static host check: can it run app-listener? |
| `make test` | Unit tests |
| `make test-integration` | Docker integration and bypass suite (rootful Docker) |
| `make lint` | golangci-lint (default and GUI build), then `tools/codecheck`: dead code under every build tag set, unused symbols, duplicate bodies, forwarding wrappers. Accepted hits go in `tools/codecheck/allow.txt` with a reason (run `make generate` first) |
| `make catalog-dev` | Compile the `catalog/` submodule into the embedded catalog (see [Catalog](#catalog)) |
| `make catalog-sync` | Replace the embedded catalog with the last signed release, after checking its signature |
| `make catalog-verify` | Check that the embedded catalog is a signed release (CI and every release build run it) |
| `make vuln` | govulncheck over the module (`GUI=1` scans the GUI build; run `make generate` first) |
| `make pprof` | Save CPU, heap, allocation and goroutine profiles of a daemon started with `--pprof` |
| `make clean` | Empty `build/` (binaries, test caches and anything else you left there) and remove the generated eBPF files |

The eBPF is compiled against the build host's BTF, so builds are native only: build arm64 on an
arm64 host.

## Catalog

The [catalog](catalog.md) is data. Its YAML source, with the reason for each rule beside it, is
[`Virgula0/app-listener-catalog`](https://github.com/Virgula0/app-listener-catalog), a git submodule
at `catalog/`. The binary embeds the compiled copy, `internal/install/embeds/catalog.json`, so only
changing an entry needs the submodule:

1. `git submodule update --init catalog`
2. edit `catalog/entries/*.yaml` (or `catalog/sets.yaml`, the lists several entries share)
3. `make catalog-dev` to try it here
4. open a pull request in the catalog's repository and, once its release is signed, `make catalog-sync`
   here and commit the three files and the submodule

What ships must be a signed release: CI and the release build refuse `make catalog-dev` output.

A release has three files. `catalog.json` is the catalog. `index.json` lists every version with its
hash, its size and the oldest app-listener it works with, plus a serial that grows at each release.
`index.json.sig` is the index's Ed25519 signature, checked against
`certificates/app-listener-catalog.pub` (`internal/catalog`). The catalog has its own key, which signs
no binary. `tools/catalogrelease` builds the index in the catalog's CI and refuses a release that would
leave hosts with access the catalog took away (`internal/install/catalogsuccessor.go`):

- an entry is never deleted or renamed, and keeps its locations. `removed: <reason>` stops the
  installer offering it, while hosts that guard it keep their section, launch rules and vault
- a whitelist or `lib_dir_writers` line that goes away is listed in `retired`, and stays there
- an entry keeps its `services`: `install` and `uninstall` stop them by the catalog in use

`update catalog` enforces the same rules before it applies a release over the one in use.

The daemon's own check (`cmd/functions/daemon/catalogcheck.go`) downloads through `internal/catalogfetch`,
a worker of `internal/forensics/sandbox` (role `fetch`). The installed binary is mode `0700`, so the worker
starts as root and `jail.c` drops its identity before the Go runtime runs. It keeps the network and the
files any user may read. Its reply is untrusted: `catalog.Client` checks it in the daemon.

A new `CandidateDir` field needs a line in `accessRules` (`internal/install/access.go`), which says what a
change of it allows on a host. `TestAccessRulesCoverEveryField` fails until it has one.

When a change needs both repositories, app-listener goes first. The catalog release then names it in
`min_app` and `min_prerelease`.

The root binary links no YAML parser. When it loads a catalog it checks what no catalog may do
(`internal/install/catalogcheck.go`) and refuses all of it on any failure: a general tool, Wine, the
dynamic loader or a crash reporter on a whitelist, a wildcard in a whitelisted name, a library outside
`/usr`, a seeded file with content, an unknown field, event or hook, a launch rule the guard would ignore.
On the host, a match that resolves to a general tool or the dynamic loader is not admitted either. A script or a systemd unit is never catalog data: an entry names
a hook compiled into the binary (`internal/install/hooks.go`).

## Profiling

`make pprof` sees only the daemon's Go side. The guard hooks run inside every process that reads,
writes or stats a file, and the BPF maps are kernel memory, so neither shows up there.
`sudo bash scripts/kernel-prof.sh [seconds]` records that part while you keep using the machine:
per-program BPF run time, map memory and `guard_inodes` occupancy, and a `perf` profile of the
daemon with kernel stacks. Output goes to `build/pprof/kernel-<timestamp>/`. Profile on the
weakest hardware you target: hook cost per call grows on slow CPUs, map memory does not shrink
with RAM.

## Tests

- `make test` runs the unit tests, four packages at a time (`TEST_PARALLEL=<n>` changes that). They never
  need root.
- The forensics worker's jail is C (`internal/forensics/sandbox/jail.c`): a constructor that runs
  before the Go runtime, only when `argv[0]` starts with `app-listener-worker:`. Its tests need root
  and run in a container through `TestScorer_RunsUnprivileged`. A Go or glibc upgrade can need a new
  syscall in its seccomp list: run that test after one.
- `make test-integration` builds the C exploit corpus in
  [`integrationtests/exploits`](../integrationtests/exploits/README.md) (deliberate bypass attempts:
  io_uring, `open_by_handle_at`, `copy_file_range`, `process_vm_readv`, raw block device, mount,
  `SCM_RIGHTS` fd passing, ...), then runs the suite in privileged containers. It needs rootful
  Docker and skips when `docker` is not on `PATH`.
  It also runs the tests of `integrationtests/daemon_browser_test.go`, which download Firefox and Google
  Chrome (about 300 MB) and run them under Xvfb, from one image built for the run and removed after it;
  `make test-integration APPLISTENER_BROWSER_TESTS=` skips them.
  The tests that replay an attack or train a model are skipped while this host's own daemon collects
  a [forensics](forensics.md) dataset (read from its journal, so run them as a user who may read it):
  each daemon would record the other's processes. Stop the dataset to run them.
  **Run it on kernel 7.2.10 or later (7.3 included): an older one can panic.** The suite attaches and
  detaches guards all the time, and on 7.0.11 it crashed the kernel with `Oops: int3` under
  `bpf_trampoline_*`: a process called an LSM program the kernel had already freed. The trace matches
  [CVE-2026-98799](https://cveawg.mitre.org/api/cve/CVE-2026-98799), which lists kernels from 5.12 as
  affected and 7.2.10 and 7.3 as fixed. In a VM, 7.0.11 panicked within 6 minutes in both runs at 8
  tests in parallel; 7.3.9 did not in two runs of 55 minutes. On an older kernel, run single tests, or
  the suite in a VM.
  Most containers run no systemd: `integrationtests/fake_systemd` answers on its private socket.
  `TestDaemon_VaultServiceFollowsTheDaemon` boots a real one, with only the units it names.
  Tests run in parallel, up to six at a time or half the CPUs: `APPLISTENER_TEST_PARALLEL=<n>` (or
  `-parallel`) changes it, and `1` runs one at a time. What acts on or measures the whole host (network
  guard, monitors, forensics) runs alone first: `exclusiveTests` in `integrationtests/runner_test.go`
  lists it. A new test that does the same must be added there. In a test, install packages with
  `s.aptInstall` (the apt cache is shared) and attach loop devices with `s.loopAttach` (they belong to
  the host). Starting a guard or a daemon costs about 8 seconds of verifier work: give cases that can
  share one the same guard and make them subtests. `DOCKER REFUSED` in the log is Docker itself being
  refused a file, which the harness retries.
- `integrationtests/testdata/catalog_expected.json` records what each catalog entry must protect.
  `TestCatalog_EntriesAsRecorded` fails when a recorded entry changes, and
  `TestCatalog_EveryResourceProtected` and `TestCatalog_EverySecretScopeProtected` check in a container
  that every recorded resource opens to its recorded programs and to nothing else. An entry with no
  record only logs `NOT TESTED`, so record each new one. After an intended change, or for a new entry,
  run this and review the file's diff:

  ```bash
  APPLISTENER_CATALOG_ACCEPT=<id>,<id> go test ./integrationtests/ -run TestCatalog_EntriesAsRecorded -v -count=1
  ```
- Integration runs keep what they download under `build/test`: apt's lists and packages per image
  (`_apt-cache/`) and the browsers (`cache/`, fetched again after 7 days). Delete them to start fresh.

## systemd

`internal/systemdbus` talks to systemd over D-Bus (`/run/systemd/private`, or the system bus) with
`godbus`, instead of running `systemctl`. Three things still run a program: `systemctl --user
--machine=<user>@` for a user's own manager (its socket belongs to the user, and root should not parse
what it answers), `journalctl` (the journal has no D-Bus API, and reading it directly needs
libsystemd), and app-listener's own binary.

## Docker

```bash
sudo make deploy
docker exec -it app-listener app-listener monitor /tmp
```

`make deploy` builds the binary inside Docker, on the toolchain image (`docker/builder.Dockerfile`),
so nothing is compiled or written on the host, and starts an idle container to `docker exec` into
(`/app` is the working directory and on `PATH`). It needs rootful Docker: a rootless container can't
load eBPF, so `deploy` refuses it (`sudo` drops a rootless `DOCKER_HOST`). The container is
privileged and gets the host's `/sys/kernel/security` read-only, so the guard modes still refuse to
start on a kernel without BPF-LSM. `$MONITOR_DIR` (default `./data`) is mounted read-only at
`/data`. `make deploy-down` stops it.

## Demo GIFs

The README's media lives in [`media/`](../media): terminal recordings in `media/tui/`, desktop
GUI screenshots and its walkthrough GIF in `media/gui/`. Keep each GIF short (under a minute) and
small (a few hundred KB). For a terminal recording, scale to about 900 px wide at 6 fps with a
reduced palette, for example:

```bash
ffmpeg -i recording.mp4 -vf "fps=6,scale=880:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" media/tui/<mode>.gif
```

The GUI media is rendered off-screen from fake engines, at the floating window's default
1280x820, by the GUI end-to-end tests (`-tags gui,e2e`, kept out of `make test` for their run
time; they need neither root nor a display). `make test-e2e` renders into a temp dir;
`SNAPSHOTS=<dir>` keeps one PNG per page and state, `DEMO=<dir>` the walkthrough's frames and a
concat list with each frame's duration:

```bash
mkdir -p /tmp/snaps /tmp/reel
make test-e2e SNAPSHOTS=/tmp/snaps DEMO=/tmp/reel
cd /tmp/reel && ffmpeg -f concat -i frames.txt -fps_mode vfr -vf "split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" demo.gif
```

Keep the GUI GIF at its native width: it is sharper and smaller than a scaled one.
