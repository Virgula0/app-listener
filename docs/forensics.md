# Forensics

`app-listener forensics` records what happens around the protected directories into **datasets**
inside the running daemon, and lists the **findings** the daemon raises from them: which program
touched a secret, what it ran, where it connected, and what the guard denied. It is detection
only. Nothing here changes what the guard allows or writes a guard rule; a finding can at most
suggest a `daemon.conf` change for you to review.

This is phase 1 of [issue #139](https://github.com/Virgula0/app-listener/issues/139): collection,
deterministic rules, findings, verdicts, reports and the interactive `forensics analyze` view
(with a read-only browser mirror). The GUI page comes later in phase 1; trained models
(`forensics model`) are phase 3.

## Requirements

- **Root.** Every subcommand runs as root: `sudo app-listener forensics ...`.
- **The daemon must be running.** Collection and analysis happen inside it (it already owns the
  guard event tap, so no second set of probes runs). With the daemon stopped every subcommand is
  refused before anything else happens.
- **The edit-protected password.** The commands talk to the daemon over its control socket
  (`/run/app-listener-daemon.control`), which exists while the daemon runs with an edit-protected
  password, and authenticate first, because forensics data discloses protected paths. The
  password is asked on the terminal and sent only over the socket, never on the command line or in
  the environment. The daemon answers nothing before the password is proven; `dataset ls` is
  metadata only, but it is behind the password too. See [edit-protected](edit-protected.md) for
  setting or changing it.

## Command tree

```text
app-listener forensics
├── dataset
│   ├── start [--name N] [--retention D]   begin collecting a new dataset
│   ├── stop                               seal the segment being collected
│   ├── resume ID                          append a new segment to a dataset
│   ├── ls                                 list the datasets
│   └── rm ID                              remove a dataset
├── analyze [--dataset D] [--finding N]   investigate findings interactively
│     [--serve[=host:port] --user U --password P [--tls-cert F --tls-key F]]
├── findings ls [--since T] [--severity S] list findings, newest first
├── verdict FINDING benign|malicious|ignore-exe
└── report
    ├── finding ID --format F -o FILE
    ├── episode ID --dataset D --format F -o FILE
    └── dataset ID --format F -o FILE
```

## Datasets

A dataset has a stable id and is made of **segments**: one per collection run, from `start` or
`resume` to `stop`. `stop` seals the segment with a sha256 hash chained to the previous segment's
and an HMAC keyed from the daemon's fscrypt key. A sealed segment is never rewritten: `resume`
appends a new one. The dataset hash is the chain over its sealed segments.

```bash
sudo app-listener forensics dataset start --name baseline --retention 30d
sudo app-listener forensics dataset stop
sudo app-listener forensics dataset resume 3f2a...
```

`start` flags:

| Flag | Meaning |
|---|---|
| `--name N` | A display name for the dataset. |
| `--retention D` | How long sealed segments are kept: a Go duration (`36h`) or whole days (`90d`). At least one second. Default `90d`. |

`stop` prints the sealed segment's rows, the events dropped before storage (ring-buffer or tap
overflow, never hidden) and its hash, plus any probe that would not attach (collection went on
without it).

`dataset ls` lists each dataset's name, id, creation time, segments, rows, size on disk, hash,
the segment being collected (`OPEN`, `-` when none) and how many segments retention or the size
cap removed (`PRUNED`).

`dataset rm ID` removes the dataset with its segments, findings and verdicts. It is refused while
the dataset is collecting: `stop` it first.

### Defaults

| Setting | Default |
|---|---|
| Retention | 90 days |
| Maximum dataset size | 4 GiB (the oldest sealed segments are pruned past it) |
| Alert budget | 3 findings per day (the target model calibration aims at, phase 3) |

## Findings

The daemon runs its deterministic rules over the dataset being collected periodically and when
the segment is sealed, and stores the findings.

```bash
sudo app-listener forensics findings ls --since 7d --severity high
```

| Flag | Meaning |
|---|---|
| `--since T` | Only findings from this time on: RFC 3339 (`2026-12-18T10:00:00+02:00`), a local date (`2026-12-18`) or a span back from now (`24h`, `7d`). |
| `--severity S` | Only findings of at least this severity: `low`, `medium`, `high`, `critical`. |

Each row shows the finding's id, the start time of its episode, severity, source (`rule`, later
`model`) and its first reason. Paths, names and process names in the output come from the
monitored programs, so control characters in them are shown as `?`.

### Verdicts

```bash
sudo app-listener forensics verdict 12 benign
```

`benign`, `malicious` or `ignore-exe` (stop raising findings for the finding's executable). The
verdict is stored with the finding: it suppresses repeats of a false positive and later becomes a
label for training.

## Analyze

`analyze` opens the findings in a terminal view over one authenticated session, so the password is
asked once:

```bash
sudo app-listener forensics analyze
sudo app-listener forensics analyze --dataset 3f2a... --finding 12
```

| Flag | Meaning |
|---|---|
| `--dataset D` | Only list findings of this dataset. |
| `--finding N` | Open this finding once the view starts. |
| `--serve[=host:port]` | Also mirror the view to a browser, read-only (bare `--serve`: `127.0.0.1:9999`). Needs `--user` and `--password`. |
| `--user U`, `--password P` | HTTP Basic Auth for the browser. `P` must differ from the edit-protected password; an equal one is refused. |
| `--tls-cert F`, `--tls-key F` | PEM certificate and key for the mirror. Both or neither, and only with `--serve`. |

The view:

| Where | Keys | Does |
|---|---|---|
| Findings list | `up`/`down` (`k`/`j`), `enter` | Move, open a finding. |
| | `s` | Sort by time (newest first) or by model score. |
| | `/` | Filter (severity is a minimum): `severity=S source=rule\|model exe=DEV:INO resource=NAME verdict=benign\|malicious\|ignore-exe\|unmarked`, any of them; empty clears. `r` reloads. |
| Finding | `tab`, `shift+tab` | Switch between the lineage tree, the timeline and the explanation. |
| Lineage tree | `enter`/`space` on a process | Expand or collapse it; `+`/`-` expand or collapse everything. |
| | `enter` on an activity row | Drill down: the raw events behind that edge (time, pid, outcome, hook, reason). |
| | `p` | Pivot: all activity of the selected row's node (process, executable, file, resource, endpoint, domain) across the dataset. |
| Explanation | `enter` on a line | The events the line rests on (its evidence). |
| Any finding page | `v` | Verdict: `b` benign, `m` malicious, `i` ignore-exe, `u` clear the mark. |
| | `e` | Export: `FORMAT FILE`, e.g. `html finding-12.html`. Written like `report -o`: root-owned, mode `0600`, a symlink anywhere on the path refused. |
| | `esc` | Back. `q` quits. |

Rows are colored by outcome and also say it in text: `[allowed]`, `DENIED`, `[failed]`; a process
whose subtree holds a denial is marked `[has DENIED]`. A denied operation is never shown as done.
Paths, names and process names come from the monitored programs, so control characters in them
are shown as `?`.

An idle session pings the daemon every 60 seconds, so it stays open however long the view does.

### Browser mirror

`--serve` runs a second, read-only copy of the view for one browser at a time, over the same
session. It can browse everything the terminal view can, but never mark a verdict or export: the
daemon client behind it refuses those operations before anything is sent, whatever the browser
sends. Keys from the browser cannot quit the terminal view either.

- **Loopback** (`127.0.0.1`, `::1`, `localhost`): plain HTTP, or HTTPS with `--tls-cert/--tls-key`.
- **Any other address**: HTTPS only. With `--tls-cert/--tls-key` that certificate is used;
  without them `analyze` generates a self-signed certificate in memory (valid 7 days, never written
  to disk) and prints its SHA-256 fingerprint, which is also shown in the terminal view's header.
  Compare it with the one the browser shows before entering the password.

```bash
sudo app-listener forensics analyze --serve --user alice --password browser-only
sudo app-listener forensics analyze --serve=192.168.1.10:9999 --user alice --password browser-only
```

`--password` is visible to other local users in the process list, like for every other mode's
`--serve`; that is one more reason it must not be the edit-protected password.

## Reports

`report` has the daemon render one finding, one episode or a whole dataset and writes it to
`FILE`:

```bash
sudo app-listener forensics report finding 12 --format html -o finding-12.html
sudo app-listener forensics report episode 'BOOT:4121:88123#5730' --dataset 3f2a... --format json -o ep.json
sudo app-listener forensics report dataset 3f2a... --format csv -o dataset.csv
```

| Flag | Meaning |
|---|---|
| `--format F` | `html` (self-contained: graph, timeline and explanation), `json` and `yaml` (the full finding document), `csv` (events and edges tables). Required. |
| `-o, --output FILE` | Where to write the report. Required. |
| `--dataset D` | `episode` only: the dataset the episode belongs to. Required. |

An episode id is in a finding's json, yaml or html report. Every format is built from the same
document, so no two of them can state different things.

The file is written with mode `0600` and owned by root, since a report discloses protected paths;
an existing regular file is replaced atomically. A symlink at `FILE` or at any folder on its path
is refused, so a planted link cannot redirect the root write.

## Limitations

What the collection can and can't see, beyond what [the daemon](daemon.md#forensics-collection)
lists:

- **Degraded segments.** A probe that would not attach is named on the segment (`dataset ls`,
  `stop`). Its events are missing from that segment, so a rule that needs them stays silent.
  `monitor: <probe>: no byte counts` means sizes are unknown there: byte claims (the staging-write
  rule) are not made, and a copy the guard denied is not told apart from a plain read.
- **Dropped events.** The count shown per segment includes the kernel probes' ring-buffer losses.
  A segment with drops may miss the very events a finding would rest on.
- **DNS names.** A query's name is recorded when the watched program sends it to port 53 through
  `sendto`, `sendmsg`, `sendmmsg` or `send` (glibc's resolver), up to the first 256 bytes of the
  message. Queries written with `write(2)` (Go's own resolver), resolved over a local socket
  (`nss-resolve`), or sent over DNS over TLS or HTTPS carry no name. The name is the program's own:
  it is lowercased and any byte outside letters, digits, `-` and `_` is shown as `\DDD`; it is
  display only. A program tunnelling data out through DNS puts that data in the names, so a
  dataset can hold pieces of what it sent.
- **Self-delete.** An executable unlinking itself, or renaming a file over itself, after a secret
  read is reported. Moving it to another name is not a deletion and is not reported as one.
- **Copy syscalls.** The guard reports a denied `splice`, `sendfile` or `copy_file_range` (and an
  io_uring read) as a denied read. It counts as that bypass class only when the file monitor saw
  the same process's copy fail with `EPERM` on the same file.
