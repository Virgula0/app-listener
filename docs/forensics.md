# Forensics

`app-listener forensics` records what happens around the protected directories into **datasets**
inside the running daemon, and lists the **findings** the daemon raises from them: which program
touched a secret, what it ran, where it connected, and what the guard denied. It is detection
only. Nothing here changes what the guard allows or writes a guard rule; a finding can at most
suggest a `daemon.conf` change for you to review.

This is phase 1 of [issue #139](https://github.com/Virgula0/app-listener/issues/139): collection,
deterministic rules, findings, verdicts and reports. The interactive `forensics analyze` view and
the GUI page come later in phase 1; trained models (`forensics model`) are phase 3.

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
