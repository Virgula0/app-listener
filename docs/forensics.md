# Forensics

`app-listener forensics` records what happens around the protected directories into **datasets**
inside the running daemon, and lists the **findings** the daemon raises from them: which program
touched a secret, what it ran, where it connected, and what the guard denied. It is detection
only: nothing it finds changes what the guard allows. A finding can suggest a tighter `daemon.conf`
line, which takes effect only when you [review and apply it](#suggested-rules).

Its scope is malicious behavior around the **protected** directories: a program that reads a key it
never read, then sends about that much to a server it never used. Activity that never touches a
protected resource is not recorded, so malware that leaves them alone raises nothing.

- Built-in [rules](#findings) judge new activity against a recorded [baseline](#baseline-and-detection).
- [Models](#models) trained on that baseline score what the rules don't describe, and a classifier
  learns [what attacks look like](#learning-what-attacks-look-like).
- You review the findings from the command line, in the [`analyze`](#analyze) terminal view (with a
  read-only browser mirror) or in the [window](gui.md#forensics), mark them, and export
  [reports](#reports).

## Requirements

- **Root.** Every subcommand runs as root: `sudo app-listener forensics ...`.
- **The daemon must be running.** Collection and analysis happen inside it. Denials and guarded
  accesses come from the running guards; while a dataset collects, the daemon also attaches the file
  and network monitors' probes, and detaches them at `stop` (see
  [Forensics collection](daemon.md#forensics-collection)). With the daemon stopped every subcommand
  is refused before anything else happens.
- **For the models, Landlock** active in the kernel (see
  [compatibility](compatibility.md#kernel-floors-per-mode)). Collection and the rules work without it.
- **The edit-protected password.** The commands talk to the daemon over its control socket
  (`/run/app-listener-daemon.control`), which exists while the daemon runs with an edit-protected
  password, and authenticate first, because forensics data discloses protected paths. The
  password is asked on the terminal (by each command, or once by the [console](#console)) and sent
  only over the socket, never on the command line or in
  the environment. The daemon answers nothing before the password is proven; `dataset ls` is
  metadata only, but it is behind the password too. See [edit-protected](edit-protected.md) for
  setting or changing it.

## Command tree

```text
app-listener forensics
├── console                                ask the password once, run any of the commands below
├── dataset
│   ├── start NAME [--retention D] [--baseline-max D]
│   │                                      begin collecting a new dataset (baseline first)
│   ├── baseline
│   │   ├── stop                           end the baseline, keep collecting in detection
│   │   └── restart                        go back to recording the baseline
│   ├── stop                               seal the segment being collected
│   ├── resume DATASET                     append a new segment, in the phase it was in
│   ├── ls                                 list the datasets, with what each one is doing
│   ├── stats DATASET [--top N]            show what fills a dataset
│   └── rm DATASET                         remove a dataset
├── analyze [--dataset DATASET] [--finding N]   investigate findings interactively
│     [--serve[=host:port] --user U --password P [--tls-cert F --tls-key F]]
├── findings ls [--since T] [--severity S] [--dataset DATASET] [--source S] [--verdict V]
│     [--limit N | --all] [--before ID | --group]
│                                          list findings, newest first, or one row per repeated kind
├── verdict FINDING[,FINDING|START..END] benign|malicious|ignore-exe|unmarked
├── suggest FINDING                        show the tighter whitelist rule a finding suggests
│   └── apply FINDING                      apply it, after showing it and asking
├── model
│   ├── review DATASET|SNAPSHOT [--top N]  list a baseline's rarest episodes
│   ├── train DATASET|SNAPSHOT [--name N] [--exclude EPISODE]... [--attacks both|scripted|verdicts|none]
│   │                                      learn what is normal from a baseline
│   ├── ls                                 list the stored models and what the loaded one is doing
│   ├── load MODEL                         score new activity with a model
│   ├── unload MODEL                       stop scoring with it
│   └── rm MODEL                           remove a stored model
└── report
    ├── finding ID --format F -o FILE
    ├── episode ID --dataset DATASET --format F -o FILE
    └── dataset DATASET --format F -o FILE
```

`DATASET` is a dataset's name or its id, everywhere.

## Console

Each command asks for the password. To run several, open the console, which asks once:

```text
$ sudo app-listener forensics console
╭───────────────────────────────────────────────────────╮
│ app-listener forensics                                │
│ dataset   laptop (20261224-a1)  collecting, detection │
│ model     laptop-1  scoring                           │
│ findings  14 findings (2 high, 12 low)                │
╰───────────────────────────────────────────────────────╯
Type a forensics command, "help" for the list, "exit" to leave.
forensics> findings ls --severity high
forensics> verdict 12 benign
forensics> exit
```

It takes every command of the tree above, [`analyze`](#analyze) included, without the
`sudo app-listener forensics` in front (a pasted full command works too). Quotes and backslashes
work as in a shell, but nothing is expanded: no variables, wildcards, pipes or redirections.
Two commands exist only here: `clear` erases the terminal with its scrollback, also what was there
before the console, and `exit` (or `quit`) leaves.

| Key | What it does |
|---|---|
| `Tab`, `Shift-Tab` | Complete the word, then go through the choices listed under the line. |
| `Esc` | Take the choice back and close the list. |
| `Up`, `Down` | Go through the lines typed before. They are not saved anywhere. |
| `Right` at the end of the line | Take the rest of the earlier line shown in grey. |
| `Ctrl-L` | Clear the screen, but keep the scrollback and the line being typed. |

Completion knows the commands, their flags, the values a flag takes, and the names the daemon has
listed since the console opened: datasets, snapshots, models, finding ids and episodes. It never asks
the daemon by itself, so a finding raised meanwhile shows up after the next `findings ls`, and the
episodes for `model train --exclude` after a `model review`.

Severities, verdicts, states and the changes `suggest` shows are colored on a terminal, unless
`NO_COLOR` is set.

- The password stays in the console's memory only. Another terminal, or a command outside the
  console, asks for it. The daemon keeps no open session for it: each command authenticates on its own
  connection, as it does outside.
- It closes after **10 minutes without a key**. A running command counts as use, but a question left
  unanswered doesn't: `suggest apply`'s closes the console after 10 minutes, and so does an `analyze`
  that closed for being idle.
- It also closes if the daemon refuses the password, for example after you changed it.
- `Ctrl-C` stops the running command and comes back to the prompt (a second one ends the console). On
  an empty line it leaves, like `Ctrl-D`, `exit` and `quit`.

While it is open, whoever can type in that terminal can run these commands, `dataset rm` and
`suggest apply` included. That goes for a program of yours that controls the terminal too, such as
one that sends keys through tmux. Leave it when you are done.

## Datasets

Everything lives in one SQLite database inside the daemon, `/var/lib/app-listener/forensics/forensics.db`:
datasets, their events, findings and verdicts. No file is written per dataset. The daemon guards
that directory, so not even a root shell can read it while the daemon runs; the commands below are
the way in.

A dataset has the name you give it at `start` and an id. The name is required and no two datasets
share one, so either says which dataset you mean; a name is matched exactly, an id in full. It can't
be empty, hold control characters or be longer than 256 bytes, and it is free again once its dataset
is removed. Datasets of a build that didn't check names may have none, or share one: use their id
(`dataset ls` shows it).

A dataset is made of **segments**: one per collection run, from `start` or
`resume` to `stop` (or daemon restart), and one more at each phase switch. `stop` and a clean
daemon shutdown seal the segment with a sha256 hash chained to the previous segment's and an HMAC
keyed from the daemon's fscrypt key. A sealed segment is never rewritten: `resume` appends a new
one. Unless you stopped collection with `dataset stop`, restarting the daemon (or rebooting the
machine) automatically resumes collecting the active dataset in the phase it was in. The dataset
hash is the chain over its sealed segments.

### Baseline and detection

A dataset learns first and judges afterwards. Each segment belongs to one of two **phases**:

- **Baseline**: what normal looks like on this machine. It is assumed clean: run it while you use
  the machine as usual, with nothing suspicious installed. A new dataset always starts here.
- **Detection**: collection goes on, and activity is compared with the baseline. A program
  contacting an endpoint it never contacted during the baseline, within a minute of reading a
  protected file, raises a finding.

```bash
sudo app-listener forensics dataset start laptop
# ... use the machine normally for a few days ...
sudo app-listener forensics dataset baseline stop      # findings from now on, still collecting
sudo app-listener forensics dataset baseline restart   # learn again (a new app, say)
sudo app-listener forensics dataset baseline stop
sudo app-listener forensics dataset stop
sudo app-listener forensics dataset resume laptop      # continues in the phase it stopped in
```

`baseline stop` and `baseline restart` need a dataset that is collecting. They seal the current
segment and open the next one in the other phase without a gap: events that arrive meanwhile are
kept, or counted as dropped. Each prints the sealed segment.

Only what the baseline saw counts as known. Activity recorded during detection never becomes
normal by itself, however often it repeats: the baseline grows only through `baseline restart`.
Anything that runs during a restarted baseline is learned as normal too, so restart it only while
the machine is in a state you trust.

The rules that need no history still run during the baseline (denied bypass classes, an executable
deleting itself, staging a secret into another file). One of them firing means the baseline itself
may not be clean.

The baseline is **capped**, so a dataset can't stay in learning mode forever: by default 7 days of
baseline collection in total, set with `--baseline-max` at `start`. It also ends once its segments
fill half the dataset's size cap, because baseline segments are never pruned and detection needs
the other half. At the cap the daemon switches the dataset to detection by itself and logs it;
`baseline restart` and a `resume` into the baseline are refused from then on. Ending a baseline
shorter than a day prints a warning: a program it has not seen yet raises a finding the first time
it connects.

`start` flags:

| Flag | Meaning |
|---|---|
| `--retention D` | How long sealed detection segments are kept: a Go duration (`36h`) or whole days (`90d`). At least one second. Default `90d`. Baseline segments are kept for the dataset's lifetime. |
| `--baseline-max D` | The baseline's total collection time: a Go duration or whole days. Default `7d`. |

`stop` prints the sealed segment's rows, the events dropped before storage (ring-buffer or tap
overflow, never hidden) and its hash, plus any probe that would not attach (collection went on
without it).

`start`, `resume`, `stop` and the `baseline` verbs show their progress on the terminal while the
daemon works: stopping the probes, analyzing the last events, sealing (rows hashed so far against
the segment's rows), applying retention. A stop takes longer the bigger the segment, since sealing
hashes every row. The command waits as long as the daemon keeps reporting; it gives up only after
5 minutes without a report. Progress goes to stderr: a bar or a
spinner on a terminal, plain ASCII with `TERM=dumb`, and one line per stage when stderr is a file or
a pipe.

`dataset ls` lists each dataset's name, id, status, creation time, phase (`baseline` or
`detection`), the baseline time so far against its cap (`2h5m/7d`), segments, rows, size, hash,
the segment being collected (`OPEN`, `-` when none) and how many segments retention or the size cap
removed (`PRUNED`). A pruned segment's events are deleted; its sealed hash stays in the chain, so
the rest still verifies. `SIZE` is the dataset's share of the database file on disk (what the size
cap counts): the file's used pages, split between datasets by how much each one stores. Repeated
strings (paths, program names, boot ids) are stored once per segment.

`STATUS` is one of:

| Status | Meaning |
|---|---|
| `collecting` | The daemon is recording into this dataset. |
| `starting`, `switching phase` | `start`/`resume` is attaching the probes, or a `baseline` verb is sealing one segment and opening the next. |
| `stopping: <stage> N%` | A `stop` is under way. `ls` answers while it runs, from another terminal. |
| `removing: records N%` | An `rm` is under way. |
| `interrupted` | The daemon was killed while collecting and has not resumed it yet (a restart resumes the active dataset automatically and seals the interrupted segment first; a killed `stop` stays `interrupted` until the next `start`, `resume` or `rm`). |
| `stopped` | Nothing is being collected. |

`dataset stats DATASET` shows what fills a dataset: its rows grouped by kind and op, by program
(keyed on the executable's `dev:ino`; the name is one row's, display only) and op, and by resource
and op, each with its share of the rows. A row may stand for several repeated events (see
[collection](daemon.md#forensics-collection)). `--top N` sets the groups per table (default 15, at most
200). It reads the whole dataset, so on a big one it takes a few seconds, and collection queues
behind it meanwhile.

`dataset rm DATASET` removes the dataset with its segments, findings and verdicts. It is refused while
the dataset is collecting: `stop` it first. An `interrupted` dataset needs no stop: its open
segment, never sealed, goes with it. It shows a progress bar (records removed of the dataset's
records) and `ls` shows the dataset as `removing` meanwhile. The records go in batches, so other
datasets keep collecting; a remove cut short (the daemon killed) leaves part of the dataset
behind, which fails its integrity check, until `rm` runs again. The database file does not
shrink: SQLite reuses the freed pages for new records.

### Defaults

| Setting | Default |
|---|---|
| Retention | 90 days (detection segments) |
| Maximum dataset size | 16 GiB on disk (the oldest sealed detection segments are pruned past it) |
| Baseline cap | 7 days, or half the size cap |
| Alert budget | 3 findings per day (what [training](#what-training-does) sets a model's threshold for) |

## Findings

The daemon runs its deterministic rules over the dataset being collected every minute and when
the segment is sealed, and stores the findings. Each run covers the events since the last one plus
the episode window before them (10 minutes), so an episode that spans two runs is judged whole and
its finding saved once.

```bash
sudo app-listener forensics findings ls --since 7d --severity high
sudo app-listener forensics findings ls --group --verdict unmarked   # what repeats, still to review
```

| Flag | Meaning |
|---|---|
| `--since T` | Only findings from this time on: RFC 3339 (`2026-12-18T10:00:00+02:00`), a local date (`2026-12-18`) or a span back from now (`24h`, `7d`). |
| `--severity S` | Only findings of at least this severity: `low`, `medium`, `high`, `critical`. |
| `--dataset D` | Only findings of this dataset (its name or id). One that doesn't exist is an error. |
| `--source S` | Only findings raised by `rule` or by `model`. |
| `--verdict V` | Only findings marked `benign`, `malicious` or `ignore-exe`, or the `unmarked` ones. |
| `--limit N` | How many to list. Default 100. |
| `--all` | List everything the other flags select. |
| `--before ID` | Go on below this finding: the last one of an earlier list. |
| `--group` | One row per rule and program instead of one per finding (see below). |

When some are left out, a line on stderr says how many there are and how to see them:

```
100 of 1342 findings (12 high, 85 medium, 1245 low). Older: --before 1243. Everything: --all
```

A finding raised meanwhile does not shift what `--before` lists. To page through all of them, pipe the
list: `findings ls --all | less`.

`--group` puts the findings of the same rule and the same program (its executable's `dev:ino`) on one
row, the most severe first, then the largest group: how many there are and how many are unmarked, the
highest severity and score, when the last one happened, the newest one's title and all their ids. The
ids are written the way [`verdict`](#verdicts) takes them, and name no other finding:

```bash
sudo app-listener forensics verdict 211..214,216 benign
```

A finding whose program is unknown is a row of its own. A replaced binary is another program: it has a
new inode.

Each row shows the finding's id, the start time of its episode, severity, source (`rule`,
`model` or both), score (the highest percentile a [model](#scoring-new-activity) gave its episode, `-`
without one), verdict (`benign` in green, `malicious` in red, `ignore-exe` in grey, `unmarked` in yellow
when writing to a terminal) and its title, named after the program's executable. When another process read the secret, the title names
it too: `base64: wrote 548 B to /tmp/x, after cat read 411 B of ...`. Verdict sits before
title so long titles never push verdicts off-screen. Paths, names and process names in the output come
from the monitored programs, so control characters in them are shown as `?`.

Repeats are grouped: once a rule fired for an executable, the same rule firing for the same
executable within an hour of it, before or after, is counted on that finding instead of raising a
new one. Its title then starts with the count, `(+7 similar)`, and reports name the newest. A
different executable, or the same one more than an hour away, raises its own. A finding marked [`benign`](#verdicts) takes only repeats
of the same behavior, however much later.

A program that reached at least 32 distinct endpoints during the baseline (a browser) is an
**open-world talker**: a new endpoint alone is usual for it. For such a program, "secret read, then
a new endpoint" fires only when the read is not its own habit: a resource it never read during the
baseline (a browser reading `~/.ssh`), or a read by another program in the same process tree. A
browser reading its own profile and then meeting new sites raises nothing. Every read in the
window counts, so reading its profile after `~/.ssh` does not hide the `~/.ssh` read, and the
finding says why the endpoint still counts. Without a baseline nothing is open-world.

### Verdicts

```bash
sudo app-listener forensics verdict 12 benign
sudo app-listener forensics verdict 211..218 benign
sudo app-listener forensics verdict 211,213,214 malicious
```

Pass a single finding id, an inclusive `start..end` range, or comma-separated ids.

| Verdict | What it does |
|---|---|
| `benign` | The same behavior is no longer raised: it is counted on this finding (`+N similar`). |
| `malicious` | Your assessment, stored with the finding. It changes nothing that is raised. |
| `ignore-exe` | No more findings about this program, whatever it does. |
| `unmarked` | Clears the mark, and with it what the mark did. |

All of them count within the finding's dataset, and know a program by its inode: one replaced by an
update is another program, so its behavior is raised again.

**What "the same behavior" is.** A later episode is counted on a `benign` finding only when the same
rule (or the model) raised it about the same program, its severity is no higher, and it did nothing
the marked one did not:

- the same programs ran, each doing only what it did then: the same operations on the same protected
  folders, networks (`/24` or `/48`, with the port), domain names and unix sockets;
- nothing new was denied;
- it read at most twice the secret bytes and sent at most twice the bytes.

Anything more is a finding of its own, and an episode counted at first is raised once it does more.
Files outside the protected folders are compared loosely: reading them never counts as more, and a
write, rename or delete counts only when the program did none of that kind there in the marked episode.
So `benign` does not tell two files written outside apart. A finding saying that the model could not score an episode is never
silenced this way.

On a finding only a model raised, `ignore-exe` ignores the program that touched the protected file or was
denied (without one, the program behind the first reason), not every program it names.

Verdicts are optional. The [models](#models) learn from the baseline and need no labels. A verdict
does not keep an episode out of a training: `model train --exclude` does.

### Suggested rules

When a whitelisted program used a protected folder in a way it did not during the baseline, its
finding suggests taking that access away:

| During the baseline, the program | Suggestion |
|---|---|
| used other protected folders, never this section's | Remove its line. |
| used the section, but not for what the finding shows | Limit its line to the operations it did use. |
| did the same | None. |

```bash
sudo app-listener forensics suggest 12         # the rule, and the change to daemon.conf it means
sudo app-listener forensics suggest apply 12   # the same, then asks and applies it
```

In `analyze`, press `a` on a finding; in the [window](gui.md#forensics), **Review rule**.

A suggestion only ever takes access away, and nothing changes until you apply it. Applying sends the
edited file like [`edit-protected config`](edit-protected.md): the daemon writes it only if
`daemon.conf` is still the one you were shown, reloads, and puts the old file back if the reload fails.
Before you see it, the edit is checked: every other line must be unchanged, and the result must allow
less.

It also writes a [`# reviewed:`](config-reference.md#reviewed-lines) comment in the section. Without
it the next [catalog refresh](catalog.md#catalog-refresh) would put the line back.

**Read it before applying.** The suggestion says how long the baseline it rests on is. Something the
program does once a month may not be in it, and would be denied afterwards. To undo a change, edit the
line back with `edit-protected config` and delete the comment.

There is no suggestion when:

- the finding is marked `benign`;
- the baseline does not hold at least a day of the program. Only programs that touched a protected
  folder are recorded, so one that ran without ever touching any gets no suggestion. A program updated
  since is a new one, so this includes every program right after its update;
- it is the only program the section lists: without it, everything would be denied;
- the program is not on the whitelist, or the guard denied what it did: there is nothing to take away.

Where the section has `[narrow]`, `[readable]` or `scoped_binary` parts, the suggestion is text only: make
the change by hand. Multicall programs (uutils) get none. `report finding` includes the suggestion;
a dataset report does not.

## Analyze

`analyze` opens the findings in a terminal view over one authenticated session, so the password is
asked once:

```bash
sudo app-listener forensics analyze
sudo app-listener forensics analyze --dataset laptop --finding 12
```

| Flag | Meaning |
|---|---|
| `--dataset D` | Only list findings of this dataset (its name or id). |
| `--finding N` | Open this finding once the view starts. |
| `--serve[=host:port]` | Also mirror the view to a browser, read-only (bare `--serve`: `127.0.0.1:9999`). Needs `--user` and `--password`. |
| `--user U`, `--password P` | HTTP Basic Auth for the browser. `P` must differ from the edit-protected password; an equal one is refused. |
| `--tls-cert F`, `--tls-key F` | PEM certificate and key for the mirror. Both or neither, and only with `--serve`. |

The view:

| Where | Keys | Does |
|---|---|---|
| Findings list | `up`/`down` (`k`/`j`), `enter` | Move, open a finding. |
| | `s` | Sort by time (newest first) or by model score, over all the findings the filter selects. |
| | `g` | Group repeats, like [`findings ls --group`](#findings); again to ungroup. `enter` on a group lists its findings, `esc` goes back. A group of one opens its finding. |
| | `/` | Filter (severity is a minimum): `severity=S source=rule\|model exe=DEV:INO resource=NAME verdict=benign\|malicious\|ignore-exe\|unmarked`, any of them; empty clears. `r` reloads. |
| | `e` | Export the dataset report (see [Reports](#reports)): `FORMAT FILE`, for the `--dataset` dataset, else the selected finding's. Written like `report -o`. |
| | `m` | The [models](#models). |
| Models | `enter`, `r` | A model's details, read the list again. |
| | `l`, `u`, `d` | Load the selected model, unload it, remove it (asks first). |
| | `t` | Train a model: choose a dataset, and `enter` reviews its baseline (`r` reviews again). |
| Review | `space` | Leave the selected episode out of the training, or take it back in. |
| | `a` | Change what the model [learns attacks from](#learning-what-attacks-look-like). |
| | `t` | Train on the reviewed snapshot, under a name you type or the default one. On the result, `l` loads the model. |
| Anywhere | `c` | Stop the running review or training. |
| Finding | `tab`, `shift+tab` | Switch between the lineage tree, the timeline and the explanation. |
| Lineage tree | `enter`/`space` on a process | Expand or collapse it; `+`/`-` expand or collapse everything. |
| | `enter` on an activity row | Drill down: the raw events behind that edge (time, pid, outcome, hook, reason). |
| | `p` | Pivot: all activity of the selected row's node (process, executable, file, resource, endpoint, domain) across the dataset. |
| Explanation | `enter` on a line | The events the line rests on (its evidence). |
| Any finding page | `v` | Verdict: `b` benign, `m` malicious, `i` ignore-exe, `u` clear the mark. |
| | `a` | The change to `daemon.conf` the finding [suggests](#suggested-rules); there, `y` applies it and `esc` leaves it. |
| | `e` | Export: `FORMAT FILE`, e.g. `html finding-12.html`. Written like `report -o`: root-owned, mode `0600`, a symlink anywhere on the path refused. |
| | `esc` | Back. `q` quits. |

Rows are colored by outcome and also say it in text: `[allowed]`, `DENIED`, `[failed]`; a process
whose subtree holds a denial is marked `[has DENIED]`. A denied operation is never shown as done.
Paths, names and process names come from the monitored programs, so control characters in them
are shown as `?`.

While a request runs, a spinner names what is loading and for how long. The list loads 200 findings at
a time, the next ones as you get near its end; the line above it says how many there are in all
(`200 of 1342 findings`). At most 1000 groups are listed.

A review or a training runs on a second connection, opened with the password you typed at the start
(`analyze` keeps it in memory while it is open). Findings stay usable meanwhile: the line above the
status shows the job's stage, and a review that ends while you are elsewhere waits on the models page.
Stopping it, or quitting (which asks first), ends the work in the daemon like Ctrl-C on
`model train`.

The view closes after **10 minutes without a key**, in the terminal or in the browser mirror, and the
password goes with it. A running review or training counts as use. Until then it pings the daemon every
60 seconds, so the session stays open while you read.

### Browser mirror

`--serve` runs a second, read-only copy of the view for one browser at a time, over the same
session. It can browse the findings and list the models, but never mark a verdict, export, or
review, train, load, unload or remove a model: the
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
sudo app-listener forensics report episode 'BOOT:4121:88123#5730' --dataset laptop --format json -o ep.json
sudo app-listener forensics report dataset laptop --format csv -o dataset.csv
```

| Flag | Meaning |
|---|---|
| `--format F` | `html` (self-contained: responsive navigable graph with pan, zoom and edge/node inspection, timeline, dynamically collapsible large list sections and full tables), `json` and `yaml` (the full document), `csv` (a finding's events and edges tables; a dataset's dataset, segment, finding, lineage, fact, reason and note tables). Required. |
| `-o, --output FILE` | Where to write the report. Required. |
| `--dataset D` | `episode` only: the dataset the episode belongs to (its name or id). Required. |

An episode id is in a finding's json, yaml or html report. Every format is built from the same
document, so no two of them can state different things.

A finding or episode report also carries the episode's [features](#features): a `features` block
in json and yaml, a `feature` table in csv, a table at the end of the html.

A dataset report holds:

- the dataset's settings and sizes, and which segment is still collecting;
- every segment: phase, start and end, rows, record ids, dropped events, degraded probes, hash,
  and whether it is sealed or pruned;
- the integrity check, run when the report is made: every sealed segment's rows, MAC and chain
  link, and that the chain ends at the dataset's hash. A failure is stated (`NOT VERIFIED` and the
  first segment that fails) and the rest of the report is still written. The segment being
  collected is not sealed yet, so the check does not cover it;
- the findings, newest first, up to 1000: each one's severity, title, lineage, facts with their
  evidence ids, reasons, verdict and grouped repeats. A finding's own report carries its graph,
  timeline and events.

A report that leaves findings out says so in its notes, also when they were cut to fit one
response from the daemon. The check reads every stored row while it holds the database, so on a
large dataset that is collecting, events wait meanwhile: a long check can show up as `store
backlog full` drops on the open segment. The command shows the check's progress.

The file is written with mode `0600` and owned by root, since a report discloses protected paths;
an existing regular file is replaced atomically. A symlink at `FILE` or at any folder on its path
is refused, so a planted link cannot redirect the root write.

## Models

The rules know a few attack shapes. The models know what is usual on this machine, so that something
unusual can be raised even when no rule describes it. They learn from a dataset's baseline. One more
model, the classifier, learns what attacks look like. A trained model does nothing until you load it.

```bash
sudo app-listener forensics model review laptop             # what stands out in the dataset's baseline?
sudo app-listener forensics model train laptop --name laptop-1 --exclude 'EPISODE'
sudo app-listener forensics model load laptop-1             # score new activity with it
```

A **snapshot** is a dataset up to one sealed segment, named by that segment's hash (or at least its
first 8 digits; `dataset ls` shows the newest one's). A dataset's name or id stands for its newest
sealed segment: `review` and `train` print the hash they used, and the model keeps it. A dataset that goes on collecting seals new segments, so to train on exactly
what you reviewed, pass the hash `review` printed.

Only the snapshot's baseline segments are used. End the baseline or stop the dataset first: a segment
still being written has no hash and is left out. Each row is checked against the sealed hash while it
is read, and if one doesn't match, the training fails and nothing is stored.

### Review before training

Whatever ran during the baseline is learned as normal, malware included. `model review` lists the
episodes that stand out most among the others (10, or `--top N`, at most 100): the id, the time, the
programs from the root of the process tree down, and why. It stores nothing.

```
0.9988  2026-12-01 10:02:11  EPISODE
        bash > node
        - /usr/bin/node CONNECT 203.0.113.0/24:443: never in the snapshot's other episodes
```

Rare is not malicious: a monthly backup is rare too. Look for what you don't recognize and pass its id
to `--exclude` (repeatable). The models then don't learn that episode, and its events don't count as
"seen before" for later ones. An id the snapshot doesn't have is an error. One command can span
several episodes, so exclude each one listed. If the rules raised a finding on an episode,
`report episode` shows it in full.

The same steps are in [`analyze`](#analyze) (`m`, then `t`) and on the window's
[Models tab](gui.md#models): review a dataset, tick what to leave out, name the model, train it, load it.

### What training does

Four models are fitted on what is normal: how rare each program, operation and object combination is; how likely each
sequence of operations is; and two (an isolation forest and a small autoencoder) on the
[features](#features) of an episode. The newest fifth of the collected time is not learned. It sets
the threshold, so that at most the dataset's alert budget (3 findings a day) would have been raised
over that time. `train` prints the threshold and that expected rate, then the rarest episodes it did
learn. The first tenth of the baseline, when everything was new, doesn't train the last two models.

Training also looks for **association rules**: what always happens together in an episode, such as
"when `git` runs `ssh`, `ssh` connects to port 22". A rule has one or two conditions and one
consequence. It must have held in at least 20 episodes and in 99% of those with its conditions, over
the whole baseline. The 100 strongest are kept, and `train` prints how many there are. They only
[explain](#scoring-new-activity) what the models raise, and don't change a score, the threshold or
the number of findings.

### Learning what attacks look like

The four models above only know what is unusual. An attack that does nothing new, such as a program
sending a key to a server it always talks to, passes them. The **classifier** is a small network that
learns to tell attacks from harmless episodes, from examples of both. `--attacks` chooses which:

| `--attacks` | Learns from |
|---|---|
| `both` (default) | The two below together. One of your verdicts counts as much as five scripted examples. |
| `scripted` | Attacks the daemon writes itself, usually some hundreds to a few thousand episodes. |
| `verdicts` | The findings you [marked](#findings) malicious or benign, in any dataset. `ignore-exe` marks are not used. |
| `none` | Nothing: no classifier. |

**Scripted attacks** are made from your own baseline: each takes an episode in which a program was
allowed to read a protected file, and continues it the way an attack would. So the program, the
files and the history are this machine's, and only the ending is invented. Nothing is run, no malware
is involved and no file is opened: a script only makes the records the collector would have stored.
The endings are:

- the secret sent to a server the program never used, to one it uses for something else, or to the one
  it already uses with that secret;
- a folder read in bulk and sent away, or the secrets of several programs collected by one;
- a copy put in a temporary folder, packed and sent;
- the secret handed to a shell or a download tool;
- the secret leaked in DNS lookups;
- attempts to read around the guard (ptrace, process memory, core dumps, file handles, io_uring,
  sendfile);
- a dropped program that tries protected files;
- a protected folder overwritten or emptied.

Sizes, encodings, delays, ports, paths and tools vary. A script only makes the records this machine's
recorder would: a program whose replies are not recorded gets none. Harmless endings (a usual connection, a first
contact, a helper program, a cache file, an update of the folder, one refused look, more files read)
are added the same way, so an episode doesn't look like an attack just because its ending is
invented. Only the part of the baseline that neither starts nor calibrates the model is used, and if no
program read a protected file in it, there are no scripted attacks and `train` says so.

What to expect:

- **It mostly recognizes attacks like the ones it was shown.** Measured on twelve simulated weeks of
  desktop use, with the default 3 findings a day (all five models together, and without the
  classifier):

  | Scripted attack | Raised | Without the classifier |
  |---|---|---|
  | The secret sent to a server the program never used | 98% | 90% |
  | ... to one it uses for something else | 98% | 70% |
  | ... to the one it already uses with that secret | 87% | 45% |
  | All eleven kinds | 99% | 92% |

  About 1% of the simulated ordinary episodes were raised too, and 9% of the harmless exchanges
  scripted with a server already used. Harmless things a program had never done (a new server, a new
  helper, the folder updated) are often raised, with the classifier or without. A simulation is more regular than a real
  machine: read these as what is hard and what is easy, not as a promise.
- **It can't read what is sent.** Only the time, the server and the size are recorded, never the content.
  A theft to the server that normally gets that secret's use, of a size normal there, looks like any other
  exchange and is missed.
- `train` prints how it did on kinds of attack left out of the training: how many it recognized, and how
  often it ranked an attack above a harmless episode (50 times in 100 is guessing).
- It needs at least 10 malicious and 10 benign examples, and must rank a left out attack above a harmless
  episode at least 70 times in 100. Otherwise the model is stored without a classifier, and `train`
  says why.
- It shares the alert budget with the other models, so it doesn't add findings a day. An attack
  probability under one in ten counts as nothing. Alone it raises `medium` at most.
- Your `benign` verdicts can only quiet the classifier, never the four other models or the rules.
- If an episode of the baseline belongs to a finding you marked malicious, `train` names it: it was
  learned as normal. Train again with that episode excluded.
- A finding the classifier raised says which attack its episode looks most like (a scripted one, or a
  finding of yours by number) and which features make it look so.

Some practical limits of training:

- A baseline collected by a version that recorded sends only from `send`, `sendto` and `sendmsg` lacks
  those of most Node and Go programs: a model trained on it finds them new. Collect a new baseline.
- It takes from seconds to a few minutes and up to about 2 GiB of memory, at low priority, in
  [a jailed worker](daemon.md#the-model-workers). Ctrl-C stops it and stores nothing. One review or
  training runs at a time. A dataset can go on collecting meanwhile.
- It needs at least 32 episodes to learn from and 20 to calibrate on. Under a day of baseline it
  warns: whatever that day didn't show will look unusual, and the expected rate is a guess. With
  the default budget of 3 findings a day it also warns under 1.7 days: the newest fifth is then too
  short to allow a single finding, so the threshold ends up at the highest score seen there and little
  is raised. A week of normal use is a better start.
- Past 200000 episodes to learn from or 50000 to calibrate on, a random subset is used, and `train`
  says so.
- Without `--name`, the model is named after the dataset and the snapshot. A name can't be reused.
- A model is stored only after a scoring worker has scored an episode with it.
- The model keeps the names of the programs, endpoints, domains and folders its rules expect, also after
  its dataset is removed.
- The same snapshot, exclusions and verdicts give the same model on the same machine and version, as long as
  what the daemon knows about the programs (whitelist state, placement) hasn't changed.

### Scoring new activity

```bash
sudo app-listener forensics model load laptop-1
sudo app-listener forensics model ls
```

`MODEL` is a model's name, or at least the first 8 digits of its hash. One model is loaded at a time;
loading another replaces it. It stays loaded across daemon restarts until `model unload`.

- **What is scored.** Every episode of the collecting dataset's detection phase that starts after the
  load. The baseline is never scored, and neither is what was recorded before the load.
- **What it is judged against.** The baseline the model learned from, without the episodes you
  excluded, whichever dataset is collecting. So the model's dataset must still exist, and
  `dataset rm` refuses it while the model is loaded. After a load or a daemon start the daemon reads
  and verifies that baseline in the background, which takes minutes for a week of activity;
  episodes wait meanwhile.
- **When.** Once an episode is over: about two minutes after a short command ends, and after its
  10 minute window for a program that keeps running. `dataset stop` also scores what is still open.
- **What it raises.** An episode above the threshold becomes a finding with source `model`, which
  lists each model's percentile and the strongest reasons, with the records behind them. Its
  severity is `medium` if the episode read a protected file or was denied something, else `low`:
  unusual is not malicious. If a rule raised a finding for the same activity, the scores and reasons
  are added to that one and its severity stays.
- **Broken rules.** Such a finding also names up to three association rules its episode broke, for
  example `/usr/bin/git EXEC /usr/bin/ssh, but no /usr/bin/ssh CONNECT 140.82.0.0/24:22: they came
  together in 412 of 415 cases in the model's 1200 training episodes`. A program that tried the
  missing thing in another way, or was denied it, does not break the rule. An episode that only breaks a
  rule raises nothing. A model trained before rules existed has none and works as before: train again
  to get them.
- **Repeats.** One finding per program and hour, like the rules. Later ones are counted on it, unless
  they are more severe: those raise their own. The program is the first one that touched the protected
  file or was denied, skipping those already ignored or reported so that they can't hide another. If
  none did, it is the one behind the first reason.
- **Episodes that can't be scored.** An episode that crashes the scorer, or takes too long, becomes a
  `low` finding that says so, since a program could try to hide that way.

`model ls` shows how many episodes the model put above its threshold in the last 7 days, next to how
many its calibration expects. Far more than expected means the baseline no longer matches how you use
the machine: collect a new one and train again. STATUS is one of:

| Status | Meaning |
|---|---|
| `not loaded` | Stored only. |
| `reading its baseline` | Loaded; episodes wait until the baseline is read. |
| `scoring` | Loaded and scoring. |
| `idle` | Loaded, but no detection activity is coming in (no dataset collects, or one is in its baseline). |
| `not scoring` | The scorer can't run now. The line below the table says why. The episodes are kept and tried again every minute; what is over 24 hours old by then is skipped, and `model ls` says so. |
| `unusable` | The stored model or its baseline doesn't verify, or belongs to another feature version. Nothing is scored. Unload it and train again. |

### What the models catch

An integration test (`TestForensics_ModelCatchesReplays`) trains a model on a scripted baseline and
replays a few attacks against it. In that baseline one whitelisted program reads an SSH key and
contacts two known endpoints, and an `ls` of the key's directory is denied now and then:

| Replay | Models | Rules |
|---|---|---|
| The baseline's own behavior (control) | silent | silent |
| The program stages and archives the key, sends it to a new endpoint, and its helper tries to read around the guard | caught | caught |
| `cat` of the key, denied | caught | silent |
| `open_by_handle_at` on the key, denied | caught | silent |
| The program pipes the key to `bash`, which sends it to a known endpoint | caught | caught |
| The program prints the key | caught | silent |
| The program sends the key itself to a known endpoint, with `write` | caught | silent |

The last one is the baseline's own sequence with other bytes in it: the same program reads the same file
and sends to the same endpoint. Only the size differs, so the
[classifier](#learning-what-attacks-look-like) catches it, and so does the autoencoder, since this
program otherwise always sends the same 6 bytes.

The baseline is half a minute of one program, far more regular than a real machine. Read the table as
which shapes of activity stand out, not as a detection rate.

## Features

The models score episodes, not raw events, so each episode is also described
as a fixed list of numbers: its **features**. A finding or episode report shows them, each with
its raw value (a count, bytes, milliseconds, a share) and the value a model reads (the log of a
count, so a burst does not dwarf everything else). The list is versioned (schema v2, 82 values);
a model records the version it was trained on and refuses any other.

| Group | What it measures |
|---|---|
| identity | whether a baseline exists; how long ago the baseline first saw the root's executable, or that it never did; the whitelist state of the executables that touched a resource (allowed, blocked, unlisted, confined); a superseded executable in the tree; one that root did not place, one in a home directory, one run from `/tmp` or `/dev/shm`, or one with no name (a memfd, or deleted after it ran); how rarely the root's parent executable started it during the baseline; the tree's depth and size; whether it runs as root or a system user |
| file | resources and guarded files touched; secret bytes and files read, and at what rate; the largest share of a resource's baseline files read at once; stats and directory listings; writes, renames, unlinks and maps in guarded trees; reads of a resource the executable never read in the baseline |
| denial | refusals in total and per bypass class (plain open, btrfs ioctl, open by handle, io_uring, ptrace, process memory, copy syscalls, raw block device, core dump); distinct classes; the most refusals within one second; suspect launches (`PRELOADED`, `LAUNCH`, `ARGV`) |
| network | connects and endpoints; endpoints new for this executable and new to every executable; bytes sent and received; DNS lookups and new names; ports outside 22, 53, 80, 443 and 853; connects to a guarded unix socket (an agent) |
| causal | the shortest time from a secret read to a contact, and whether it is exact; bytes sent within a minute of a read, and their ratio to the bytes read; how rarely, in the baseline, the program contacted that server after reading that folder, and sent about that much there; programs started after the first read, and whether one is a shell, interpreter, downloader, archiver or encoder; whether the deterministic rules match (new endpoint after a read, a staging write, an executable deleting itself) |

How they are computed:

- Identities are inode keys. A path only says where a file was when it ran.
- "New" and "rare" are judged against the baseline segments before the episode. Without a
  baseline, nothing is new, and the `has_baseline` value says so.
- No value depends on the time of day or the day of the week: only intervals between events.
- A value that may be missing has a `has_*` value next to it. A missing value is 0 with its
  `has_*` at 0, never a guess.
- Repeated events stored as one row count as many as they were.
- Whitelist state, placement and categories come from the running daemon when the report is
  made, not from when the episode happened. The whitelist state is read from the guards' own
  tables, so a binary that was replaced and demoted shows as blocked, not as whitelisted. "Root
  placed" is stated only when the executable's path still opens the same inode; otherwise it is
  unknown. Categories match known programs (`sh`, `python3`, `curl`, `tar`, `base64`, ...) by the
  inode root installed, never by name.

Schema v2 leaves out the terminal and cgroup a process ran in, which are not recorded yet. How likely
a sequence of operations is has no feature: one of the [models](#what-training-does) scores it.

## Limitations

What the collection can and can't see, beyond what [the daemon](daemon.md#forensics-collection)
lists:

- **Degraded segments.** A probe that would not attach is named on the segment (`dataset ls`,
  `stop`). Its events are missing from that segment, so a rule that needs them stays silent.
  `monitor: <probe>: no byte counts` means sizes are unknown there: byte claims (the staging-write
  rule) are not made, and a copy the guard denied is not told apart from a plain read.
- **Dropped events.** The count shown per segment includes the kernel probes' ring-buffer losses.
  A segment with drops may miss the very events a finding would rest on.
- **Sizes in the staging rule.** A read or write without a size (an end-of-file read, the guard's
  copy of the monitor's read) leaves the secret's size known when the same process has a sized
  record of that file; only a file whose records carry no size at all makes the size unknown.
- **DNS names.** A query's name is recorded when the watched program sends it to port 53 itself,
  with any call, up to the first 256 bytes of the message. Queries resolved over a local socket
  (`nss-resolve`), or sent over DNS over TLS or HTTPS carry no name. The name is the program's own:
  it is lowercased and any byte outside letters, digits, `-` and `_` is shown as `\DDD`; it is
  display only. A program tunnelling data out through DNS puts that data in the names, so a
  dataset can hold pieces of what it sent.
- **Whose read it was.** The staging and self-delete rules count a read by another process only when
  the secret could have been handed over: the reader started less than a second before the acting
  process or after it (`cat key | base64 > x`), it runs the same executable (a forked copy), or it read within a second
  of the acting process's start. A program that reads a secret, waits longer, and only then starts
  another program to write it out is not reported by these two rules. The "new endpoint" rule still
  counts every read in the process tree.
- **Self-delete.** An executable unlinking itself, or renaming a file over itself, after a secret
  read is reported. Moving it to another name is not a deletion and is not reported as one.
- **Copy syscalls.** The guard reports a denied `splice`, `sendfile` or `copy_file_range` (and an
  io_uring read) as a denied read. It counts as that bypass class only when the file monitor saw
  the same process's copy fail with `EPERM` on the same file.
- **Open by handle.** The guard reports a denied `open_by_handle_at` as a denied open. It counts as
  the "open by handle" class only when the file monitor saw the same process's handle open fail with
  `EPERM` on the same file. Where that probe can't attach, the segment is marked degraded with
  `monitor: open_by_handle_at` and the denial counts as a plain open.
- **Reading another process's memory.** A denied `process_vm_readv` counts as `ptrace`: the kernel
  asks the guard the same question for both. A denied `/proc/<pid>/mem` counts as process memory.
- **Event times.** Every record (guard, file monitor, network, lineage) takes its time from the
  kernel's stamp, so their order holds across buffers the daemon drains at different speeds, and an
  interval between two of them is exact. The guard stamps an access when it decides on it, the file
  monitor when the call returns. In a dataset recorded by an older version, guard events carry the
  time the daemon received them instead: one can appear up to a second after its process exited and
  still count toward it, and an interval involving one is shown as "about".
