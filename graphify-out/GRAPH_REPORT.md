# Graph Report - app-listener  (2026-12-14)

## Corpus Check
- 583 files · ~1,832,243 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7703 nodes · 35445 edges · 277 communities (205 shown, 72 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3156 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `2c476985`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- go_pkg_strings
- testing.T
- IntegrationSuite
- changelog.go
- catalogRefresher
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- BinaryEntry
- mkdirs
- Finder
- ConfinedEntry
- auth_test.go
- EventType
- GuardInodeKey
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- tabs.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- sync.Mutex
- maintainer/plan.go
- guard.bpf.c
- User
- .TestRecord_GuardParity
- wm.go
- updatePage
- cursor.go
- update_test.go
- .admitGated
- github.com/charmbracelet/bubbles/textarea.Model
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- RunCmd
- journal
- daemonconfig_test.go
- watchSet
- golang.org/x/sys/unix.Stat_t
- monitorUnitTest
- pinstate.go
- KernelDev
- RunWith
- stdio
- NetworkMonitor
- fadeScroll
- github.com/charmbracelet/bubbletea.Cmd
- protectedPage
- Client
- githubRelease
- codeedit.go
- .apply
- bufio.Reader
- fileedit_model_test.go
- engine
- IntegrationSuite
- newTestTarget
- recordFlow
- Ledger
- editView
- hashFileShared
- unix_connect.c
- IntegrationSuite
- sanitizeTerminalText
- auditAfterEdit
- parseDaemonEvents
- Vault
- rcUser
- backend_test.go
- fcntl
- FileTarget
- Binary
- codecheck/main.go
- NetGuard
- liveSession
- process_vm_readv.c
- Limitations
- buildOneGuard
- daemon.conf reference
- daemon_multicall_test.go
- Plan
- bpfstats/main.go
- exe_supersede.h
- loginServer
- policyEditor
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- Monitor
- netinject.c
- README.md
- Prereq
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- LibraryClosure
- os.File
- Well-known bypass classes
- Network
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- uninstallAll
- Build & sign release assets (reusable workflow)
- serve.go
- FileEvent
- TrustGuard
- planUpdaters
- runView
- IntegrationSuite
- safeio.go
- TestInstallCertRoundTrip
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- vaultfs.go
- IntegrationSuite
- WebSocket /ws client
- fyne.io/fyne/v2/widget.Label
- inet_connect.c
- install.sh
- compileGlobNames
- globBuilder
- make test-integration (rootful Docker suite)
- SelectOrphans
- fileID
- github.com/spf13/cobra.Command
- trace-app-libs.sh
- IntegrationSuite
- binaryVetter
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- .populateWatchInodes
- network-monitor mode
- uninstall subcommand
- session
- runNetworkMonitor
- RefreshCatalog
- secretJudge
- TestMonitorUseCaseLifecycle
- maintainerKeeper
- btrfsLayoutFrom
- Recorder
- filevault_test.go
- fakeStore
- inodeChain
- IntegrationSuite
- RetireHandover
- edit-protected
- io/fs.FileInfo
- .netIntegrityContainer
- Installation
- tempGrantSetup
- graphify-refresh.sh
- controlManager
- configedit_test.go
- GuardEvent
- BusClient
- feed.go
- shell
- ListUsers
- wire.go
- Candidate
- Gate
- IntegrationSuite
- IntegrationSuite
- os.FileInfo
- reloadOnce
- bpfLsmListed
- net_tester/main.go
- watchPattern
- checkRunningBinaryMatchesInstalled
- IntegrationSuite
- github.com/Virgula0/app-listener
- github.com/charmbracelet/bubbletea.Model
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- NewEventFanout
- newTestVetter
- Self-updating apps and the catalog
- NetEventType
- io.Writer
- writeWithin
- inspector_probe.c
- kernel-prof.sh
- IntegrationSuite
- pathCache
- VouchedDevs
- secureResources
- .runEditorHarness
- procstats.go
- classify
- monitor
- IntegrationSuite
- SecretStoreNotes
- Development
- runNetworkGuard
- fileedit_symlink_test.go
- dialLiveSession
- parseKernelRelease
- .awaitDaemonUpOrDead
- time.Time
- searchDirs
- app-listener documentation
- find_test.go
- .exeKeys
- deploy
- runBackend
- golang.org/x/sys/unix.Timespec
- supersede_probe.c
- IntegrationSuite
- launch_probe.c
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- fakeGuardRepo
- taint_victim.c
- mutedText
- MulticallError
- Troubleshooting
- github.com/stretchr/testify/suite.Suite
- GenerateConf
- gui/session.go
- IntegrationSuite
- DiscoverInfraBinaries
- Choice
- formatEntry
- TestCleanRel
- snapGuard
- snapNetGuard
- inode_dev.h
- table.go
- monitor: see what touches a path
- Guard
- network monitor: see what a program talks to
- layout.go
- absPath
- .eventTypeAllowed
- Config
- netGuardModel
- UI

## God Nodes (most connected - your core abstractions)
1. `Config` - 157 edges
2. `Guard` - 126 edges
3. `Load()` - 101 edges
4. `absPath()` - 99 edges
5. `shell` - 97 edges
6. `IntegrationSuite` - 83 edges
7. `writeConfig()` - 79 edges
8. `fileEditModel` - 77 edges
9. `User` - 75 edges
10. `engine` - 69 edges

## Surprising Connections (you probably didn't know these)
- `Modes` --references--> `monitor()`  [INFERRED]
  docs/README.md → integrationtests/secret_probe/main.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `eBPF at three levels` --references--> `monitor()`  [INFERRED]
  docs/how-it-works.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (277 total, 72 thin omitted)

### Community 0 - "go_pkg_strings"
Cohesion: 0.09
Nodes (22): tempJournalRow, Progress, User, invalidPassword, recordTick, linkedFile, argvMatch, launchRule (+14 more)

### Community 1 - "testing.T"
Cohesion: 0.02
Nodes (171): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestAwaitStartupOrSignalAbortsAndLocksDown(), TestAwaitStartupOrSignalAbortWithFailedStartup() (+163 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "changelog.go"
Cohesion: 0.10
Nodes (25): newChangelogModel(), rel(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog(), TestNewChangelogModelViewContainsTitleAndNotes() (+17 more)

### Community 4 - "catalogRefresher"
Cohesion: 0.15
Nodes (8): drain(), newCatalogRefresher(), readEvents(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), catalogRefresher, debouncer

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "IntegrationSuite"
Cohesion: 0.21
Nodes (6): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 8 - "BinaryEntry"
Cohesion: 0.05
Nodes (31): addErrKind, Mode, ReplacementCheck, BinaryEntry, TestWithChmodDropWriteNeedsReadOnly(), canonicalPaths(), classifyAddErr(), commMatchesGuardedBinary() (+23 more)

### Community 9 - "mkdirs"
Cohesion: 0.12
Nodes (38): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor(), TestWatchSetOverflowRescansAndRebuilds() (+30 more)

### Community 10 - "Finder"
Cohesion: 0.16
Nodes (9): findButton, span, findAll(), Finder, lowerRunes(), newFindInput(), overlay(), runesEqual() (+1 more)

### Community 11 - "ConfinedEntry"
Cohesion: 0.21
Nodes (22): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+14 more)

### Community 12 - "auth_test.go"
Cohesion: 0.15
Nodes (35): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+27 more)

### Community 13 - "EventType"
Cohesion: 0.05
Nodes (25): selfEventsFor(), exeRow, TempBinary, tempGrant, tempMaskOp, TemporaryGrant, tempRow, TempRule (+17 more)

### Community 14 - "GuardInodeKey"
Cohesion: 0.06
Nodes (41): fdStat, portOwner, refusedReplacements, rootSlot, physicalParent(), slotOf(), statAt(), statFD() (+33 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.08
Nodes (38): ServeConfig, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), drainEphemeral(), newDaemonModel(), runDaemonUI(), runHeadless() (+30 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (71): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+63 more)

### Community 18 - "tabs.go"
Cohesion: 0.05
Nodes (13): clickPanel, navItem, navItemRenderer, tabBar, tabButton, tabButtonRenderer, tabItem, TestTabBarShowsOnlySelectedPage() (+5 more)

### Community 19 - "fileEditModel"
Cohesion: 0.09
Nodes (11): clipLabel(), humanSize(), listEntries(), paneTitle(), sortNodes(), chownUser, dirEntry, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.13
Nodes (53): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+45 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (15): ownerPaths(), fakeDaemon, findResource(), Resource, GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf() (+7 more)

### Community 23 - "sync.Mutex"
Cohesion: 0.14
Nodes (11): swapFile(), authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor (+3 more)

### Community 24 - "maintainer/plan.go"
Cohesion: 0.06
Nodes (51): SystemTrusted(), clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath() (+43 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (101): exe_refused(), inode_dev(), add_inode_to_guard(), admit_port(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+93 more)

### Community 26 - "User"
Cohesion: 0.04
Nodes (96): askBunTmpdirUsers(), bunEntryConfigured(), bunLaunchers(), bunLaunchersFor(), gatherPerUserSetup(), setupBunTmpdir(), claudeConfigured(), claudePolicyLabel() (+88 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "updatePage"
Cohesion: 0.21
Nodes (6): installedBinary, latestRelease, updatePage, readInstalled(), boolIndex(), isPreRelease()

### Community 30 - "cursor.go"
Cohesion: 0.07
Nodes (24): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+16 more)

### Community 31 - "update_test.go"
Cohesion: 0.07
Nodes (31): downloadFile(), fetchRelease(), fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor() (+23 more)

### Community 32 - ".admitGated"
Cohesion: 0.14
Nodes (6): placedKey(), Caller, Role, placeableAttributes(), TestLearnKeyringFromFirstReply(), TestPlaceableAttributes()

### Community 33 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.10
Nodes (18): lineStyles, pos, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle() (+10 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (32): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+24 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (14): checkSecret(), checkTrustLine(), trustRows(), File, TrustItem, backend, backendOp, backendState (+6 more)

### Community 38 - "RunCmd"
Cohesion: 0.05
Nodes (57): offerDaemonStart(), runDiffCatalog(), installGUI(), buildBinaryIfNeeded(), certifyInstall(), ensureInstalledBinary(), installBinaryOnly(), markInstallComplete() (+49 more)

### Community 39 - "journal"
Cohesion: 0.13
Nodes (7): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal, NetGuardConfig

### Community 40 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (90): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+82 more)

### Community 41 - "watchSet"
Cohesion: 0.19
Nodes (8): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 42 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.06
Nodes (39): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+31 more)

### Community 44 - "pinstate.go"
Cohesion: 0.06
Nodes (45): configureDaemonLogging(), confirmMasterKeyOverwrite(), resolveConfigPath(), runGenKey(), runLockdown(), runOneShotMode(), ensurePinStateFilePlaceholder(), ensurePlaceholder() (+37 more)

### Community 45 - "KernelDev"
Cohesion: 0.10
Nodes (26): BinaryStat, syncBusBrokers(), TagRelayBus(), binaryStatOf(), KernelDev(), StatBinary(), StatBinaryFile(), BtrfsDevices() (+18 more)

### Community 46 - "RunWith"
Cohesion: 0.13
Nodes (17): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+9 more)

### Community 48 - "NetworkMonitor"
Cohesion: 0.11
Nodes (9): snapNetMonitor, NetEvent, BinariesSummary(), TestBinariesSummary(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey() (+1 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (16): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newFadeScroll(), newTestFadeScroll(), settle() (+8 more)

### Community 50 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.09
Nodes (10): recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+2 more)

### Community 51 - "protectedPage"
Cohesion: 0.05
Nodes (26): backendLink, configView, forwardForm, forwardView, installUI, protectedPage, recordReview, recordView (+18 more)

### Community 52 - "Client"
Cohesion: 0.09
Nodes (14): Client, childEnv(), launch(), Start(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines(), Reader (+6 more)

### Community 53 - "githubRelease"
Cohesion: 0.21
Nodes (19): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), tags(), TestReleasesSince(), compareStableVersions(), filterChannel() (+11 more)

### Community 54 - "codeedit.go"
Cohesion: 0.18
Nodes (28): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+20 more)

### Community 55 - ".apply"
Cohesion: 0.12
Nodes (13): Apply(), Outcome, ProgressFunc, TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan() (+5 more)

### Community 56 - "bufio.Reader"
Cohesion: 0.12
Nodes (18): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+10 more)

### Community 57 - "fileedit_model_test.go"
Cohesion: 0.19
Nodes (26): newFileEditModel(), RunFileEditor(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChownFlow() (+18 more)

### Community 58 - "engine"
Cohesion: 0.03
Nodes (44): engine, inodeBatchFn, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), nextLabel(), TestDeliverLabelsCrossResourceProcessGates() (+36 more)

### Community 59 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 60 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 61 - "recordFlow"
Cohesion: 0.14
Nodes (15): encryptBlocker(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickEncryption(), pickLibs() (+7 more)

### Community 62 - "Ledger"
Cohesion: 0.06
Nodes (26): Row, candidates(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[launch_rules]`, applySchema() (+18 more)

### Community 63 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, handButton, Entry, fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 64 - "hashFileShared"
Cohesion: 0.27
Nodes (8): HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled(), unchangedSince()

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "sanitizeTerminalText"
Cohesion: 0.06
Nodes (31): formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), listenForGuardEvents(), tickGuardStats(), appendCapped(), clipToWidth() (+23 more)

### Community 68 - "auditAfterEdit"
Cohesion: 0.15
Nodes (13): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditTree(), coveredByWatch(), relOrPath(), TestAuditTree() (+5 more)

### Community 69 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 70 - "Vault"
Cohesion: 0.11
Nodes (23): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr() (+15 more)

### Community 71 - "rcUser"
Cohesion: 0.12
Nodes (38): rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), applyRC(), bunTargets(), EnsureAddKeysToAgent(), EnsureBunLauncherEnv(), ensureRCBlock() (+30 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - "FileTarget"
Cohesion: 0.10
Nodes (13): filesPage, Target, guardPill(), newFilesPage(), Files, FileSpec, FileTarget, Policy (+5 more)

### Community 75 - "Binary"
Cohesion: 0.13
Nodes (19): pickBinaries(), beyondEvents(), Classify(), finishBinary(), Binary, Recording, isShellHelper(), newBinary() (+11 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "NetGuard"
Cohesion: 0.09
Nodes (12): foreignPinnedLink(), PumpRingbuf(), reasonText(), judgePasses(), parseProcs(), TestJudgePasses(), TestParseProcs(), TestReasonText() (+4 more)

### Community 78 - "liveSession"
Cohesion: 0.13
Nodes (17): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), confirmUserPlaced(), displayEntries(), eventsLabel(), forwardBinaries() (+9 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.40
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 80 - "Limitations"
Cohesion: 0.10
Nodes (28): deletePostBackups(), listBackups(), restoreBackups(), offerBackupCleanup(), TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write (+20 more)

### Community 81 - "buildOneGuard"
Cohesion: 0.07
Nodes (43): buildOneGuard(), eventFilterOptions(), systemPatterns(), systemRule(), TestEventFilterOptions(), newSelfGuards(), selfProtectSpecs(), startSelfGuard() (+35 more)

### Community 82 - "daemon.conf reference"
Cohesion: 0.10
Nodes (20): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+12 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "Plan"
Cohesion: 0.20
Nodes (6): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule

### Community 85 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.20
Nodes (15): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork(), exe_stamp_free() (+7 more)

### Community 87 - "loginServer"
Cohesion: 0.09
Nodes (21): hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir(), plantSentinel(), runtimePathsFor() (+13 more)

### Community 88 - "policyEditor"
Cohesion: 0.13
Nodes (11): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), confirmWarnings() (+3 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.06
Nodes (54): binaryLaunchRules(), launchRulesByPath(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), ShortOpts, argvEntry, applyLaunchRule(), envName() (+46 more)

### Community 92 - "Monitor"
Cohesion: 0.15
Nodes (6): NewMonitor(), putBtrfsLayout(), RealFileEngines(), exeKey, Monitor, watchedInode

### Community 93 - "netinject.c"
Cohesion: 0.12
Nodes (15): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme(), do_connect() (+7 more)

### Community 95 - "Prereq"
Cohesion: 0.18
Nodes (7): confirmRunPrereq(), classifySetupError(), TestClassifySetupErrorGeneric(), TestClassifySetupErrorNotSetup(), TestClassifySetupErrorNotSupported(), Prereq, fakeVault

### Community 96 - "check-compatibility.sh"
Cohesion: 0.38
Nodes (11): fail(), load_config(), lsm_bpf_instructions(), note(), pass(), read_config(), require_config(), section() (+3 more)

### Community 97 - "BPF verifier 1M-insn complexity budget"
Cohesion: 0.20
Nodes (8): PR vs base verifier cost comparison, Verifier gate workflow, bpf_loop() helper, tools/bpfstats verifier cost tool, static __noinline BPF-to-BPF helpers with args struct, rename-over-guarded-file bypass, xres_move cross-resource move POC, Kernel floor (5.8 / 5.10 / 5.17)

### Community 98 - "Inode-based (dev:ino) executable identity"
Cohesion: 0.18
Nodes (7): CheckBPFLSM preflight, internal/infrastructure shared eBPF kernel, Ports & adapters layering (cmd -> usecase -> repository -> engines), jit_provenance ledger (guard_jit_origin), daemon --check / --verifier-only preflight, guard mode (LSM whitelist/blacklist), network-guard mode

### Community 99 - "time.Duration"
Cohesion: 0.11
Nodes (15): procStats, statsSample, duration(), formatAgo(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 100 - "LibraryClosure"
Cohesion: 0.12
Nodes (17): hostView(), LibraryClosure(), mountVouchesOwnership(), rootOwnedInode(), rootOwnedSafe(), TestLibraryClosureRejectsUserWritableOriginDir(), runsNatively(), skipWithoutHostRoot() (+9 more)

### Community 101 - "os.File"
Cohesion: 0.03
Nodes (78): multicallAdmissible(), scriptIdentity(), checkFreshDir(), openDirNoFollow(), renewDir(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome() (+70 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "Network"
Cohesion: 0.08
Nodes (13): binaryList, newBinaryList(), netGuardPill(), NetworkGuardRepository, newExeResolver(), guardRow(), clonePolicy(), NetEngines (+5 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.20
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "uninstallAll"
Cohesion: 0.14
Nodes (17): releaseBuild(), Run(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), removeKeyAndEmptyDir(), removeMasterKey() (+9 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "serve.go"
Cohesion: 0.09
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 110 - "FileEvent"
Cohesion: 0.12
Nodes (6): snapMonitor, FileEvent, MonitorRepository, newFakeMonitorRepo(), fakeSource, fakeMonitorRepo

### Community 111 - "TrustGuard"
Cohesion: 0.05
Nodes (29): argvMatches, lsmHook, TrustedDir, TrustGuard, trustHook, trustRows, checkBtrfsKeys(), ensureBtrfsLayout() (+21 more)

### Community 112 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 113 - "runView"
Cohesion: 0.08
Nodes (10): logGrid, logHook, logLine, runView, stageItem, stageState, logRow(), logStyle() (+2 more)

### Community 115 - "safeio.go"
Cohesion: 0.21
Nodes (15): readAtNoFollow(), upsertUnitAt(), writeAtNoFollow(), invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), createOwned(), AtomicWriteAt() (+7 more)

### Community 116 - "TestInstallCertRoundTrip"
Cohesion: 0.33
Nodes (7): RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath(), WriteInstallCert()

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "vaultfs.go"
Cohesion: 0.09
Nodes (26): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent(), IsOctalMode(), Open(), ParseMode() (+18 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.04
Nodes (16): appTheme, binaryRow, daemonPage, iconTile, iconTileRenderer, panel, panelRenderer, pill (+8 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "compileGlobNames"
Cohesion: 0.17
Nodes (9): GlobChild, statFunc, compileGlobNames(), globText(), resolveBits(), resolveChildren(), statKey(), TestCompileGlobNames_RepeatedPatternOrsBits() (+1 more)

### Community 127 - "globBuilder"
Cohesion: 0.13
Nodes (14): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestParseGlobName() (+6 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

### Community 131 - "github.com/spf13/cobra.Command"
Cohesion: 0.07
Nodes (39): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+31 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "binaryVetter"
Cohesion: 0.05
Nodes (43): newBinaryVetter(), openBinaryVetter(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched() (+35 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "session"
Cohesion: 0.13
Nodes (7): connectionGone(), peerCred(), TestConnectionGoneOnlyFromTheBus(), readFrame(), queued, senderQueue, session

### Community 143 - "runNetworkMonitor"
Cohesion: 0.16
Nodes (7): runNetworkMonitor(), runTUI(), NetworkMonitorRepository, NewNetModel(), NetworkMonitorUseCase, NewNetworkMonitorUseCase(), StreamUseCase

### Community 144 - "RefreshCatalog"
Cohesion: 0.08
Nodes (28): logRefreshChange(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange(), applyLiveRefresh() (+20 more)

### Community 145 - "secretJudge"
Cohesion: 0.16
Nodes (8): secretJudge, SecretScope, SecretMatch, SecretService, parseSecretMatch(), TestSecretMatch(), LiveGuardAt(), Scope

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.13
Nodes (14): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+6 more)

### Community 147 - "maintainerKeeper"
Cohesion: 0.13
Nodes (16): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), grantNewBinaries() (+8 more)

### Community 148 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 149 - "Recorder"
Cohesion: 0.15
Nodes (15): Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start(), record(), TestMonitorTargetsNameFilesByAbsolutePath() (+7 more)

### Community 150 - "filevault_test.go"
Cohesion: 0.08
Nodes (51): ensureRecoverySidecar(), decryptDirectories(), TestDecryptDirectoriesEmpty(), classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath() (+43 more)

### Community 152 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 154 - "RetireHandover"
Cohesion: 0.23
Nodes (14): handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames(), TestHandoverFindsOnlyTheMarkedGeneration(), TestHandoverNoneOrAmbiguous(), touchPins() (+6 more)

### Community 155 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 156 - "io/fs.FileInfo"
Cohesion: 0.31
Nodes (10): copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt(), copyTreeRoot(), fchownFromInfo(), futimesFromInfo(), readDirNames() (+2 more)

### Community 158 - "Installation"
Cohesion: 0.15
Nodes (13): Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags, Installation (+5 more)

### Community 159 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 161 - "controlManager"
Cohesion: 0.29
Nodes (3): newControlManager(), startControlManager(), controlManager

### Community 162 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 163 - "GuardEvent"
Cohesion: 0.12
Nodes (15): bpfGuardEvent, GuardEvent, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestDispatchWithoutOwnAllowedEvents(), TestLocalizePaths(), decodeGuardEvent(), fsGateLabel() (+7 more)

### Community 164 - "BusClient"
Cohesion: 0.27
Nodes (7): BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity()

### Community 165 - "feed.go"
Cohesion: 0.05
Nodes (40): actionBar, counterStrip, eventFeed, feedAction, feedSpec, networkPage, processView, procSpec (+32 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (55): fakeLink, homePage, pageDef, pageID, reel, resizeWatch, runHost, shell (+47 more)

### Community 167 - "ListUsers"
Cohesion: 0.13
Nodes (14): TestPickEncryptedDirSingleSkipsPicker(), chooseResource(), pickDir(), pickEncryptedDir(), runOfflineEdit(), newRecordFlow(), askDecrypt(), decryptStep() (+6 more)

### Community 168 - "wire.go"
Cohesion: 0.18
Nodes (14): dictFrame(), TestDuplicateDictKeyRefused(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header(), sameDict() (+6 more)

### Community 169 - "Candidate"
Cohesion: 0.05
Nodes (48): appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), editConfig(), groupCandidates() (+40 more)

### Community 170 - "Gate"
Cohesion: 0.31
Nodes (4): Gate, Listen(), Bus, Judge

### Community 173 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 174 - "reloadOnce"
Cohesion: 0.05
Nodes (45): backingDeviceUnion(), buildGuards(), loadDaemonConfig(), makeReloadHandler(), markReady(), markReadyWithLogin(), noteReloadedSettings(), notifySystemdReady() (+37 more)

### Community 175 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 176 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 177 - "watchPattern"
Cohesion: 0.36
Nodes (7): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), watchPattern, `[inspectors]`

### Community 178 - "checkRunningBinaryMatchesInstalled"
Cohesion: 0.40
Nodes (5): checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), sameContent(), TestCheckRunningBinaryMatchesInstalled()

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "NewEventFanout"
Cohesion: 0.28
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 191 - "newTestVetter"
Cohesion: 0.12
Nodes (24): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+16 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "NetEventType"
Cohesion: 0.12
Nodes (16): NetEventType, NetRecord, eventsOrAll(), FormatAddr(), NetEventTypes(), Ntohs(), ParseNetEventType(), WithSuspectsFrom() (+8 more)

### Community 194 - "io.Writer"
Cohesion: 0.11
Nodes (14): formatElapsed(), orNone(), printBinary(), printRecording(), confirmAll(), describe(), record(), TestProgressReader() (+6 more)

### Community 196 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 201 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 202 - "secureResources"
Cohesion: 0.27
Nodes (7): encryptDirectories(), secureResources(), verifyEncryptionState(), resolveFilesystemPrereqs(), harnessSuite, EnsureSystemSetup(), isKernelAtLeast54()

### Community 204 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 205 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - "SecretStoreNotes"
Cohesion: 0.43
Nodes (6): gitCredentialHelpers(), readOwnedRegular(), SecretStoreNotes(), TestReadOwnedRegular_RefusesSymlinkAndOtherOwner(), TestSecretStoreNotes(), WarnSecretStores()

### Community 210 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 211 - "runNetworkGuard"
Cohesion: 0.07
Nodes (37): DrainUntilSignal(), BuildEBPFTargets(), CheckBPFLSM(), CheckEBPF(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag() (+29 more)

### Community 212 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 213 - "dialLiveSession"
Cohesion: 0.11
Nodes (20): TestValidatePassword(), ValidatePassword(), dialLiveSession(), applyEdit(), checkAndApply(), editAgain(), fetchConfig(), putConfig() (+12 more)

### Community 214 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 216 - "time.Time"
Cohesion: 0.19
Nodes (8): LockedError, sweepID, sweepMemo, TrustRow, snapTrustRows(), trustDetails(), InstallCert, ReadInstallCert()

### Community 217 - "searchDirs"
Cohesion: 0.18
Nodes (10): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), resolveSoname() (+2 more)

### Community 218 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 219 - "find_test.go"
Cohesion: 0.18
Nodes (20): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+12 more)

### Community 221 - "deploy"
Cohesion: 0.12
Nodes (29): installHooks(), staged(), archAssets(), assetsFor(), checkUpdatePreconditions(), deploy(), downloadAndVerify(), downloadReleaseFiles() (+21 more)

### Community 223 - "runBackend"
Cohesion: 0.13
Nodes (15): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), anyDaemonRunning(), sysStatus (+7 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 228 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 234 - "mutedText"
Cohesion: 0.05
Nodes (44): actionGate, binSource, checkGrid, handCheck, installAction, installPage, multiAnswer, recordForm (+36 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 237 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 238 - "GenerateConf"
Cohesion: 0.03
Nodes (111): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), askEncryption(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic() (+103 more)

### Community 239 - "gui/session.go"
Cohesion: 0.20
Nodes (15): ancestorEnv(), invokingHome(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField(), TestDisplayValue() (+7 more)

### Community 241 - "DiscoverInfraBinaries"
Cohesion: 0.33
Nodes (6): DiscoverInfraBinaries(), infraFromRunning(), runningExecutables(), pathIsRunning(), TestDiscoverInfraBinaries(), TestInfraFromRunning()

### Community 242 - "Choice"
Cohesion: 0.50
Nodes (3): MultiSelectKeymap(), Choice, MultiSelect()

### Community 243 - "formatEntry"
Cohesion: 0.50
Nodes (3): formatEntry(), sortedKeys(), sortStrings()

### Community 248 - "table.go"
Cohesion: 0.19
Nodes (7): TestForwardFlagSurface(), bleedLayout, cell, column, dataTable, TestUnchangedPerShared(), newDataTable()

### Community 249 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 250 - "Guard"
Cohesion: 0.04
Nodes (27): binaryVerifyState, deferredBinary, keptEntries, rootHandle, supersededBinary, openRoot(), TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+19 more)

### Community 252 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 254 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 256 - "absPath"
Cohesion: 0.05
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite, launchCase, absPath() (+4 more)

### Community 257 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "Config"
Cohesion: 0.05
Nodes (85): sameConfig(), auditGroupCoverage(), findResource(), groupWatchPaths(), watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective() (+77 more)

### Community 274 - "netGuardModel"
Cohesion: 0.26
Nodes (4): protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 279 - "UI"
Cohesion: 0.07
Nodes (31): nextConfig(), showChangelog(), channelOf(), confirmUpdate(), isTerminal(), Latest(), RunWith(), TestConfirmUpdateRoutesToActiveUI() (+23 more)

## Knowledge Gaps
- **34 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener`, `github.com/Virgula0/app-listener/tools/codecheck` (+29 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 761 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **72 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `.netIntegrityContainer`?**
  _High betweenness centrality (0.046) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _34 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `go_pkg_strings` be split into smaller, more focused modules?**
  _Cohesion score 0.08906376356581246 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `app-listener documentation`, `secret_probe/main.go`, `Installation`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._
- **Should `testing.T` be split into smaller, more focused modules?**
  _Cohesion score 0.017013353877760658 - nodes in this community are weakly interconnected._
- **Why does `backend` connect `Message` to `go_pkg_strings`, `time.Duration`, `auditAfterEdit`, `Vault`, `backend_test.go`, `liveSession`, `TestCleanRel`, `Client`, `Resource`, `sync.Mutex`, `vaultfs.go`, `recordFlow`, `runBackend`?**
  _High betweenness centrality (0.022) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._