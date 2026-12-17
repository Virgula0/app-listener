# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 614 files · ~1,887,599 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8032 nodes · 38432 edges · 267 communities (219 shown, 48 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3362 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `b4adfa97`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- CandidateDir
- IntegrationSuite
- buildOneGuard
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- Vault
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- openRoot
- github.com/charmbracelet/bubbles/textarea.Model
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- NetGuardEvent
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- editView
- pinstate_test.go
- FileTarget
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- GuardEvent
- mkdirs
- uninstallAll
- runView
- monitorUnitTest
- desktop.go
- os.File
- time.Time
- stdio
- Config
- fadeScroll
- NetGuard
- GuardInodeKey
- proto.go
- LibraryClosure
- TempBinary
- Network
- Finder
- runMonitor
- engine
- serve.go
- pathCache
- session
- Ledger
- IntegrationSuite
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- highlight_test.go
- NetEventType
- vaultfs.go
- Vault
- networkPage
- backend_test.go
- string
- TrustGuard
- codeedit.go
- codecheck/main.go
- disableCompetingAgents
- op
- wait
- .filterEvent
- migrate_test.go
- watchGroup
- daemon_multicall_test.go
- update/update.go
- safeio.go
- exe_supersede.h
- loginServer
- github.com/charmbracelet/bubbletea.Cmd
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- mutedText
- launch_probe.c
- README.md
- SelectOrphans
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- ConfinedEntry
- RunCmd
- Well-known bypass classes
- net_tester/main.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- mountTable
- Build & sign release assets (reusable workflow)
- buildTrustedSet
- TestMonitorUseCaseLifecycle
- User
- Monitor
- BrowserPolicy
- IntegrationSuite
- debouncer
- filevault.go
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- io/fs.FileInfo
- inet_connect.c
- install.sh
- sources.go
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- UI
- dialLiveSession
- trace-app-libs.sh
- IntegrationSuite
- Limitations
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- updatePage
- network-monitor mode
- uninstall subcommand
- classify
- Recorder
- gui/session.go
- Plan
- runNetworkGuard
- Gate
- bufio.Reader
- update_test.go
- fileedit_symlink_test.go
- fakeStore
- installPage
- IntegrationSuite
- IntegrationSuite
- RunWith
- sync.Mutex
- TrustGlob
- golang.org/x/sys/unix.Stat_t
- .populateWatchInodes
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- runGenKey
- selection_test.go
- auditGroupCoverage
- shell
- SampleContent
- wire.go
- checkRunningBinaryMatchesInstalled
- FileEvent
- Installation
- .FilterExistingWhitelist
- changelog.go
- newTestTarget
- recordFlow
- LockdownStatus
- plan_test.go
- go_pkg_crypto_sha256
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- NetworkMonitor
- hashCache
- SanitizeText
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- AdmitSelfInHandover
- maintainer/plan.go
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- sources
- RawTarget
- filevault_test.go
- .apply
- IntegrationSuite
- IntegrationSuite
- monitor
- liveSession
- IntegrationSuite
- hashFileShared
- ReadInstallCert
- EventType
- WithSuspectsFrom
- TestDuplicateDictKeyRefused
- Prereq
- IntegrationSuite
- process_vm_readv.c
- Binary
- Development
- launchKey
- Parse
- rcUser
- app-listener documentation
- parseKernelRelease
- netinject.c
- supersede_probe.c
- go_pkg_strings
- golang.org/x/sys/unix.Timespec
- parseDaemonEvents
- github.com/Virgula0/app-listener/tools/codecheck
- edit-protected
- bleedLayout
- .runEditorHarness
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- GenerateConf
- finishBinary
- IntegrationSuite
- main_test.go
- inode_dev.h
- MulticallError
- os.FileInfo
- binaryVetter
- network monitor: see what a program talks to
- netGuardModel
- lockAndDeprovision
- monitor: see what touches a path
- inodeChain
- changelog_test.go
- .Layout
- decryptStep
- WithBottomBar
- mustSubkey
- browserPolicy
- .eventTypeAllowed
- runLockdown
- find
- VouchedDevs
- tempGrantSetup
- harnessSuite
- bpfLsmListed

## God Nodes (most connected - your core abstractions)
1. `Config` - 165 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 109 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 71 edges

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

## Communities (267 total, 48 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 1 - "CandidateDir"
Cohesion: 0.04
Nodes (60): addManualDirectories(), groupCandidates(), pickDirectories(), pickFromCandidates(), TestGroupCandidates(), cleanOrphanedMetadata(), Candidate, catalogGroup (+52 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.10
Nodes (7): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.07
Nodes (38): buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor(), newSelfGuards(), selfProtectSpecs() (+30 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (97): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+89 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+14 more)

### Community 9 - "feed.go"
Cohesion: 0.08
Nodes (37): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+29 more)

### Community 10 - "Guard"
Cohesion: 0.04
Nodes (33): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), deferredBinary, exeRow, keptEntries, rootHandle (+25 more)

### Community 12 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 13 - "openRoot"
Cohesion: 0.26
Nodes (12): fdStat, rootSlot, openRoot(), physicalParent(), slotOf(), statAt(), statFD(), slotFixture() (+4 more)

### Community 14 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.09
Nodes (21): lineStyles, pos, viewportState, reposition(), fg(), baseStyle(), gutterLabel(), lineLen() (+13 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.12
Nodes (30): UIDResolver, NewUIDResolver(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI(), runTUI() (+22 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.03
Nodes (26): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+18 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), paneTitle(), sortNodes(), chownUser, dirEntry, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (59): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+51 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (19): newControlManager(), startControlManager(), makeReloadHandler(), controlManager, fakeDaemon, Resource, narrowInLockedVault(), GuardRepository (+11 more)

### Community 23 - "controlServer"
Cohesion: 0.13
Nodes (11): swapFile(), authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor (+3 more)

### Community 24 - "NetGuardEvent"
Cohesion: 0.09
Nodes (11): snapNetGuard, NetGuardEvent, NetworkGuardRepository, NetEngines, fakeGuard, fakeMonitor, fakeNet, fakeNetGuard (+3 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (24): actionGate, backendLink, configView, forwardForm, forwardView, installUI, protectedPage, recordReview (+16 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): rawExec(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, handButton, fileSize(), joinRel(), newCodeEntry(), relOf(), endedBanner()

### Community 32 - "pinstate_test.go"
Cohesion: 0.29
Nodes (14): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+6 more)

### Community 33 - "FileTarget"
Cohesion: 0.14
Nodes (10): Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps(), stopPumped() (+2 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (30): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+22 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (13): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), backend, backendOp (+5 more)

### Community 38 - "testing.T"
Cohesion: 0.01
Nodes (200): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+192 more)

### Community 39 - "GuardEvent"
Cohesion: 0.06
Nodes (11): holdHeadless(), HeadlessLine(), snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestDispatchWithoutOwnAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary() (+3 more)

### Community 40 - "mkdirs"
Cohesion: 0.13
Nodes (39): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+31 more)

### Community 41 - "uninstallAll"
Cohesion: 0.13
Nodes (24): deletePostBackups(), listBackups(), restoreBackups(), confirmKeyDeletion(), findCleanup(), offerBackupCleanup(), run(), runUninstall() (+16 more)

### Community 42 - "runView"
Cohesion: 0.05
Nodes (15): daemonPage, daemonState, logGrid, logHook, logLine, runHost, runView, journalLine() (+7 more)

### Community 44 - "desktop.go"
Cohesion: 0.07
Nodes (26): releaseBuild(), Run(), TestEveryInstallModeMapped(), buttonCursor, multiAnswer, stageItem, stageState, textAnswer (+18 more)

### Community 45 - "os.File"
Cohesion: 0.05
Nodes (63): openOrMakeDir(), scriptIdentity(), checkFreshDir(), openDirNoFollow(), renewDir(), heldRole, Multicall, MulticallKind (+55 more)

### Community 46 - "time.Time"
Cohesion: 0.05
Nodes (42): LockedError, sweepID, sweepMemo, Progress, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText() (+34 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "Config"
Cohesion: 0.03
Nodes (132): agentSocketEnv(), agentSocketPaths(), allowedEnv(), homeEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), TestAllowedEnvKeepsOnlyRootPlaced(), TestHomeEnvAllowsEachUsersOwnDirs() (+124 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (30): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+22 more)

### Community 50 - "NetGuard"
Cohesion: 0.05
Nodes (43): lsmHook, BinaryStat, syncBusBrokers(), TagRelayBus(), binaryStatOf(), KernelDev(), StatBinary(), StatBinaryFile() (+35 more)

### Community 51 - "GuardInodeKey"
Cohesion: 0.05
Nodes (40): inodeBatchFn, refusedReplacements, TestNearestRootClaims(), TestTieRank(), confineConnect(), dropAgentRole(), releasedRootOf(), ReleaseUnixRolesWithin() (+32 more)

### Community 52 - "proto.go"
Cohesion: 0.06
Nodes (29): entryOf(), Client, File, Progress, TrustItem, User, childEnv(), launch() (+21 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.07
Nodes (29): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+21 more)

### Community 54 - "TempBinary"
Cohesion: 0.06
Nodes (32): ensurePinStateFilePlaceholder(), ensurePlaceholder(), writeInPlace(), bootstrapSelfProtectPlaceholders(), readTempJournal(), stripTempJournal(), TestTempJournalRoundTripInPlace(), writeTempJournal() (+24 more)

### Community 55 - "Network"
Cohesion: 0.16
Nodes (5): netGuardPill(), clonePolicy(), NetExtra, NetPolicy, Network

### Community 56 - "Finder"
Cohesion: 0.16
Nodes (9): findButton, span, findAll(), Finder, lowerRunes(), newFindInput(), overlay(), runesEqual() (+1 more)

### Community 57 - "runMonitor"
Cohesion: 0.18
Nodes (11): MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runMonitor(), runTUI(), runNetworkMonitor() (+3 more)

### Community 58 - "engine"
Cohesion: 0.04
Nodes (25): engine, portOwner, resInfo, taintOwner, nextLabel(), TestDeliverLabelsCrossResourceProcessGates(), TestSetInspectorsBounded(), deleteInoKeys() (+17 more)

### Community 59 - "serve.go"
Cohesion: 0.07
Nodes (34): basicAuth(), configureWebSocket(), isInteractiveTerminal(), NewEventFanout(), newServeListener(), newServeServer(), parseResize(), readResizeLoop() (+26 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.11
Nodes (7): peerCred(), placeableAttributes(), TestPlaceableAttributes(), withSchema(), queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.06
Nodes (31): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+23 more)

### Community 63 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.09
Nodes (17): BtrfsLayout, fakeTypes, typeSource, sshConfigScan, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout() (+9 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "highlight_test.go"
Cohesion: 0.15
Nodes (16): Highlighter, lexerFor(), NewHighlighter(), shebangLexer(), editSession(), sampleGo(), TestDaemonConfTokens(), TestGutterKeepsTextColumnAligned() (+8 more)

### Community 68 - "NetEventType"
Cohesion: 0.08
Nodes (16): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), FormatAddr(), NetEventTypes(), Ntohs() (+8 more)

### Community 69 - "vaultfs.go"
Cohesion: 0.13
Nodes (23): DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), sameOwner(), inodeOf(), mustRead(), mustWrite(), openRootT() (+15 more)

### Community 70 - "Vault"
Cohesion: 0.15
Nodes (16): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), isFileVaultCiphertext(), isRegularFileTarget(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr() (+8 more)

### Community 71 - "networkPage"
Cohesion: 0.08
Nodes (15): binaryList, netGuardTab, networkPage, policyEditor, policyHooks, policyTab, watchTab, newPolicyTab() (+7 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.05
Nodes (30): statFunc, tempGrant, tempMaskOp, tempRow, trustHook, trustRows, ensureBtrfsLayout(), deleteResKeys() (+22 more)

### Community 75 - "codeedit.go"
Cohesion: 0.18
Nodes (27): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+19 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "disableCompetingAgents"
Cohesion: 0.19
Nodes (14): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), readAtNoFollow(), upsertUnitAt(), writeAtNoFollow() (+6 more)

### Community 78 - "op"
Cohesion: 0.15
Nodes (17): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+9 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "migrate_test.go"
Cohesion: 0.07
Nodes (32): offerLeftoverCleanup(), RemoveLeftover(), stripImmutableFlags(), swapInPlaintext(), TestCopyXattrsPreservesUserAttributes(), TestDecryptFileRefusesNonEncrypted(), TestDecryptFileSwappedAfterClassification(), TestDecryptMissingPath() (+24 more)

### Community 82 - "watchGroup"
Cohesion: 0.05
Nodes (75): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+67 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "update/update.go"
Cohesion: 0.13
Nodes (41): installHooks(), staged(), changelogText(), cumulativeChangelog(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions() (+33 more)

### Community 85 - "safeio.go"
Cohesion: 0.35
Nodes (10): seedPath(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend(), DescendCreateOwned(), DescendNoFollow(), mkdirAt() (+2 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.05
Nodes (37): markReady(), markReadyWithLogin(), noteReloadedSettings(), notifySystemdReady(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent() (+29 more)

### Community 88 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.06
Nodes (18): recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+10 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (63): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+55 more)

### Community 92 - "mutedText"
Cohesion: 0.06
Nodes (49): checkGrid, filesPage, handCheck, handCheckGroup, homePage, recordForm, newLogo(), newBinaryList() (+41 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "SelectOrphans"
Cohesion: 0.23
Nodes (16): appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors(), SelectOrphans() (+8 more)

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
Cohesion: 0.14
Nodes (14): procStats, statsSample, duration(), cpuTime(), humanBytes(), rssBytes(), New(), recv() (+6 more)

### Community 100 - "ConfinedEntry"
Cohesion: 0.17
Nodes (29): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+21 more)

### Community 101 - "RunCmd"
Cohesion: 0.05
Nodes (55): offerDaemonStart(), runDiffCatalog(), installGUI(), buildBinaryIfNeeded(), certifyInstall(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary() (+47 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "buildTrustedSet"
Cohesion: 0.06
Nodes (36): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+28 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.18
Nodes (12): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle(), TestMonitorUseCaseStartError() (+4 more)

### Community 111 - "User"
Cohesion: 0.18
Nodes (24): rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), appendRCBlock(), applyRC(), bunTargets(), EnsureBunLauncherEnv(), EnsureBunTmpDir() (+16 more)

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.24
Nodes (13): browserPolicyLabel(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies() (+5 more)

### Community 115 - "debouncer"
Cohesion: 0.33
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 116 - "filevault.go"
Cohesion: 0.24
Nodes (14): classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), openFileVaultWithMasterKey(), recoverFileInPlace(), rejectSidecarSymlink() (+6 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.18
Nodes (8): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "io/fs.FileInfo"
Cohesion: 0.22
Nodes (13): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+5 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "sources.go"
Cohesion: 0.19
Nodes (10): archiveMembers(), decompressed(), libDirDev(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem() (+2 more)

### Community 127 - "planUpdaters"
Cohesion: 0.13
Nodes (20): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+12 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.06
Nodes (45): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+37 more)

### Community 130 - "UI"
Cohesion: 0.09
Nodes (19): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), confirmUI, EditText() (+11 more)

### Community 131 - "dialLiveSession"
Cohesion: 0.06
Nodes (36): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), applyEdit(), editAgain() (+28 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "updatePage"
Cohesion: 0.11
Nodes (12): handRadioGroup, handSelect, installedBinary, latestRelease, updatePage, handCursor(), hashFile(), hashReader() (+4 more)

### Community 142 - "classify"
Cohesion: 0.19
Nodes (14): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+6 more)

### Community 143 - "Recorder"
Cohesion: 0.16
Nodes (15): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+7 more)

### Community 144 - "gui/session.go"
Cohesion: 0.11
Nodes (23): cleanupSessionEnv(), invokingHome(), readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), detectWM() (+15 more)

### Community 145 - "Plan"
Cohesion: 0.20
Nodes (7): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule, Extension

### Community 146 - "runNetworkGuard"
Cohesion: 0.12
Nodes (20): DrainUntilSignal(), runHeadless(), computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard() (+12 more)

### Community 147 - "Gate"
Cohesion: 0.12
Nodes (10): placedKey(), userGate, connectionGone(), Caller, Gate, Role, Listen(), TestConnectionGoneOnlyFromTheBus() (+2 more)

### Community 148 - "bufio.Reader"
Cohesion: 0.18
Nodes (13): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+5 more)

### Community 149 - "update_test.go"
Cohesion: 0.06
Nodes (32): downloadFile(), downloadReleaseFiles(), fetchReleases(), newerThanInstalled(), parseChecksum(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor() (+24 more)

### Community 150 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 152 - "installPage"
Cohesion: 0.11
Nodes (14): binSource, installAction, InstallMode, installPage, InstallRequest, Options, uninstallCard, UninstallHooks (+6 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "RunWith"
Cohesion: 0.16
Nodes (15): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+7 more)

### Community 156 - "sync.Mutex"
Cohesion: 0.12
Nodes (12): fyneLogFilter, newActivity(), newExeResolver(), guardRow(), TestRingKeepsNewest(), NewNetwork(), Counts, newRing() (+4 more)

### Community 157 - "TrustGlob"
Cohesion: 0.14
Nodes (13): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestParseGlobName() (+5 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (20): placedWalk, treeJudge, confineBelow(), inUserHome(), GlobSystemPlaced(), placedDir(), placedEntry(), placedFileStat() (+12 more)

### Community 162 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 163 - "runGenKey"
Cohesion: 0.22
Nodes (10): confirmMasterKeyOverwrite(), runGenKey(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 164 - "selection_test.go"
Cohesion: 0.16
Nodes (21): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+13 more)

### Community 165 - "auditGroupCoverage"
Cohesion: 0.22
Nodes (11): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+3 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (64): anyDaemonRunning(), fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog (+56 more)

### Community 167 - "SampleContent"
Cohesion: 0.11
Nodes (25): TestDaemonUnitWithMetadataOutput(), installFileAs(), installUnit(), upsertFile(), isInstallerSSHAgentUnit(), TestIsInstallerSSHAgentUnit(), TestDaemonUnitCmdPrintsBundledUnit(), SampleContent() (+17 more)

### Community 168 - "wire.go"
Cohesion: 0.17
Nodes (11): TestClientAuth(), TestSASL(), clientAuth(), sameDict(), sameEntries(), sameList(), serverAuth(), signatureField() (+3 more)

### Community 169 - "checkRunningBinaryMatchesInstalled"
Cohesion: 0.33
Nodes (7): checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled()

### Community 170 - "FileEvent"
Cohesion: 0.12
Nodes (6): snapMonitor, FileEvent, MonitorRepository, newFakeMonitorRepo(), fakeSource, fakeMonitorRepo

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - ".FilterExistingWhitelist"
Cohesion: 0.09
Nodes (22): IsScript(), TestIsScript(), confSafeMatch(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelist(), TestFilterExistingWhitelistGlob() (+14 more)

### Community 173 - "changelog.go"
Cohesion: 0.31
Nodes (10): newReleaseWindow(), releasesSince(), compareStableVersions(), latestTime(), newerThanStable(), parseStableVersion(), parseVerPart(), TestParseStableVersion() (+2 more)

### Community 174 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 175 - "recordFlow"
Cohesion: 0.15
Nodes (15): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+7 more)

### Community 176 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 177 - "plan_test.go"
Cohesion: 0.40
Nodes (12): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir() (+4 more)

### Community 178 - "go_pkg_crypto_sha256"
Cohesion: 0.30
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 182 - "linkView"
Cohesion: 0.43
Nodes (3): linkTarget(), entryKind, linkView

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 189 - "NetworkMonitor"
Cohesion: 0.15
Nodes (7): BinariesSummary(), TestBinariesSummary(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey(), NetworkMonitor

### Community 190 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 191 - "SanitizeText"
Cohesion: 0.04
Nodes (43): multicallAdmissible(), ownerPaths(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), drainEphemeral(), systemPatterns(), systemRule() (+35 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.15
Nodes (12): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns() (+4 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.08
Nodes (23): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `[inspectors]`, Installer placeholder (+15 more)

### Community 195 - "AdmitSelfInHandover"
Cohesion: 0.18
Nodes (18): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+10 more)

### Community 196 - "maintainer/plan.go"
Cohesion: 0.31
Nodes (7): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), opKind, walker

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "sources"
Cohesion: 0.21
Nodes (4): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), sources

### Community 201 - "RawTarget"
Cohesion: 0.31
Nodes (9): BuildEBPFTargets(), RawTarget, isSubDir(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets(), WarnIgnoredFlags() (+1 more)

### Community 202 - "filevault_test.go"
Cohesion: 0.29
Nodes (18): looksLikeFileVaultRecord(), inode(), TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsFileVaultRecordShape(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestStageRecoverySealsContentAndStaysInPlace(), TestUnlockFileInPlaceRecoversFromInterruptedTransform() (+10 more)

### Community 203 - ".apply"
Cohesion: 0.16
Nodes (7): Apply(), ProgressFunc, applier, ledgerOps, PlannedBinary, Store, vaultOps

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 207 - "liveSession"
Cohesion: 0.26
Nodes (8): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), eventsLabel(), forwardBinaries(), normalizedEvents(), runForward(), liveSession

### Community 209 - "hashFileShared"
Cohesion: 0.21
Nodes (9): binaryVerifyState, HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled() (+1 more)

### Community 210 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 211 - "EventType"
Cohesion: 0.06
Nodes (30): bpfGuardEvent, BusClient, BpfEvent, EventType, eventUnitTest, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), AttestBusClient() (+22 more)

### Community 212 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 213 - "TestDuplicateDictKeyRefused"
Cohesion: 0.19
Nodes (10): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header() (+2 more)

### Community 214 - "Prereq"
Cohesion: 0.29
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "Binary"
Cohesion: 0.21
Nodes (12): formatElapsed(), lines(), orNone(), pickBinaries(), pickLibs(), printBinary(), printRecording(), reviewRecording() (+4 more)

### Community 218 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 220 - "Parse"
Cohesion: 0.05
Nodes (60): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+52 more)

### Community 221 - "rcUser"
Cohesion: 0.18
Nodes (25): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), EnsureAddKeysToAgent(), EnsureSSHAgentEnv(), rcBlock(), rcTargets(), RemoveSSHAgentEnv(), SSHAgentEnvCurrent() (+17 more)

### Community 222 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 223 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "go_pkg_strings"
Cohesion: 0.11
Nodes (20): tempJournalRow, invalidPassword, recordTick, linkedFile, argvMatch, launchRule, trustEvent, btrfsIoctlFsInfoArgs (+12 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "GenerateConf"
Cohesion: 0.04
Nodes (90): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH() (+82 more)

### Community 239 - "finishBinary"
Cohesion: 0.19
Nodes (12): beyondEvents(), finishBinary(), isShellHelper(), newBinary(), noteWhitelisted(), opNames(), sortedKeys(), TestFileReadersStartDeselected() (+4 more)

### Community 241 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 242 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 244 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 245 - "binaryVetter"
Cohesion: 0.04
Nodes (62): CheckBPFLSM(), CheckEBPF(), newBinaryVetter(), openBinaryVetter(), backingDeviceUnion(), buildGuards(), catchLifecycleSignals(), loadDaemonConfig() (+54 more)

### Community 246 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 248 - "netGuardModel"
Cohesion: 0.26
Nodes (4): protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 249 - "lockAndDeprovision"
Cohesion: 0.21
Nodes (8): deprovisionKind, classifyDeprovision(), classifyDeprovisionErr(), applyRawKeyPolicy(), isDeprovisionBusy(), isDeprovisionMissing(), lockAndDeprovision(), modifiedContextWithSource()

### Community 250 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 251 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 252 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 255 - "decryptStep"
Cohesion: 0.22
Nodes (9): askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), TestExistingEncryptedDirsNilPaths(), TestExistingEncryptedDirsSkipsPlain(), ExistingEncryptedDirs() (+1 more)

### Community 256 - "WithBottomBar"
Cohesion: 0.31
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 257 - "mustSubkey"
Cohesion: 0.33
Nodes (8): newFileVaultAEAD(), openFileVault(), sealFileVault(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated(), TestOpenFileVaultRejectsTampering(), TestSealFileVaultNoncesNeverRepeat(), TestSealOpenFileVaultRoundTrip()

### Community 258 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 260 - "runLockdown"
Cohesion: 0.29
Nodes (8): configureDaemonLogging(), resolveConfigPath(), runLockdown(), dirIsRootOwnedSafe(), isBpffs(), mountBpffs(), ResolvePinBase(), TestDirIsRootOwnedSafe()

### Community 261 - "find"
Cohesion: 0.33
Nodes (7): Commands that stop working, candidates(), find(), findLeftovers(), TestFindLeftoversNeverBackups(), TestFindSmoke(), TestFindUnstattableResources()

### Community 262 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 263 - "tempGrantSetup"
Cohesion: 0.57
Nodes (7): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure()

### Community 265 - "bpfLsmListed"
Cohesion: 0.40
Nodes (6): bpfLsmListed(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 725 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **48 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `main_test.go`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.0431960049937578 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`, `app-listener documentation`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `CandidateDir` be split into smaller, more focused modules?**
  _Cohesion score 0.04300047778308648 - nodes in this community are weakly interconnected._
- **Why does `fileEditModel` connect `fileEditModel` to `go_pkg_strings`, `highlight_test.go`, `Vault`, `github.com/charmbracelet/bubbles/textarea.Model`, `fileedit_symlink_test.go`, `github.com/charmbracelet/bubbletea.Cmd`, `Finder`, `fileedit_model_test.go`?**
  _High betweenness centrality (0.015) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.09621621621621622 - nodes in this community are weakly interconnected._