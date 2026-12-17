# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 607 files · ~1,877,650 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7951 nodes · 38013 edges · 253 communities (210 shown, 43 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3309 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `d410f904`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- FileTarget
- IntegrationSuite
- buildOneGuard
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- CandidateDir
- render.go
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- desktop_test.go
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- editView
- GenerateConf
- migrate_test.go
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- GuardEvent
- mkdirs
- sync.Mutex
- Network
- monitorUnitTest
- installPage
- TrustGuard
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- listFacultatives
- fadeScroll
- NetGuard
- vaultfs.go
- proto.go
- LibraryClosure
- fakeGuardRepo
- Candidate
- journal
- github.com/charmbracelet/bubbles/textarea.Model
- GuardInodeKey
- Serve
- pathCache
- session
- Ledger
- EventType
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- time.Time
- NetEventType
- Limitations
- Vault
- binaryList
- backend_test.go
- string
- RefreshSection
- codeedit.go
- codecheck/main.go
- Gate
- op
- wait
- .filterEvent
- disableCompetingAgents
- pinstate_test.go
- daemon_multicall_test.go
- newTestTarget
- reloadOnce
- inode_dev
- loginServer
- secretJudge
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
- os.FileInfo
- os.File
- Well-known bypass classes
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- NetGuardEvent
- Build & sign release assets (reusable workflow)
- Vault
- updatePage
- runOfflineEdit
- Monitor
- BrowserPolicy
- IntegrationSuite
- BinaryRule
- verdict
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- runView
- inet_connect.c
- install.sh
- BinaryEntry
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- runNetworkMonitor
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- Backup
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- safeio.go
- network-monitor mode
- uninstall subcommand
- bleedLayout
- classify
- fetchReleases
- batchInodeRows
- TestMonitorUseCaseLifecycle
- PathCovered
- NewDumpHook
- update_test.go
- SampleContent
- fakeStore
- hashCache
- IntegrationSuite
- IntegrationSuite
- .populateWatchInodes
- tempGrantSetup
- UI
- golang.org/x/sys/unix.Stat_t
- editauth_test.go
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- pinAnchored
- selection_test.go
- RunWith
- shell
- net_tester/main.go
- wire.go
- Config
- inodeChain
- Installation
- update/update.go
- changelog.go
- fileedit_symlink_test.go
- .netIntegrityContainer
- sources
- maintainer/plan.go
- run.go
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- watchPattern
- SanitizeText
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- KernelDev
- parseGuardEvent
- inspector_probe.c
- kernel-prof.sh
- IntegrationSuite
- .ExpandLibDirWriters
- runMonitor
- sshConfigScan
- .apply
- New
- PlanDaemonUnitUpdate
- monitor
- IntegrationSuite
- serverAuth
- WithSuspectsFrom
- FileEvent
- rootHandle
- maintainerKeeper
- edit-protected
- IntegrationSuite
- process_vm_readv.c
- dialLiveSession
- NewEventFanout
- find
- Parse
- User
- AddServeFlags
- go_pkg_strings
- netinject.c
- supersede_probe.c
- testLimiter
- Prereq
- parseDaemonEvents
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- sources_test.go
- app-listener documentation
- bpfLsmListed
- Development
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- SetSectionWhitelist
- network monitor: see what a program talks to
- IntegrationSuite
- main_test.go
- bootstrapSelfProtectPlaceholders
- Execute
- .runEditorHarness
- go_pkg_os
- monitor: see what touches a path
- placeableAttributes
- .Layout
- .eventTypeAllowed
- watchGroup

## God Nodes (most connected - your core abstractions)
1. `Config` - 164 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `absPath()` - 107 edges
5. `Load()` - 107 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 70 edges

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

## Communities (253 total, 43 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.05
Nodes (11): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite (+3 more)

### Community 1 - "FileTarget"
Cohesion: 0.14
Nodes (10): Target, Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps() (+2 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.08
Nodes (43): multicallAdmissible(), buildOneGuard(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfProtectSpecs(), startSelfGuard(), resolveGuardConfig() (+35 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (93): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+85 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (23): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+15 more)

### Community 9 - "feed.go"
Cohesion: 0.06
Nodes (43): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+35 more)

### Community 10 - "Guard"
Cohesion: 0.05
Nodes (25): deferredBinary, exeRow, portOwner, supersededBinary, tempMaskOp, tempRow, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+17 more)

### Community 12 - "auth.go"
Cohesion: 0.12
Nodes (41): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+33 more)

### Community 13 - "CandidateDir"
Cohesion: 0.07
Nodes (26): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestParseGlobName() (+18 more)

### Community 14 - "render.go"
Cohesion: 0.12
Nodes (11): lineStyles, viewportState, baseStyle(), lineLen(), markStyle(), repeatSpaces(), stylesOf(), viewportOf() (+3 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.12
Nodes (24): UIDResolver, NewUIDResolver(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI(), runTUI() (+16 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.03
Nodes (17): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+9 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.13
Nodes (55): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+47 more)

### Community 22 - "Resource"
Cohesion: 0.05
Nodes (14): selfEventsFor(), fakeDaemon, Resource, GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase (+6 more)

### Community 23 - "controlServer"
Cohesion: 0.10
Nodes (23): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+15 more)

### Community 24 - "desktop_test.go"
Cohesion: 0.05
Nodes (40): TestEveryInstallModeMapped(), fakeLink, multiAnswer, stageItem, stageState, tabBar, tabButton, tabItem (+32 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (26): backendLink, configView, forwardForm, forwardView, installUI, protectedPage, recordReview, recordView (+18 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.06
Nodes (44): readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), detectWM(), CopyToClipboard(), credential() (+36 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.12
Nodes (7): codeEntry, editView, Entry, fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 32 - "GenerateConf"
Cohesion: 0.08
Nodes (37): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), askEncryption(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic() (+29 more)

### Community 33 - "migrate_test.go"
Cohesion: 0.07
Nodes (34): offerLeftoverCleanup(), clearImmutableFlags(), openFlagged(), RemoveLeftover(), stripFlagsAt(), stripImmutableFlags(), swapInPlaintext(), TestCopyXattrsPreservesUserAttributes() (+26 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (32): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+24 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (10): checkSecret(), checkTrustLine(), trustRows(), backend, backendOp, backendState, OpenLedger(), Message (+2 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (164): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+156 more)

### Community 39 - "GuardEvent"
Cohesion: 0.11
Nodes (9): holdHeadless(), HeadlessLine(), snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary(), GuardEvent (+1 more)

### Community 40 - "mkdirs"
Cohesion: 0.11
Nodes (43): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+35 more)

### Community 41 - "sync.Mutex"
Cohesion: 0.10
Nodes (12): fyneLogFilter, newActivity(), newExeResolver(), processKey(), guardRow(), TestRingKeepsNewest(), Counts, newRing() (+4 more)

### Community 42 - "Network"
Cohesion: 0.11
Nodes (9): netGuardPill(), NetworkGuardRepository, clonePolicy(), NetEngines, NetExtra, NetPolicy, Network, verifyHashes() (+1 more)

### Community 44 - "installPage"
Cohesion: 0.05
Nodes (29): actionGate, binSource, buttonCursor, handButton, handCheck, handCheckGroup, handRadioGroup, handSelect (+21 more)

### Community 45 - "TrustGuard"
Cohesion: 0.05
Nodes (22): GlobChild, statFunc, tempGrant, trustRows, deleteResKeys(), deleteFsDevices(), setSupersedeTrust(), liveTrust() (+14 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (51): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), NewDaemonModel(), tickDaemonStats(), formatGuardEventLine() (+43 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "listFacultatives"
Cohesion: 0.14
Nodes (23): browserPolicyOffer(), claudePolicyLabel(), installClaudePolicy(), listFacultatives(), facultativeUser(), TestListFacultativesIgnoresDaemonConf(), TestListFacultativesMarksGuardedSSH(), TestListFacultativesOffersBrowserPolicy() (+15 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (31): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+23 more)

### Community 50 - "NetGuard"
Cohesion: 0.06
Nodes (23): lsmHook, trustHook, foreignPinnedLink(), PumpRingbuf(), reasonText(), mcNameKey(), statInodeKey(), codeVouched() (+15 more)

### Community 51 - "vaultfs.go"
Cohesion: 0.12
Nodes (24): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), inodeOf(), mustRead() (+16 more)

### Community 52 - "proto.go"
Cohesion: 0.07
Nodes (26): Client, File, Progress, TrustItem, User, childEnv(), launch(), Start() (+18 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 54 - "fakeGuardRepo"
Cohesion: 0.05
Nodes (24): confirmUserPlaced(), forwardCheck(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock(), ResolveTempBinary() (+16 more)

### Community 55 - "Candidate"
Cohesion: 0.09
Nodes (33): appendSectionsAndEdit(), collectDiffAdditions(), runDiffCatalog(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), editConfig() (+25 more)

### Community 56 - "journal"
Cohesion: 0.14
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 57 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.11
Nodes (15): findButton, pos, span, column(), reposition(), findAll(), Finder, lowerRunes() (+7 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (52): engine, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), nextLabel(), TestDeliverLabelsCrossResourceProcessGates() (+44 more)

### Community 59 - "Serve"
Cohesion: 0.08
Nodes (28): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+20 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.15
Nodes (5): decodeFrame(), readFrame(), queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.07
Nodes (26): candidates(), confirmAll(), describe(), record(), run(), `deny_args`, `warn_args`, applySchema(), Ledger (+18 more)

### Community 63 - "EventType"
Cohesion: 0.08
Nodes (19): BusClient, BpfEvent, EventType, eventUnitTest, TestAddBinaryActionsRefusesBeforeWriting(), AttestBusClient(), busClientKey(), execStamp() (+11 more)

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "time.Time"
Cohesion: 0.04
Nodes (67): LockedError, encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion() (+59 more)

### Community 68 - "NetEventType"
Cohesion: 0.08
Nodes (19): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+11 more)

### Community 69 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 70 - "Vault"
Cohesion: 0.09
Nodes (28): encryptDirectories(), secureResources(), verifyEncryptionState(), resolveFilesystemPrereqs(), TestVerifyEncryptionStateSkipsPortAnchors(), deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget() (+20 more)

### Community 71 - "binaryList"
Cohesion: 0.10
Nodes (13): binaryList, netGuardTab, policyEditor, policyHooks, policyTab, newBinaryList(), newPolicyTab(), verbFor() (+5 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "RefreshSection"
Cohesion: 0.16
Nodes (16): RefreshOptions, SectionScan, IsScript(), TestIsScript(), admitNew(), keepExisting(), LiveEmptyWhitelistRejected(), matchableLines() (+8 more)

### Community 75 - "codeedit.go"
Cohesion: 0.09
Nodes (45): class, classOf(), dedent(), Edit(), leadingIndent(), lines(), moveTo(), Navigate() (+37 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Gate"
Cohesion: 0.13
Nodes (6): connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 78 - "op"
Cohesion: 0.15
Nodes (16): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+8 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "disableCompetingAgents"
Cohesion: 0.17
Nodes (15): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), readAtNoFollow(), upsertUnitAt(), writeAtNoFollow() (+7 more)

### Community 82 - "pinstate_test.go"
Cohesion: 0.07
Nodes (50): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), relockStaleVaults(), resolveConfigPath(), runLockdown(), takeHandover(), walkReadable() (+42 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 85 - "reloadOnce"
Cohesion: 0.05
Nodes (54): CheckBPFLSM(), CheckEBPF(), newControlManager(), startControlManager(), backingDeviceUnion(), buildGuards(), catchLifecycleSignals(), confirmMasterKeyOverwrite() (+46 more)

### Community 86 - "inode_dev"
Cohesion: 0.09
Nodes (35): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+27 more)

### Community 87 - "loginServer"
Cohesion: 0.07
Nodes (26): markReadyWithLogin(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir() (+18 more)

### Community 88 - "secretJudge"
Cohesion: 0.16
Nodes (8): placedKey(), secretJudge, SecretService, LiveGuardAt(), Caller, Role, Scope, Judge

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (62): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+54 more)

### Community 92 - "mutedText"
Cohesion: 0.07
Nodes (40): checkGrid, filesPage, homePage, recordForm, newBinaryRow(), newCheck(), newCheckGroup(), newRadioGroup() (+32 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.12
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "SelectOrphans"
Cohesion: 0.18
Nodes (19): appProtectorSet(), CleanOrphanedMetadata(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), LivePolicyDescriptors(), orphanedPolicies() (+11 more)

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

### Community 100 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 101 - "os.File"
Cohesion: 0.04
Nodes (81): openOrMakeDir(), checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+73 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "NetGuardEvent"
Cohesion: 0.13
Nodes (14): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runNetworkGuard(), runTUI(), snapNetGuard, Mode (+6 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "Vault"
Cohesion: 0.23
Nodes (3): Vault, Open(), TestOpenVaultRefusesSymlink()

### Community 110 - "updatePage"
Cohesion: 0.23
Nodes (7): installedBinary, latestRelease, updatePage, readInstalled(), newUpdatePage(), boolIndex(), isPreRelease()

### Community 111 - "runOfflineEdit"
Cohesion: 0.08
Nodes (23): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive() (+15 more)

### Community 112 - "Monitor"
Cohesion: 0.17
Nodes (5): NewMonitor(), putBtrfsLayout(), RealFileEngines(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 115 - "BinaryRule"
Cohesion: 0.25
Nodes (8): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), systemPatterns(), systemRule(), BinaryRule, materialized(), Extension

### Community 116 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.21
Nodes (6): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "runView"
Cohesion: 0.05
Nodes (14): daemonPage, logGrid, logHook, logLine, runHost, runView, journalLine(), TestJournalLine() (+6 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "BinaryEntry"
Cohesion: 0.07
Nodes (44): binaryVerifyState, HashStore, keptEntries, sharedHashEntry, BinaryEntry, checkBtrfsKeys(), ensureBtrfsLayout(), canonicalBinaryPath() (+36 more)

### Community 127 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.21
Nodes (15): credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestParseServeFlagsRequiresCredentials() (+7 more)

### Community 130 - "runNetworkMonitor"
Cohesion: 0.09
Nodes (15): DrainUntilSignal(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runHeadless(), runNetworkMonitor() (+7 more)

### Community 131 - "liveSession"
Cohesion: 0.15
Nodes (16): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), displayEntries(), eventsLabel(), forwardBinaries(), holdForward() (+8 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Backup"
Cohesion: 0.26
Nodes (14): deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), Delete(), Find(), FindLeftovers() (+6 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "safeio.go"
Cohesion: 0.18
Nodes (13): invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend() (+5 more)

### Community 143 - "classify"
Cohesion: 0.18
Nodes (13): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+5 more)

### Community 144 - "fetchReleases"
Cohesion: 0.18
Nodes (10): downloadFile(), downloadReleaseFiles(), fetchRelease(), fetchReleases(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleaseByTag(), TestFetchReleases() (+2 more)

### Community 145 - "batchInodeRows"
Cohesion: 0.20
Nodes (13): markReady(), notifySystemdReady(), inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows() (+5 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.13
Nodes (14): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+6 more)

### Community 147 - "PathCovered"
Cohesion: 0.21
Nodes (12): addedResources(), TestAddedResourcesSkipsAlreadyGuardedSSH(), isInsidePath(), CoveredPaths(), PathCovered(), TestPathCovered(), gitCredentialHelpers(), readOwnedRegular() (+4 more)

### Community 148 - "NewDumpHook"
Cohesion: 0.24
Nodes (11): applyVerbosity(), VerboseLevel, BridgeStdLog(), NewDumpHook(), TestBridgeStdLog(), TestDefaultVerboseMirrorsCurrentDisplay(), TestDumpHookFileIsSynced(), TestDumpHookFiltersByVerbosity() (+3 more)

### Community 149 - "update_test.go"
Cohesion: 0.09
Nodes (20): newerThanInstalled(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFilterChannel(), testKeyPair(), TestNewerThanInstalled() (+12 more)

### Community 150 - "SampleContent"
Cohesion: 0.21
Nodes (13): TestDaemonUnitWithMetadataOutput(), installFileAs(), installUnit(), upsertFile(), TestDaemonUnitCmdPrintsBundledUnit(), SampleContent(), SampleFiles(), TestDaemonUnitOrdersUserCodeAfterReadiness() (+5 more)

### Community 152 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 156 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 157 - "UI"
Cohesion: 0.09
Nodes (18): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), confirmUI, EditText(), MultiSelectKeymap() (+10 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (21): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+13 more)

### Community 159 - "editauth_test.go"
Cohesion: 0.11
Nodes (26): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+18 more)

### Community 162 - "procstats.go"
Cohesion: 0.30
Nodes (9): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+1 more)

### Community 163 - "pinAnchored"
Cohesion: 0.25
Nodes (8): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), TestPinAnchored(), anchoredRoot, pinnedAnchor, pinnedRoots

### Community 164 - "selection_test.go"
Cohesion: 0.15
Nodes (23): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+15 more)

### Community 165 - "RunWith"
Cohesion: 0.14
Nodes (17): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+9 more)

### Community 166 - "shell"
Cohesion: 0.05
Nodes (40): Options, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+32 more)

### Community 167 - "net_tester/main.go"
Cohesion: 0.21
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 168 - "wire.go"
Cohesion: 0.26
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 169 - "Config"
Cohesion: 0.07
Nodes (41): inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), binaryLaunchRules() (+33 more)

### Community 170 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "update/update.go"
Cohesion: 0.11
Nodes (42): installHooks(), releaseBuild(), Run(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf() (+34 more)

### Community 173 - "changelog.go"
Cohesion: 0.16
Nodes (24): changelogText(), cumulativeChangelog(), newChangelogModel(), newReleaseWindow(), releasesSince(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit() (+16 more)

### Community 174 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 176 - "sources"
Cohesion: 0.17
Nodes (9): TestGeneratedLibraryBlockRoundTrips(), SystemTrusted(), systemTool(), archiveMembers(), decompressed(), libDirDev(), tarMembers(), TestArchiveMembersIgnoresNonArchives() (+1 more)

### Community 177 - "maintainer/plan.go"
Cohesion: 0.21
Nodes (19): isWhiteout(), opaque(), pathByte(), pathRecord(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent() (+11 more)

### Community 178 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 182 - "linkView"
Cohesion: 0.20
Nodes (11): linkTarget(), newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget(), TestCheckLinksRefusesUserFiles(), TestCheckLinksSeesThePlannedTree() (+3 more)

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 189 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 190 - "watchPattern"
Cohesion: 0.36
Nodes (7): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), watchPattern, `[inspectors]`

### Community 191 - "SanitizeText"
Cohesion: 0.06
Nodes (24): newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs(), formatElapsed(), orNone() (+16 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.11
Nodes (13): drain(), newCatalogRefresher(), readEvents(), swapFile(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), awaitStartupOrSignal() (+5 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.07
Nodes (27): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_env`, `warn_env`, `[electron_apps]`, File format (+19 more)

### Community 195 - "KernelDev"
Cohesion: 0.12
Nodes (23): BinaryStat, syncBusBrokers(), TagRelayBus(), binaryStatOf(), binaryStatOf(), KernelDev(), StatBinary(), StatBinaryFile() (+15 more)

### Community 196 - "parseGuardEvent"
Cohesion: 0.25
Nodes (9): bpfGuardEvent, decodeGuardEvent(), fsGateLabel(), parseGuardEvent(), processGateLabel(), TestDecodeGuardEventMatchesBinaryRead(), TestParseGuardEventCoredumpLabel(), TestParseGuardEventFsGateLabels() (+1 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - ".ExpandLibDirWriters"
Cohesion: 0.18
Nodes (10): homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelistSymlinkEscape(), TestSteamLibDirsExcludeScoutRuntime(), TestSteamLibDirsLeaveProtonOut(), TestSteamLibDirWritersCoverItsOwnBinaries(), boundedGlob() (+2 more)

### Community 201 - "runMonitor"
Cohesion: 0.19
Nodes (14): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+6 more)

### Community 202 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 203 - ".apply"
Cohesion: 0.14
Nodes (10): Apply(), DeleteBackup(), Outcome, ProgressFunc, TestDeleteBackupOnlyItsOwn(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 204 - "New"
Cohesion: 0.07
Nodes (48): ensureRecoverySidecar(), harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord() (+40 more)

### Community 205 - "PlanDaemonUnitUpdate"
Cohesion: 0.31
Nodes (9): ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits(), TestShippedDaemonUnit() (+1 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - "serverAuth"
Cohesion: 0.32
Nodes (5): TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 210 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 211 - "FileEvent"
Cohesion: 0.12
Nodes (6): snapMonitor, FileEvent, MonitorRepository, newFakeMonitorRepo(), fakeSource, fakeMonitorRepo

### Community 212 - "rootHandle"
Cohesion: 0.12
Nodes (15): fdStat, rootHandle, rootSlot, openRoot(), physicalParent(), slotOf(), statAt(), statFD() (+7 more)

### Community 213 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 214 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.40
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "dialLiveSession"
Cohesion: 0.10
Nodes (22): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+14 more)

### Community 218 - "NewEventFanout"
Cohesion: 0.24
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 219 - "find"
Cohesion: 0.25
Nodes (9): TestMovedFlagError(), movedFlagError(), Commands that stop working, candidates(), find(), findLeftovers(), TestFindLeftoversNeverBackups(), TestFindSmoke() (+1 more)

### Community 220 - "Parse"
Cohesion: 0.06
Nodes (43): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+35 more)

### Community 221 - "User"
Cohesion: 0.06
Nodes (63): browserPolicyLabel(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies(), askBunTmpdirUsers(), bunEntryConfigured(), bunLaunchers() (+55 more)

### Community 222 - "AddServeFlags"
Cohesion: 0.43
Nodes (7): AddHeadlessFlag(), AddServeFlags(), init(), init(), init(), init(), init()

### Community 223 - "go_pkg_strings"
Cohesion: 0.11
Nodes (42): atomicWriteAt(), writeAndSync(), tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent (+34 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "testLimiter"
Cohesion: 0.43
Nodes (8): gateEvent(), TestGateLogLimiterFlushesOnShutdown(), TestGateLogLimiterFoldsAcrossThreadsAndPids(), TestGateLogLimiterFoldsReadRepeats(), TestGateLogLimiterKeysOnTarget(), TestGateLogLimiterNeverFoldsWhatMatters(), testLimiter(), TestNoLogMetadataBlocks()

### Community 227 - "Prereq"
Cohesion: 0.33
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "sources_test.go"
Cohesion: 0.38
Nodes (4): newSources(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar()

### Community 232 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 233 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 234 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 236 - "Troubleshooting"
Cohesion: 0.20
Nodes (10): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing? (+2 more)

### Community 238 - "SetSectionWhitelist"
Cohesion: 0.06
Nodes (57): LibraryBlock, NarrowSection, ScopedRule, confSafeMatch(), nestedSpecs(), TestCatalogNarrowedNameWhitelistedBinaries(), AppendSectionWhitelist(), ConfSafePath() (+49 more)

### Community 239 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 241 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 242 - "bootstrapSelfProtectPlaceholders"
Cohesion: 1.00
Nodes (3): ensurePinStateFilePlaceholder(), ensurePlaceholder(), bootstrapSelfProtectPlaceholders()

### Community 243 - "Execute"
Cohesion: 0.67
Nodes (3): Execute(), initLogger(), main()

### Community 245 - "go_pkg_os"
Cohesion: 0.06
Nodes (186): parseReservedPorts(), readReservedPorts(), TestParseReservedPorts(), anyDaemonRunning(), setupBunTmpdir(), offerDaemonStart(), installGUI(), applyLiveRefresh() (+178 more)

### Community 246 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "watchGroup"
Cohesion: 0.05
Nodes (78): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+70 more)

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 722 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **43 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `main_test.go`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.046218487394957986 - nodes in this community are weakly interconnected._
- **Why does `guardDeltaEvents()` connect `IntegrationSuite` to `absPath`, `parseDaemonEvents`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._
- **Should `FileTarget` be split into smaller, more focused modules?**
  _Cohesion score 0.14408602150537633 - nodes in this community are weakly interconnected._
- **Why does `fileEditModel` connect `fileEditModel` to `codeedit.go`, `Vault`, `fileedit_symlink_test.go`, `github.com/charmbracelet/bubbletea.Cmd`, `go_pkg_os`, `github.com/charmbracelet/bubbles/textarea.Model`, `fileedit_model_test.go`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._