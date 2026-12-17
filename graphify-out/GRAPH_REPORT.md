# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 613 files · ~1,884,370 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8013 nodes · 38337 edges · 244 communities (200 shown, 44 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3343 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `a1532a51`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- CandidateDir
- IntegrationSuite
- buildOneGuard
- RefreshSection
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- globBuilder
- selection.go
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- sync.Mutex
- desktop_test.go
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- editView
- startGuardedDaemon
- protected_test.go
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- GuardEvent
- mkdirs
- go_pkg_path_filepath
- Network
- monitorUnitTest
- cursor.go
- GuardInodeKey
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- NetGuardEvent
- fadeScroll
- NetGuard
- vaultfs.go
- proto.go
- LibraryClosure
- TempBinary
- Candidate
- journal
- github.com/charmbracelet/bubbles/textarea.Model
- engine
- Serve
- pathCache
- session
- Ledger
- NewGuard
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- time.Time
- NetEventType
- KernelDev
- Vault
- FileTarget
- backend_test.go
- string
- TrustGuard
- codeedit.go
- codecheck/main.go
- Vault
- op
- wait
- .filterEvent
- disableCompetingAgents
- .showSized
- daemon_multicall_test.go
- newTestTarget
- daemon/ports.go
- exe_supersede.h
- loginServer
- Gate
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
- hashCache
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- runNetworkGuard
- Build & sign release assets (reusable workflow)
- TrustGlob
- highlight_test.go
- runOfflineEdit
- Monitor
- BrowserPolicy
- IntegrationSuite
- net_tester/main.go
- Limitations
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
- collectDiffAdditions
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- installPage
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- RunWith
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- safeio.go
- network-monitor mode
- uninstall subcommand
- bleedLayout
- Existing
- resolveFilesystemPrereqs
- currentSession
- TestMonitorUseCaseLifecycle
- downloadFile
- changelog_test.go
- update_test.go
- NetworkMonitor
- fakeStore
- ConfinedEntry
- IntegrationSuite
- IntegrationSuite
- .populateWatchInodes
- configedit_test.go
- Active
- golang.org/x/sys/unix.Stat_t
- binledger_test.go
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- pinAnchored
- selection_test.go
- headless/headless.go
- shell
- writeWithin
- wire.go
- SanitizeText
- io/fs.FileInfo
- Installation
- update/update.go
- changelog.go
- fileedit_symlink_test.go
- .netIntegrityContainer
- sources_test.go
- plan_test.go
- Run
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- guardLSMHooks
- WithBottomBar
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- WithSuspectsFrom
- classify
- inspector_probe.c
- kernel-prof.sh
- IntegrationSuite
- formatEntry
- runMonitor
- sshConfigScan
- .apply
- filevault.go
- monitor
- sources
- IntegrationSuite
- writeUserFile
- newTestSession
- EventType
- TestMain
- ListUsers
- edit-protected
- IntegrationSuite
- process_vm_readv.c
- auditGroupCoverage
- IntegrationSuite
- Parse
- shellrc.go
- github.com/stretchr/testify/suite.Suite
- go_pkg_strings
- netinject.c
- supersede_probe.c
- inode_dev.h
- parseDaemonEvents
- github.com/Virgula0/app-listener/tools/codecheck
- bpfLsmListed
- .runEditorHarness
- Development
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- GenerateConf
- IntegrationSuite
- IntegrationSuite
- root.go
- .Layout
- .eventTypeAllowed
- daemonconfig.go

## God Nodes (most connected - your core abstractions)
1. `Config` - 165 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `absPath()` - 110 edges
5. `Load()` - 107 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `Resource` - 70 edges

## Surprising Connections (you probably didn't know these)
- `Commands that stop working` --references--> `find()`  [INFERRED]
  docs/limitations.md → internal/backups/backups.go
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

## Communities (244 total, 44 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 1 - "CandidateDir"
Cohesion: 0.14
Nodes (11): Discover(), DiscoverSystem(), expandPlaceholders(), CandidateDir, TestDiscoverSystemOnlyAbsolute(), catalogEntryMatch(), findCatalogRoot(), findCatalogWatchSubPath() (+3 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (46): multicallAdmissible(), refreshAdmits(), inHome(), buildOneGuard(), drainEphemeral(), ensureRecoverySidecar(), eventFilterOptions(), systemPatterns() (+38 more)

### Community 4 - "RefreshSection"
Cohesion: 0.17
Nodes (17): RefreshOptions, ScopedRule, SectionScan, admitNew(), keepExisting(), missingFrom(), refreshConfigInputs(), refreshEntry() (+9 more)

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
Nodes (23): addErrKind, ReplacementCheck, RegisterBusDir(), classifyAddErr(), eventMask(), addRecorder(), copySelf(), guardUnitTest (+15 more)

### Community 9 - "feed.go"
Cohesion: 0.05
Nodes (46): TestForwardFlagSurface(), actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction (+38 more)

### Community 10 - "Guard"
Cohesion: 0.09
Nodes (11): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), rootHandle, openRoot(), SharedPinDegraded(), TestNoteRootMountFollowsMountID() (+3 more)

### Community 12 - "auth.go"
Cohesion: 0.12
Nodes (41): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+33 more)

### Community 13 - "globBuilder"
Cohesion: 0.14
Nodes (14): entryWriters(), reserveChain(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, GlobChild, compileGlobNames(), globText() (+6 more)

### Community 14 - "selection.go"
Cohesion: 0.17
Nodes (7): pos, cellToRune(), cursorPos(), Selection, offset(), osc52Copy(), TestOSC52Wrapping()

### Community 15 - "DaemonEvent"
Cohesion: 0.08
Nodes (41): ServeConfig, UIDResolver, NewUIDResolver(), awaitStartupOrSignal(), catchLifecycleSignals(), hintUnguardedAgent(), newDaemonModel(), recordPinState() (+33 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (6): eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.04
Nodes (15): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+7 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.09
Nodes (64): NewDaemonUseCase(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+56 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (29): ownerPaths(), newControlManager(), startControlManager(), backingDeviceUnion(), buildGuards(), makeReloadHandler(), libBinaries(), planUpdaters() (+21 more)

### Community 23 - "sync.Mutex"
Cohesion: 0.09
Nodes (24): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+16 more)

### Community 24 - "desktop_test.go"
Cohesion: 0.05
Nodes (32): TestEveryInstallModeMapped(), checkGrid, multiAnswer, pageDef, pickMode, tabBar, tabButton, tabButtonRenderer (+24 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (19): backendLink, configView, forwardForm, forwardView, protectedPage, recordForm, recordReview, recordView (+11 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (24): reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket(), poll() (+16 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.13
Nodes (6): codeEntry, editView, handButton, Entry, fileSize(), newCodeEntry()

### Community 32 - "startGuardedDaemon"
Cohesion: 0.06
Nodes (54): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), relockStaleVaults(), resolveConfigPath(), runLockdown(), startGuardedDaemon(), takeHandover() (+46 more)

### Community 33 - "protected_test.go"
Cohesion: 0.20
Nodes (15): fakeLink, isOwnExecutable(), newFakeLink(), protectedShell(), TestForwardRefusesOwnExecutable(), TestProtectedEditFlow(), TestProtectedLiveCardsGated(), TestRecordReviewExtendsAnExistingSection() (+7 more)

### Community 34 - "picker"
Cohesion: 0.09
Nodes (28): keyEntry, listOpts, pickEntry, picker, treeSearch, openPicker(), pickerTree(), shownNames() (+20 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (11): checkSecret(), checkTrustLine(), trustRows(), fetchConfig(), backend, backendOp, backendState, OpenLedger() (+3 more)

### Community 38 - "testing.T"
Cohesion: 0.01
Nodes (357): plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched(), configuredUnder(), logRefreshChange(), sameConfig(), discordRefreshFixture() (+349 more)

### Community 39 - "GuardEvent"
Cohesion: 0.04
Nodes (19): holdHeadless(), HeadlessLine(), bpfGuardEvent, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary() (+11 more)

### Community 40 - "mkdirs"
Cohesion: 0.13
Nodes (38): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+30 more)

### Community 42 - "Network"
Cohesion: 0.10
Nodes (11): netGuardPill(), newExeResolver(), guardRow(), stopPumped(), clonePolicy(), NetExtra, NetPolicy, Network (+3 more)

### Community 44 - "cursor.go"
Cohesion: 0.08
Nodes (19): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+11 more)

### Community 45 - "GuardInodeKey"
Cohesion: 0.05
Nodes (46): BusClient, exeRow, inodeBatchFn, refusedReplacements, supersededBinary, ensureBtrfsLayout(), AttestBusClient(), busClientKey() (+38 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (53): recordTickCmd(), runNetworkMonitor(), runTUI(), recordModel, editorModel, listenForDaemonEvents(), NewDaemonModel(), tickDaemonStats() (+45 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "NetGuardEvent"
Cohesion: 0.18
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (33): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+25 more)

### Community 50 - "NetGuard"
Cohesion: 0.08
Nodes (14): foreignPinnedLink(), PumpRingbuf(), reasonText(), eventTypeKey(), mcNameKey(), statInodeKey(), judgePasses(), parseProcs() (+6 more)

### Community 51 - "vaultfs.go"
Cohesion: 0.12
Nodes (24): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), inodeOf(), mustRead() (+16 more)

### Community 52 - "proto.go"
Cohesion: 0.06
Nodes (27): Client, File, Progress, TrustItem, User, childEnv(), launch(), Start() (+19 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.09
Nodes (22): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), LibraryClosure() (+14 more)

### Community 54 - "TempBinary"
Cohesion: 0.08
Nodes (24): confirmUserPlaced(), forwardCheck(), binaryStatOf(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock() (+16 more)

### Community 55 - "Candidate"
Cohesion: 0.24
Nodes (12): uncoveredCandidates(), groupCandidates(), pickDirectories(), pickFromCandidates(), Candidate, catalogGroup, DiscoverForUsers(), DiscoverPorts() (+4 more)

### Community 56 - "journal"
Cohesion: 0.10
Nodes (9): NetworkGuardRepository, NetEngines, fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal (+1 more)

### Community 57 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.08
Nodes (24): findButton, lineStyles, span, viewportState, diffModel, findAll(), Finder, lowerRunes() (+16 more)

### Community 58 - "engine"
Cohesion: 0.04
Nodes (30): engine, portOwner, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), nextLabel(), TestDeliverLabelsCrossResourceProcessGates() (+22 more)

### Community 59 - "Serve"
Cohesion: 0.09
Nodes (28): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+20 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.13
Nodes (7): placeableAttributes(), TestPlaceableAttributes(), decodeFrame(), readFrame(), queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.07
Nodes (29): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+21 more)

### Community 63 - "NewGuard"
Cohesion: 0.17
Nodes (13): DrainUntilSignal(), displayEntries(), resolveGuardConfig(), runGuard(), runGuardHeadless(), runGuardTUI(), TestWithChmodDropWriteNeedsReadOnly(), canonicalPaths() (+5 more)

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
Nodes (60): LockedError, encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion() (+52 more)

### Community 68 - "NetEventType"
Cohesion: 0.08
Nodes (16): runHeadless(), snapNetMonitor, NetEvent, NetEventType, eventsOrAll(), NetEventTypes(), ParseNetEventType(), ProtocolString() (+8 more)

### Community 69 - "KernelDev"
Cohesion: 0.06
Nodes (52): userBus, fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot() (+44 more)

### Community 70 - "Vault"
Cohesion: 0.15
Nodes (16): deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr() (+8 more)

### Community 71 - "FileTarget"
Cohesion: 0.07
Nodes (25): netGuardTab, policyEditor, policyHooks, policyTab, specFromForm(), newPolicyTab(), verbFor(), specSummary() (+17 more)

### Community 72 - "backend_test.go"
Cohesion: 0.19
Nodes (23): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+15 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.05
Nodes (27): argvMatches, statFunc, tempGrant, tempMaskOp, tempRow, trustRows, deleteResKeys(), deleteFsDevices() (+19 more)

### Community 75 - "codeedit.go"
Cohesion: 0.14
Nodes (28): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+20 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Vault"
Cohesion: 0.23
Nodes (3): Vault, Open(), TestOpenVaultRefusesSymlink()

### Community 78 - "op"
Cohesion: 0.14
Nodes (18): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+10 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "disableCompetingAgents"
Cohesion: 0.08
Nodes (31): applyEdit(), checkAndApply(), editAgain(), nextConfig(), runEditConfig(), disableCompetingAgents(), competingAgentsFixture(), openDir() (+23 more)

### Community 82 - ".showSized"
Cohesion: 0.07
Nodes (25): InstallMode, InstallRequest, installUI, Options, sizedDialog, UninstallHooks, UninstallRequest, UpdateHooks (+17 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 85 - "daemon/ports.go"
Cohesion: 0.05
Nodes (51): CheckBPFLSM(), CheckEBPF(), confirmMasterKeyOverwrite(), loadDaemonConfig(), markReady(), newPinGeneration(), noteReloadedSettings(), notifySystemdReady() (+43 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.09
Nodes (22): markReadyWithLogin(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir() (+14 more)

### Community 88 - "Gate"
Cohesion: 0.09
Nodes (10): placedKey(), connectionGone(), Caller, Gate, Role, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus() (+2 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.06
Nodes (52): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, ParseAllowEnv(), parseLaunchRule(), EncodeLaunchRules() (+44 more)

### Community 92 - "mutedText"
Cohesion: 0.06
Nodes (42): binaryList, filesPage, homePage, newBinaryList(), newBinaryRow(), newCheck(), newRadioGroup(), newSelect() (+34 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 94 - "README.md"
Cohesion: 0.22
Nodes (8): Daemon configuration, Events, Flags, monitor: see what touches a path, Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 95 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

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
Cohesion: 0.19
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 101 - "os.File"
Cohesion: 0.04
Nodes (75): openOrMakeDir(), checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), bunTmp, inodeID (+67 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "runNetworkGuard"
Cohesion: 0.18
Nodes (15): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), DiscoverInfraBinaries() (+7 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "TrustGlob"
Cohesion: 0.27
Nodes (5): symlinkTargetGlob(), LibDirGlob, TrustGlob, reservedGlobs(), splitTrustGlob()

### Community 110 - "highlight_test.go"
Cohesion: 0.16
Nodes (16): fg(), lexerFor(), NewHighlighter(), shebangLexer(), editSession(), sampleGo(), TestDaemonConfTokens(), TestGutterKeepsTextColumnAligned() (+8 more)

### Community 111 - "runOfflineEdit"
Cohesion: 0.12
Nodes (16): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), TestPickEncryptedDirSingleSkipsPicker(), chooseResource() (+8 more)

### Community 112 - "Monitor"
Cohesion: 0.17
Nodes (5): NewMonitor(), putBtrfsLayout(), RealFileEngines(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 115 - "net_tester/main.go"
Cohesion: 0.21
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 116 - "Limitations"
Cohesion: 0.17
Nodes (12): Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root (+4 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.13
Nodes (15): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), isSymlink(), newWatchSet(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), fakeInotify (+7 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "runView"
Cohesion: 0.08
Nodes (9): logGrid, logHook, logLine, runView, stageItem, stageState, logRow(), logStyle() (+1 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "BinaryEntry"
Cohesion: 0.08
Nodes (24): deferredBinary, keptEntries, BinaryEntry, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), checkBtrfsKeys(), confineConnect(), TestUnixRoleByName(), unixRole() (+16 more)

### Community 127 - "collectDiffAdditions"
Cohesion: 0.11
Nodes (20): hardLinked(), mayUpdate(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning(), TestIsGeneralTool(), TestIsGeneralToolJudgesTheInode(), TestMayUpdate_HardLinkWaivedForUserWritableLibBinary(), TestPlanUpdaters_ResourceOwnsItsBit() (+12 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.07
Nodes (39): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+31 more)

### Community 130 - "installPage"
Cohesion: 0.08
Nodes (13): actionGate, binSource, handCheck, installAction, installedBinary, installPage, latestRelease, uninstallCard (+5 more)

### Community 131 - "liveSession"
Cohesion: 0.09
Nodes (26): auditAfterEdit(), auditFindings(), dialLiveSession(), parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), putConfig(), chooseResources() (+18 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "RunWith"
Cohesion: 0.16
Nodes (21): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), deletePostBackups(), listBackups(), restoreBackups() (+13 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "safeio.go"
Cohesion: 0.35
Nodes (10): seedPath(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend(), DescendCreateOwned(), DescendNoFollow(), mkdirAt() (+2 more)

### Community 143 - "Existing"
Cohesion: 0.18
Nodes (8): NestedLabel(), existingSection(), guardedMatch(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 144 - "resolveFilesystemPrereqs"
Cohesion: 0.20
Nodes (7): encryptDirectories(), confirmRunPrereq(), resolveFilesystemPrereqs(), EnsureSystemSetup(), isKernelAtLeast54(), Prereq, fakeVault

### Community 145 - "currentSession"
Cohesion: 0.14
Nodes (17): readOwnedFile(), restoreSessionEnv(), writePrivate(), xauthority(), CopyToClipboard(), credential(), currentSession(), sessionEnv() (+9 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.17
Nodes (13): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+5 more)

### Community 147 - "downloadFile"
Cohesion: 0.24
Nodes (7): downloadFile(), downloadReleaseFiles(), fetchRelease(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleaseByTag(), progressReader

### Community 148 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 149 - "update_test.go"
Cohesion: 0.09
Nodes (22): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor(), TestFetchReleases(), TestFetchReleasesHTTPError() (+14 more)

### Community 150 - "NetworkMonitor"
Cohesion: 0.15
Nodes (7): BinariesSummary(), TestBinariesSummary(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey(), NetworkMonitor

### Community 152 - "ConfinedEntry"
Cohesion: 0.13
Nodes (28): binaryVerifyState, HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared(), hashPathShared(), HashStats() (+20 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 156 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 157 - "Active"
Cohesion: 0.38
Nodes (6): showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), Active(), Stage()

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.08
Nodes (32): placedWalk, treeJudge, FirstOnBtrfs(), OnBtrfs(), SuperblockDev(), TestSuperblockDevMatchesStatOffBtrfs(), confineBelow(), inUserHome() (+24 more)

### Community 159 - "binledger_test.go"
Cohesion: 0.17
Nodes (16): EnsurePlaceholders(), JournalPath(), Open(), TestEnsurePlaceholdersNoInstallDir(), TestLedgerConfirmPendingOnlyTheRefusedContent(), TestLedgerKeepsJournalFile(), TestLedgerRecordIfAbsentKeepsExistingVerdict(), TestLedgerRecordLookupPending() (+8 more)

### Community 162 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 163 - "pinAnchored"
Cohesion: 0.25
Nodes (8): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), TestPinAnchored(), anchoredRoot, pinnedAnchor, pinnedRoots

### Community 164 - "selection_test.go"
Cohesion: 0.17
Nodes (21): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+13 more)

### Community 165 - "headless/headless.go"
Cohesion: 0.23
Nodes (10): stagedBinary, hashFile(), hashReader(), stageRelease(), Check(), CheckGUI(), inspect(), buildTiny() (+2 more)

### Community 166 - "shell"
Cohesion: 0.05
Nodes (45): daemonPage, pageID, reel, resizeWatch, runHost, shell, snapEngines, snapNet (+37 more)

### Community 167 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 168 - "wire.go"
Cohesion: 0.16
Nodes (13): TestClientAuth(), TestSASL(), clientAuth(), distinctDictKeys(), header(), sameDict(), sameEntries(), sameList() (+5 more)

### Community 169 - "SanitizeText"
Cohesion: 0.07
Nodes (29): newBinaryVetter(), openBinaryVetter(), scriptIdentity(), newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines() (+21 more)

### Community 170 - "io/fs.FileInfo"
Cohesion: 0.15
Nodes (18): offerLeftoverCleanup(), clearImmutableFlags(), openFlagged(), RemoveLeftover(), stripFlagsAt(), stripImmutableFlags(), TestStripImmutableFlagsDoesNotHangOnFIFO(), TestStripImmutableFlagsSkipsDanglingSymlink() (+10 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "update/update.go"
Cohesion: 0.11
Nodes (39): installHooks(), releaseBuild(), Run(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf() (+31 more)

### Community 173 - "changelog.go"
Cohesion: 0.23
Nodes (18): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+10 more)

### Community 174 - "fileedit_symlink_test.go"
Cohesion: 0.25
Nodes (10): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+2 more)

### Community 176 - "sources_test.go"
Cohesion: 0.16
Nodes (12): rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), archiveMembers(), decompressed(), newSources(), tarMembers() (+4 more)

### Community 177 - "plan_test.go"
Cohesion: 0.27
Nodes (15): isWhiteout(), opaque(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent() (+7 more)

### Community 178 - "Run"
Cohesion: 0.33
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 182 - "linkView"
Cohesion: 0.21
Nodes (10): linkTarget(), newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget(), TestCheckLinksRefusesUserFiles(), TestCheckLinksSeesThePlannedTree() (+2 more)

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
Cohesion: 0.27
Nodes (7): MountInfo, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), userMountable(), mountTable

### Community 190 - "guardLSMHooks"
Cohesion: 0.25
Nodes (6): lsmHook, trustHook, guardLSMHooks(), TestCoredumpGateRequired(), TestGuardLSMHooksIoctlCompatOnlyWhenPresent(), TestSocketHooksAreRequired()

### Community 191 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.09
Nodes (11): drain(), newCatalogRefresher(), readEvents(), swapFile(), catalogRefresher, debouncer, NewEventFanout(), TestEventFanoutDropOldestUnderPressure() (+3 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.09
Nodes (22): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+14 more)

### Community 195 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 196 - "classify"
Cohesion: 0.13
Nodes (21): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+13 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "formatEntry"
Cohesion: 0.50
Nodes (3): formatEntry(), sortedKeys(), sortStrings()

### Community 201 - "runMonitor"
Cohesion: 0.11
Nodes (19): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), pathWithinDir() (+11 more)

### Community 203 - ".apply"
Cohesion: 0.14
Nodes (10): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 204 - "filevault.go"
Cohesion: 0.10
Nodes (43): classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), newFileVaultAEAD(), openFileVault() (+35 more)

### Community 206 - "monitor"
Cohesion: 0.06
Nodes (39): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+31 more)

### Community 207 - "sources"
Cohesion: 0.19
Nodes (5): pathByte(), pathRecord(), TestPathRecord(), libDirDev(), sources

### Community 209 - "writeUserFile"
Cohesion: 0.40
Nodes (5): invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), detectWM(), InvokingUID()

### Community 210 - "newTestSession"
Cohesion: 0.50
Nodes (3): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity()

### Community 211 - "EventType"
Cohesion: 0.07
Nodes (18): selfEventsFor(), snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, NetRecord, TestAddBinaryActionsRefusesBeforeWriting() (+10 more)

### Community 212 - "TestMain"
Cohesion: 0.50
Nodes (3): TestMain(), helperChild(), TestMain()

### Community 213 - "ListUsers"
Cohesion: 0.09
Nodes (27): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), allowedEnv(), appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice() (+19 more)

### Community 214 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "auditGroupCoverage"
Cohesion: 0.22
Nodes (11): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+3 more)

### Community 220 - "Parse"
Cohesion: 0.09
Nodes (24): secretJudge, SecretScope, Parse(), TestParsePortSectionRefusals(), TestPortSectionTakesNoFilesystemPath(), resourceAt(), rulePaths(), scopedFixture() (+16 more)

### Community 221 - "shellrc.go"
Cohesion: 0.03
Nodes (171): homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs(), browserPolicyLabel(), browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies() (+163 more)

### Community 222 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.23
Nodes (3): harnessSuite, mountinfoUnitTest, unescapeMountinfo()

### Community 223 - "go_pkg_strings"
Cohesion: 0.12
Nodes (34): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+26 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 234 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "GenerateConf"
Cohesion: 0.04
Nodes (82): appendSectionsAndEdit(), editConfig(), libraryBlocksFromCandidates(), runConfigEditor(), sharedSection(), LibraryBlock, NarrowSection, ParseNarrowSection() (+74 more)

### Community 245 - "root.go"
Cohesion: 0.03
Nodes (166): newLockdownReporter(), anyDaemonRunning(), offerDaemonStart(), runDiffCatalog(), installGUI(), applyLiveRefresh(), buildBinaryIfNeeded(), certifyInstall() (+158 more)

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "daemonconfig.go"
Cohesion: 0.08
Nodes (67): scopedRule, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine() (+59 more)

## Knowledge Gaps
- **36 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+31 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 726 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **44 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `TestMain`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `go_pkg_strings`?**
  _High betweenness centrality (0.049) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _36 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.044409613375130615 - nodes in this community are weakly interconnected._
- **Why does `fileEditModel` connect `fileEditModel` to `go_pkg_path_filepath`, `codeedit.go`, `Vault`, `fileedit_symlink_test.go`, `selection.go`, `github.com/charmbracelet/bubbletea.Cmd`, `github.com/charmbracelet/bubbles/textarea.Model`, `fileedit_model_test.go`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `CandidateDir` be split into smaller, more focused modules?**
  _Cohesion score 0.14461538461538462 - nodes in this community are weakly interconnected._
- **Why does `guardDeltaEvents()` connect `IntegrationSuite` to `absPath`, `parseDaemonEvents`, `go_pkg_strings`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._