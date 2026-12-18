# Graph Report - app-listener  (2026-12-18)

## Corpus Check
- 628 files · ~1,899,459 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8253 nodes · 39517 edges · 271 communities (210 shown, 61 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3448 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1ea283db`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- CandidateDir
- IntegrationSuite
- reloadOnce
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- GenerateConf
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- recorder/plan.go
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
- maintainerKeeper
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- installPage
- pinstate_test.go
- FileTarget
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- User
- mkdirs
- uninstall/uninstall.go
- runView
- monitorUnitTest
- cursor.go
- os.File
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- editView
- fadeScroll
- NetGuard
- batchInodeRows
- Client
- LibraryClosure
- fakeGuardRepo
- .FilterExistingWhitelist
- Finder
- LiveEmptyWhitelistRejected
- GuardInodeKey
- Serve
- pathCache
- session
- Ledger
- IntegrationSuite
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- github.com/charmbracelet/bubbles/textarea.Model
- NetEventType
- vaultfs.go
- runMonitor
- SanitizeText
- backend_test.go
- string
- sync.Mutex
- update_test.go
- codecheck/main.go
- Network
- op
- wait
- .filterEvent
- deleteUI
- watchGroup
- daemon_multicall_test.go
- GuardEvent
- binaryList
- exe_supersede.h
- loginServer
- loadDaemonConfig
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- mutedText
- launch_probe.c
- README.md
- fscrypt/orphans_test.go
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- ConfinedEntry
- migrate.go
- Well-known bypass classes
- net_tester/main.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- highlight_test.go
- Build & sign release assets (reusable workflow)
- updatePage
- TestMonitorUseCaseLifecycle
- logsView
- Monitor
- listFacultatives
- IntegrationSuite
- fakeVault
- runDaemonUndumpable
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- safeio.go
- inet_connect.c
- install.sh
- FileEvent
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- UI
- daemon: permanent protection with encryption at rest
- trace-app-libs.sh
- IntegrationSuite
- Limitations
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- collectDeletePlan
- network-monitor mode
- uninstall subcommand
- classify
- Recorder
- recordFlow
- buildTrustedSet
- mountTable
- makeReloadHandler
- bufio.Reader
- deploy
- run
- fakeStore
- changelog.go
- IntegrationSuite
- IntegrationSuite
- RunWith
- serveWebSocket
- Gate
- golang.org/x/sys/unix.Stat_t
- Row
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- Follow
- selection_test.go
- inodeChain
- shell
- UnifiedDiff
- wire.go
- diffslide.go
- BinaryEntry
- Installation
- ActiveCompetingAgents
- Active
- newTestTarget
- dialLiveSession
- go_pkg_path_filepath
- plan_test.go
- secretGates
- IntegrationSuite
- github.com/Virgula0/app-listener
- RootPlacedName
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- fakeDeleteVault
- auditGroupCoverage
- Config
- Self-updating apps and the catalog
- startCatalogRefresh
- daemon.conf reference
- gui/daemon_test.go
- .populateWatchInodes
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- fakeDaemon
- RawTarget
- filevault.go
- .apply
- Existing
- IntegrationSuite
- monitor
- liveSession
- IntegrationSuite
- configedit_test.go
- refuseOutsideHardlinks
- time.Time
- parseGuardEvent
- sshConfigScan
- WithSuspectsFrom
- IntegrationSuite
- process_vm_readv.c
- Development
- app-listener documentation
- AddServeFlags
- Parse
- rcUser
- testLimiter
- FetchLatest
- netinject.c
- supersede_probe.c
- go_pkg_strings
- migrate_test.go
- parseDaemonEvents
- bleedLayout
- github.com/Virgula0/app-listener/tools/codecheck
- edit-protected
- inode_dev.h
- DiscoverInfraBinaries
- Vault
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- RefreshSection
- IntegrationSuite
- IntegrationSuite
- IntegrationSuite
- network monitor: see what a program talks to
- parsePasswd
- .periodicSweep
- startGuardedDaemon
- monitor: see what touches a path
- NetGuardEvent
- TestCleanRel
- stub.go
- sshIncludeArgs
- changelog_test.go
- .Layout
- removeAllDepth
- WithBottomBar
- launchKey
- partitionEncryptionRoots
- .eventTypeAllowed
- VouchedDevs
- tempGrantSetup
- .runEditorHarness

## God Nodes (most connected - your core abstractions)
1. `Config` - 173 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 109 edges
6. `shell` - 106 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `Resource` - 71 edges

## Surprising Connections (you probably didn't know these)
- `Modes` --references--> `monitor()`  [INFERRED]
  docs/README.md → integrationtests/secret_probe/main.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Installation` --references--> `monitor()`  [INFERRED]
  docs/installation.md → integrationtests/secret_probe/main.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (271 total, 61 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (15): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+7 more)

### Community 1 - "CandidateDir"
Cohesion: 0.07
Nodes (35): bunCatalogEntry(), TestUncoveredCandidates(), uncoveredCandidates(), orphanScanPaths(), TestOrphanScanPathsSkipsRuntimeAndAnchors(), addManualDirectories(), groupCandidates(), pickDirectories() (+27 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "reloadOnce"
Cohesion: 0.06
Nodes (54): backingDeviceUnion(), buildGuards(), buildOneGuard(), drainEphemeral(), ensureRecoverySidecar(), eventFilterOptions(), reloadOnce(), reloadSlotsNeeded() (+46 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "GenerateConf"
Cohesion: 0.08
Nodes (42): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH() (+34 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.06
Nodes (18): addErrKind, TestWithChmodDropWriteNeedsReadOnly(), classifyAddErr(), guardModeKey(), modeString(), addRecorder(), copySelf(), guardUnitTest (+10 more)

### Community 9 - "feed.go"
Cohesion: 0.05
Nodes (44): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+36 more)

### Community 10 - "Guard"
Cohesion: 0.07
Nodes (9): rootHandle, supersededBinary, openRoot(), SharedPinDegraded(), TestNoteRootMountFollowsMountID(), Guard, NewGuard(), TestReadOnlyWalkToleratesDanglingSymlinks() (+1 more)

### Community 12 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 14 - "render.go"
Cohesion: 0.11
Nodes (15): lineStyles, viewportState, baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces(), setGutter() (+7 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.14
Nodes (23): ServeConfig, UIDResolver, NewUIDResolver(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+15 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.03
Nodes (21): binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel, panelRenderer (+13 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (12): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, dirEntry (+4 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.17
Nodes (50): NewDaemonUseCase(), newFakeVault(), resource(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+42 more)

### Community 22 - "Resource"
Cohesion: 0.06
Nodes (15): Resource, narrowInLockedVault(), narrowParent(), NestedLabel(), guardedMatch(), overlaps(), GuardRepository, ConcurrencyLimit() (+7 more)

### Community 23 - "controlServer"
Cohesion: 0.14
Nodes (11): swapFile(), authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor (+3 more)

### Community 24 - "maintainerKeeper"
Cohesion: 0.13
Nodes (16): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), deploy(), deployFiles() (+8 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (29): backendLink, configView, forwardForm, forwardView, handRadioGroup, installUI, protectedPage, recordForm (+21 more)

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

### Community 31 - "installPage"
Cohesion: 0.08
Nodes (8): actionGate, binSource, installAction, installPage, stagedBinary, uninstallCard, stageRelease(), daemonStopNote()

### Community 32 - "pinstate_test.go"
Cohesion: 0.29
Nodes (14): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+6 more)

### Community 33 - "FileTarget"
Cohesion: 0.12
Nodes (10): guardPill(), Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps() (+2 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (32): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+24 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (15): checkTrustLine(), trustRows(), pingInterval(), File, TrustItem, backend, backendOp, backendState (+7 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (182): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), clearLogs(), stubClear(), TestLogsClear() (+174 more)

### Community 39 - "User"
Cohesion: 0.05
Nodes (49): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+41 more)

### Community 40 - "mkdirs"
Cohesion: 0.13
Nodes (39): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+31 more)

### Community 41 - "uninstall/uninstall.go"
Cohesion: 0.10
Nodes (39): runMode(), deletePostBackups(), listBackups(), restoreBackups(), askDecrypt(), cleanOrphanedMetadata(), confirmKeyDeletion(), decryptDirectories() (+31 more)

### Community 42 - "runView"
Cohesion: 0.05
Nodes (20): logGrid, logHook, logLine, runHost, runView, stageItem, stageState, logRow() (+12 more)

### Community 44 - "cursor.go"
Cohesion: 0.08
Nodes (20): buttonCursor, handCheckGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor(), newCheckGroup() (+12 more)

### Community 45 - "os.File"
Cohesion: 0.03
Nodes (93): setConfinedHomes(), placedKey(), heldRole, VettedInode, BinaryStat, Multicall, MulticallKind, childEnv() (+85 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (40): recordTickCmd(), recordModel, diffModel, editorModel, formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision() (+32 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "editView"
Cohesion: 0.10
Nodes (9): codeEntry, editView, handButton, Entry, fileSize(), joinRel(), newCodeEntry(), relOf() (+1 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (20): appTheme, fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newFadeScroll(), newTestFadeScroll() (+12 more)

### Community 50 - "NetGuard"
Cohesion: 0.06
Nodes (23): PumpRingbuf(), reasonText(), eventTypeKey(), mcNameKey(), statInodeKey(), codeVouched(), isTraced(), judgePasses() (+15 more)

### Community 51 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 52 - "Client"
Cohesion: 0.11
Nodes (10): Client, launch(), TestHelperBackend(), TestReaderCapsLines(), Reader, Writer, NewReader(), NewWriter() (+2 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 54 - "fakeGuardRepo"
Cohesion: 0.06
Nodes (16): TempBinary, TemporaryGrant, TempRule, applyTempGrants(), closeTempBinaries(), TemporaryAccess, logTempGrant(), newExeTap() (+8 more)

### Community 55 - ".FilterExistingWhitelist"
Cohesion: 0.09
Nodes (26): IsScript(), TestIsScript(), confSafeMatch(), BinaryRule, homeMatchConfined(), SortWhitelist(), symlinkStaysInParent(), TestExpandLibDirWritersGlob() (+18 more)

### Community 56 - "Finder"
Cohesion: 0.14
Nodes (10): findButton, span, findAll(), Finder, lowerRunes(), newFindInput(), overlay(), runesEqual() (+2 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (57): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), dropAgentRole() (+49 more)

### Community 59 - "Serve"
Cohesion: 0.16
Nodes (17): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), relayServeSignals(), runServe(), securityHeaders(), Serve() (+9 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.10
Nodes (9): peerCred(), placeableAttributes(), TestPlaceableAttributes(), TestReadFrame(), decodeFrame(), readFrame(), queued, senderQueue (+1 more)

### Community 62 - "Ledger"
Cohesion: 0.11
Nodes (5): applySchema(), Ledger, Pending, Source, fakeLedger

### Community 63 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.12
Nodes (34): nextConfig(), class, pos, classOf(), column(), dedent(), Edit(), leadingIndent() (+26 more)

### Community 68 - "NetEventType"
Cohesion: 0.05
Nodes (22): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+14 more)

### Community 69 - "vaultfs.go"
Cohesion: 0.08
Nodes (33): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault (+25 more)

### Community 70 - "runMonitor"
Cohesion: 0.06
Nodes (32): DrainUntilSignal(), CheckEBPF(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), newPinGeneration(), prepareDaemonStart() (+24 more)

### Community 71 - "SanitizeText"
Cohesion: 0.05
Nodes (31): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows() (+23 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "sync.Mutex"
Cohesion: 0.05
Nodes (26): exeRow, lsmHook, statFunc, tempGrant, tempMaskOp, tempRow, trustHook, trustRows (+18 more)

### Community 75 - "update_test.go"
Cohesion: 0.10
Nodes (20): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchReleases(), TestFetchReleasesHTTPError(), TestFilterChannel() (+12 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Network"
Cohesion: 0.10
Nodes (11): netGuardPill(), NetworkGuardRepository, newExeResolver(), guardRow(), clonePolicy(), NetExtra, NetPolicy, Network (+3 more)

### Community 78 - "op"
Cohesion: 0.16
Nodes (16): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), openBeneath(), openDir(), removeAll() (+8 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "deleteUI"
Cohesion: 0.20
Nodes (4): deleteUI, MultiSelectKeymap(), Choice, MultiSelect()

### Community 82 - "watchGroup"
Cohesion: 0.05
Nodes (75): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+67 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "GuardEvent"
Cohesion: 0.11
Nodes (17): displayEntries(), holdHeadless(), HeadlessLine(), resolveGuardConfig(), runGuard(), runGuardHeadless(), runGuardTUI(), snapGuard (+9 more)

### Community 85 - "binaryList"
Cohesion: 0.10
Nodes (13): binaryList, netGuardTab, policyEditor, policyHooks, policyTab, newBinaryList(), newPolicyTab(), verbFor() (+5 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.11
Nodes (19): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+11 more)

### Community 88 - "loadDaemonConfig"
Cohesion: 0.08
Nodes (27): configureDaemonLogging(), loadDaemonConfig(), noteReloadedSettings(), resolveConfigPath(), runLockdown(), ensureAnchor(), ensurePortAnchors(), ensureRootDir() (+19 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (68): binaryLaunchRules(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules(), ShortOpts, argvEntry (+60 more)

### Community 92 - "mutedText"
Cohesion: 0.07
Nodes (41): checkGrid, filesPage, handCheck, homePage, multiAnswer, newLogo(), newBinaryRow(), newCheck() (+33 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "fscrypt/orphans_test.go"
Cohesion: 0.18
Nodes (20): modifiedContextWithSource(), appProtectorSet(), CleanOrphanedMetadata(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), LivePolicyDescriptors() (+12 more)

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
Cohesion: 0.12
Nodes (16): procStats, statsSample, duration(), formatAgo(), formatClock(), cpuTime(), humanBytes(), rssBytes() (+8 more)

### Community 100 - "ConfinedEntry"
Cohesion: 0.29
Nodes (18): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+10 more)

### Community 101 - "migrate.go"
Cohesion: 0.15
Nodes (21): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+13 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "net_tester/main.go"
Cohesion: 0.21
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

### Community 107 - "highlight_test.go"
Cohesion: 0.16
Nodes (16): fg(), lexerFor(), NewHighlighter(), shebangLexer(), editSession(), sampleGo(), TestDaemonConfTokens(), TestGutterKeepsTextColumnAligned() (+8 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "updatePage"
Cohesion: 0.20
Nodes (9): installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), newUpdatePage(), boolIndex() (+1 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.15
Nodes (15): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), NewNetworkMonitorUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle() (+7 more)

### Community 111 - "logsView"
Cohesion: 0.07
Nodes (13): Commands that stop working, daemonPage, logBatch, logsView, logCell(), newDaemonPage(), encodeTable(), TestEncodeTable() (+5 more)

### Community 112 - "Monitor"
Cohesion: 0.17
Nodes (5): NewMonitor(), putBtrfsLayout(), RealFileEngines(), Monitor, watchedInode

### Community 113 - "listFacultatives"
Cohesion: 0.08
Nodes (41): browserPolicyLabel(), browserPolicyOffer(), installBrowserPolicy(), installClaudePolicy(), installFacultatives(), installSSHAgentFacultative(), listFacultatives(), runFacultatives() (+33 more)

### Community 115 - "fakeVault"
Cohesion: 0.20
Nodes (9): slicesClone(), TestDaemonUseCaseReloadRefusedDuringShutdown(), TestDaemonUseCaseStopBlocksUntilAllLocked(), TestDaemonUseCaseStopNamesWhatHoldsAVault(), WithLockdownReporter(), WithVaultHoldRelease(), DaemonOption, fakeLockdownReporter (+1 more)

### Community 116 - "runDaemonUndumpable"
Cohesion: 0.12
Nodes (16): CheckBPFLSM(), awaitStartupOrSignal(), catchLifecycleSignals(), confirmMasterKeyOverwrite(), recordPinState(), runBPFCheck(), runDaemon(), runDaemonUndumpable() (+8 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.14
Nodes (11): isSymlink(), newWatchSet(), TestDecryptTargetsKeepsVaultsStillInUse(), fakeInotify, watchDir, watchPos, watchSet, `[inspectors]` (+3 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "safeio.go"
Cohesion: 0.06
Nodes (47): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), TestDaemonUnitWithMetadataOutput(), dupFD(), installFileAs() (+39 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "FileEvent"
Cohesion: 0.13
Nodes (5): snapMonitor, FileEvent, MonitorRepository, fakeSource, fakeMonitorRepo

### Community 127 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.11
Nodes (28): credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestSetupDumpLogRefusesSymlink(), applyVerbosity() (+20 more)

### Community 130 - "UI"
Cohesion: 0.12
Nodes (15): InstallMode, InstallRequest, Options, UninstallHooks, UninstallRequest, UpdateHooks, cancelUI, confirmUI (+7 more)

### Community 131 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (16): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+8 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "collectDeletePlan"
Cohesion: 0.08
Nodes (43): applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptTargets(), decryptWithBar(), dropNestedRoots(), isStrictlyInside(), libraryBlockName() (+35 more)

### Community 142 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 143 - "Recorder"
Cohesion: 0.16
Nodes (15): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+7 more)

### Community 144 - "recordFlow"
Cohesion: 0.07
Nodes (36): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+28 more)

### Community 145 - "buildTrustedSet"
Cohesion: 0.21
Nodes (13): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+5 more)

### Community 146 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 147 - "makeReloadHandler"
Cohesion: 0.15
Nodes (8): newControlManager(), startControlManager(), makeReloadHandler(), controlManager, secretJudge, SecretService, LiveGuardAt(), Scope

### Community 148 - "bufio.Reader"
Cohesion: 0.12
Nodes (18): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+10 more)

### Community 149 - "deploy"
Cohesion: 0.18
Nodes (19): archAssets(), assetsFor(), checkUpdatePreconditions(), deploy(), downloadAndVerify(), fetchGUI(), fetchPair(), guiAssetsFor() (+11 more)

### Community 150 - "run"
Cohesion: 0.19
Nodes (13): channelOf(), deployGUI(), InstalledGUIVersion(), InstalledVersion(), Latest(), readInstalledVersion(), run(), runUpdate() (+5 more)

### Community 152 - "changelog.go"
Cohesion: 0.25
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+9 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "RunWith"
Cohesion: 0.18
Nodes (13): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), Mode, Request, Check() (+5 more)

### Community 156 - "serveWebSocket"
Cohesion: 0.16
Nodes (11): configureWebSocket(), parseResize(), readResizeLoop(), sameOrigin(), serveWebSocket(), TestParseResize(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing() (+3 more)

### Community 157 - "Gate"
Cohesion: 0.12
Nodes (9): userGate, connectionGone(), Caller, Gate, Role, Listen(), TestConnectionGoneOnlyFromTheBus(), Bus (+1 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.16
Nodes (17): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+9 more)

### Community 159 - "Row"
Cohesion: 0.26
Nodes (11): candidates(), confirmAll(), describe(), record(), run(), Given(), Row, Inspect() (+3 more)

### Community 162 - "procstats.go"
Cohesion: 0.30
Nodes (9): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+1 more)

### Community 163 - "Follow"
Cohesion: 0.16
Nodes (15): printLogs(), TestLogsPrintsFilteredEntries(), Follow(), followArgs(), Options, Parse(), fakeJournalctl(), parseAll() (+7 more)

### Community 164 - "selection_test.go"
Cohesion: 0.16
Nodes (21): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+13 more)

### Community 165 - "inodeChain"
Cohesion: 0.15
Nodes (22): fdStat, rootSlot, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), physicalParent(), slotOf() (+14 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (54): fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+46 more)

### Community 167 - "UnifiedDiff"
Cohesion: 0.08
Nodes (34): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+26 more)

### Community 168 - "wire.go"
Cohesion: 0.17
Nodes (13): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), distinctDictKeys(), encodeWithSerial(), header(), sameDict(), sameEntries() (+5 more)

### Community 169 - "diffslide.go"
Cohesion: 0.29
Nodes (8): groupOpCodes(), isHeaderLine(), slideOp(), slideToHeaders(), TestSlideToHeadersKeepsAValidEdit(), unifiedDiffLines(), unifiedRange(), writePrefixed()

### Community 170 - "BinaryEntry"
Cohesion: 0.04
Nodes (44): binaryVerifyState, deferredBinary, HashStore, keptEntries, sharedHashEntry, BinaryEntry, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+36 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "ActiveCompetingAgents"
Cohesion: 0.67
Nodes (3): ActiveCompetingAgents(), TestActiveCompetingAgents(), TestActiveCompetingAgentsNeedsEnabling()

### Community 173 - "Active"
Cohesion: 0.24
Nodes (9): showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), Active(), Field, Input() (+1 more)

### Community 174 - "newTestTarget"
Cohesion: 0.09
Nodes (23): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+15 more)

### Community 175 - "dialLiveSession"
Cohesion: 0.06
Nodes (38): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), applyEdit(), checkAndApply() (+30 more)

### Community 176 - "go_pkg_path_filepath"
Cohesion: 0.04
Nodes (120): newLockdownReporter(), TestLockdownReporterMarksSelf(), anyDaemonRunning(), offerDaemonStart(), installGUI(), applyLiveRefresh(), asRoot(), buildBinaryIfNeeded() (+112 more)

### Community 177 - "plan_test.go"
Cohesion: 0.06
Nodes (46): TestGeneratedLibraryBlockRoundTrips(), SystemTrusted(), systemTool(), newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget() (+38 more)

### Community 178 - "secretGates"
Cohesion: 0.33
Nodes (5): loggedInUsers(), newSecretGates(), secretGates, SecretRelaySocket(), UnregisterBusDir()

### Community 182 - "RootPlacedName"
Cohesion: 0.24
Nodes (7): RootPlacedName(), rootOnlyTree(), TestRootPlacedName(), userAssignable(), linkTarget(), entryKind, linkView

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "auditGroupCoverage"
Cohesion: 0.22
Nodes (11): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+3 more)

### Community 191 - "Config"
Cohesion: 0.05
Nodes (72): resolveInspectors(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), TestAllowedEnvKeepsOnlyRootPlaced() (+64 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "startCatalogRefresh"
Cohesion: 0.08
Nodes (21): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns() (+13 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.07
Nodes (27): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[electron_apps]` (+19 more)

### Community 195 - "gui/daemon_test.go"
Cohesion: 0.38
Nodes (9): daemonTestPage(), logEntries(), newTestWindow(), TestCloseRunWarningNamesMigrationLeftovers(), TestDaemonLogsClear(), TestDaemonLogsClearNeedsRoot(), TestDaemonLogsFilter(), TestDaemonLogsKeepNewest() (+1 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 201 - "RawTarget"
Cohesion: 0.31
Nodes (9): BuildEBPFTargets(), RawTarget, isSubDir(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets(), WarnIgnoredFlags() (+1 more)

### Community 202 - "filevault.go"
Cohesion: 0.06
Nodes (51): deprovisionKind, migrationTarget, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), isFileVaultCiphertext() (+43 more)

### Community 203 - ".apply"
Cohesion: 0.07
Nodes (21): confirmRunPrereq(), classifySetupError(), TestClassifySetupErrorGeneric(), TestClassifySetupErrorNotSetup(), TestClassifySetupErrorNotSupported(), Prereq, TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale() (+13 more)

### Community 204 - "Existing"
Cohesion: 0.22
Nodes (6): existingSection(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 206 - "monitor"
Cohesion: 0.06
Nodes (34): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+26 more)

### Community 207 - "liveSession"
Cohesion: 0.16
Nodes (13): checkSecret(), parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries() (+5 more)

### Community 209 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 210 - "refuseOutsideHardlinks"
Cohesion: 0.24
Nodes (8): lstatOf(), outsideHardlinks(), refuseOutsideHardlinks(), TestRefuseOutsideHardlinks_FileRoot(), TestRefuseOutsideHardlinks_InTreeLinksAccepted(), TestRefuseOutsideHardlinks_MissingRootFails(), TestRefuseOutsideHardlinks_OutsideLinkRefused(), writeFile()

### Community 211 - "time.Time"
Cohesion: 0.06
Nodes (30): LockedError, BusClient, sweepID, sweepMemo, BpfEvent, EventType, eventUnitTest, TestAddBinaryActionsRefusesBeforeWriting() (+22 more)

### Community 212 - "parseGuardEvent"
Cohesion: 0.25
Nodes (9): bpfGuardEvent, decodeGuardEvent(), fsGateLabel(), parseGuardEvent(), processGateLabel(), TestDecodeGuardEventMatchesBinaryRead(), TestParseGuardEventCoredumpLabel(), TestParseGuardEventFsGateLabels() (+1 more)

### Community 213 - "sshConfigScan"
Cohesion: 0.33
Nodes (4): sshConfigScan, hasGlobMeta(), sshConfigInputs(), TestSSHConfigInputs()

### Community 214 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 218 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 219 - "AddServeFlags"
Cohesion: 0.36
Nodes (8): AddHeadlessFlag(), AddServeFlags(), TestParseServeFlagsRequiresCredentials(), init(), init(), init(), init(), init()

### Community 220 - "Parse"
Cohesion: 0.07
Nodes (44): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+36 more)

### Community 221 - "rcUser"
Cohesion: 0.07
Nodes (68): bunQuestion(), bunRedirectCurrent(), bunRedirectInstalled(), setupBunTmpdir(), TestAskBunTmpdirUsersAsksOnlyForWhatIsMissing(), TestInstallSSHAgentFacultative(), installedFacultatives(), removeFacultative() (+60 more)

### Community 222 - "testLimiter"
Cohesion: 0.20
Nodes (14): admitEvent(), foldable(), newGateLogLimiter(), targetProgram(), gateEvent(), TestGateLogLimiterFlushesOnShutdown(), TestGateLogLimiterFoldsAcrossThreadsAndPids(), TestGateLogLimiterFoldsReadRepeats() (+6 more)

### Community 223 - "FetchLatest"
Cohesion: 0.15
Nodes (15): installHooks(), releaseBuild(), Run(), staged(), downloadFile(), downloadReleaseFiles(), FetchLatest(), fetchRelease() (+7 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "go_pkg_strings"
Cohesion: 0.10
Nodes (35): tempJournalRow, Progress, User, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent (+27 more)

### Community 227 - "migrate_test.go"
Cohesion: 0.05
Nodes (55): offerLeftoverCleanup(), harnessSuite, TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestUnlockFileInPlaceWrongKeyFails(), TestUnlockLockFileInPlacePreservesInode(), TestUnlockLockFileInPlaceRoundTrip() (+47 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 232 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 233 - "DiscoverInfraBinaries"
Cohesion: 0.33
Nodes (6): DiscoverInfraBinaries(), infraFromRunning(), runningExecutables(), pathIsRunning(), TestDiscoverInfraBinaries(), TestInfraFromRunning()

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "RefreshSection"
Cohesion: 0.05
Nodes (65): LibraryBlock, NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, nestedSpecs(), TestCatalogNarrowedNameWhitelistedBinaries() (+57 more)

### Community 242 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 243 - "parsePasswd"
Cohesion: 0.50
Nodes (4): parsePasswd(), shell(), TestParsePasswd(), TestParsePasswdMalformed()

### Community 245 - "startGuardedDaemon"
Cohesion: 0.09
Nodes (36): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), startGuardedDaemon(), takeHandover(), walkReadable(), ensurePinStateFilePlaceholder(), ensurePlaceholder() (+28 more)

### Community 246 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 248 - "NetGuardEvent"
Cohesion: 0.12
Nodes (17): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runNetworkGuard(), runTUI(), snapNetGuard, eventsetSummary() (+9 more)

### Community 252 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 256 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 261 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 263 - "tempGrantSetup"
Cohesion: 0.27
Nodes (9): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), TestGrantTemporaryAccessStreamsOnlyGrantedExeEvents() (+1 more)

## Knowledge Gaps
- **35 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 769 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **61 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `go_pkg_strings`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.049) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.041567128523650264 - nodes in this community are weakly interconnected._
- **Why does `daemon.conf reference` connect `daemon.conf reference` to `watchSet`, `README.md`?**
  _High betweenness centrality (0.021) - this node is a cross-community bridge._
- **Should `CandidateDir` be split into smaller, more focused modules?**
  _Cohesion score 0.06936026936026936 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `go_pkg_strings`, `reloadOnce`, `time.Duration`, `inodeChain`, `SanitizeText`, `guardUnitTest`, `fakeDaemon`, `sync.Mutex`, `BinaryEntry`, `os.File`, `makeReloadHandler`, `time.Time`, `GuardEvent`, `GuardInodeKey`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._