# Graph Report - app-listener  (2026-12-14)

## Corpus Check
- 579 files · ~1,829,712 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7599 nodes · 35503 edges · 258 communities (202 shown, 56 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3137 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `02390e18`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- go_pkg_strings
- testing.T
- IntegrationSuite
- codeedit.go
- catalogRefresher
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- mkdirs
- selection.go
- TempBinary
- auth.go
- BinaryEntry
- GuardInodeKey
- time.Time
- IntegrationSuite
- guard_trust.bpf.c
- navItem
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- op
- guard.bpf.c
- User
- .TestRecord_GuardParity
- wm.go
- installPage
- cursor.go
- NetworkMonitor
- newTestTarget
- render.go
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- RunCmd
- journal
- daemonconfig_test.go
- update_test.go
- golang.org/x/sys/unix.Stat_t
- monitorUnitTest
- pinstate.go
- fakeGuardRepo
- updatePage
- stdio
- NetEventType
- fadeScroll
- github.com/charmbracelet/bubbletea.Cmd
- proto.go
- Client
- serveWebSocket
- filevault_test.go
- .apply
- secretGates
- sources
- engine
- IntegrationSuite
- RunWith
- recordFlow
- Ledger
- editView
- hashFileShared
- unix_connect.c
- IntegrationSuite
- guardModel
- runOfflineEdit
- parseDaemonEvents
- Vault
- runBackend
- changelog.go
- fcntl
- FileTarget
- planUpdaters
- codecheck/main.go
- NetGuard
- liveSession
- process_vm_readv.c
- uninstallAll
- buildOneGuard
- daemon.conf reference
- daemon_multicall_test.go
- ValidateTargets
- bpfstats/main.go
- exe_supersede.h
- loginServer
- networkPage
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- vaultfs.go
- netinject.c
- README.md
- .netIntegrityContainer
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- Binary
- os.File
- Well-known bypass classes
- Network
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- daemon: permanent protection with encryption at rest
- Build & sign release assets (reusable workflow)
- serve.go
- FileEvent
- TrustGuard
- runGenKey
- runView
- IntegrationSuite
- safeio.go
- NewDumpHook
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- vaultfs_test.go
- IntegrationSuite
- WebSocket /ws client
- .populateWatchInodes
- inet_connect.c
- install.sh
- resolveBits
- CandidateDir
- make test-integration (rootful Docker suite)
- SelectOrphans
- plan_test.go
- github.com/spf13/cobra.Command
- trace-app-libs.sh
- IntegrationSuite
- fakeDaemon
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- PlanDaemonUnitUpdate
- network-monitor mode
- uninstall subcommand
- session
- runNetworkMonitor
- Monitor
- hashCache
- TestMonitorUseCaseLifecycle
- maintainerKeeper
- btrfsLayoutFrom
- Recorder
- batchInodeRows
- fakeStore
- inodeChain
- IntegrationSuite
- maintainer/plan.go
- edit-protected
- io/fs.FileInfo
- newBinary
- Installation
- Plan
- graphify-refresh.sh
- makeReloadHandler
- sources_test.go
- parseGuardEvent
- eventUnitTest
- sync.Mutex
- shell
- IntegrationSuite
- wire.go
- Candidate
- fakeVault
- IntegrationSuite
- Limitations
- os.FileInfo
- ReadInstallCert
- NewEventFanout
- net_tester/main.go
- WithSuspectsFrom
- AdmitSelfInHandover
- IntegrationSuite
- github.com/Virgula0/app-listener
- run.go
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- configedit_test.go
- AddServeFlags
- Self-updating apps and the catalog
- ParseEventsFlag
- WithBottomBar
- SecretStoreNotes
- inspector_probe.c
- kernel-prof.sh
- IntegrationSuite
- pathCache
- formatEntry
- Prereq
- .runEditorHarness
- launchKey
- classify
- monitor
- IntegrationSuite
- ResolvePinBase
- runMonitor
- fileedit_symlink_test.go
- dialLiveSession
- parseKernelRelease
- .awaitDaemonUpOrDead
- watchSet
- searchDirs
- linkView
- github.com/charmbracelet/bubbles/textarea.Model
- inode_dev.h
- update/update.go
- .filterEvent
- TestCleanRel
- golang.org/x/sys/unix.Timespec
- supersede_probe.c
- main_test.go
- launch_probe.c
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- .GrantTemporaryAccess
- taint_victim.c
- fileID
- mutedText
- .admitGated
- Troubleshooting
- mountTable
- GenerateConf
- gui/session.go
- IntegrationSuite
- MulticallError
- Development
- desktop.go
- Vault
- app-listener documentation
- bleedLayout
- Guard
- monitor: see what touches a path
- network monitor: see what a program talks to
- layout.go
- absPath
- .eventTypeAllowed
- Config
- NetGuardEvent
- UI

## God Nodes (most connected - your core abstractions)
1. `Config` - 151 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `Load()` - 101 edges
5. `absPath()` - 99 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 79 edges
9. `fileEditModel` - 77 edges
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

## Communities (258 total, 56 thin omitted)

### Community 0 - "go_pkg_strings"
Cohesion: 0.11
Nodes (18): tempJournalRow, invalidPassword, recordTick, linkedFile, argvMatch, launchRule, trustEvent, btrfsIoctlFsInfoArgs (+10 more)

### Community 1 - "testing.T"
Cohesion: 0.01
Nodes (240): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+232 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "codeedit.go"
Cohesion: 0.09
Nodes (42): class, classOf(), dedent(), Edit(), leadingIndent(), lines(), moveTo(), Navigate() (+34 more)

### Community 4 - "catalogRefresher"
Cohesion: 0.10
Nodes (17): drain(), logRefreshChange(), readEvents(), sameConfig(), swapFile(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps() (+9 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 8 - "guardUnitTest"
Cohesion: 0.06
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+14 more)

### Community 9 - "mkdirs"
Cohesion: 0.06
Nodes (60): fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly() (+52 more)

### Community 10 - "selection.go"
Cohesion: 0.11
Nodes (16): pos, reposition(), cellToRune(), clipboardText(), cursorPos(), Selection, offset(), setClipboard() (+8 more)

### Community 11 - "TempBinary"
Cohesion: 0.13
Nodes (28): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+20 more)

### Community 12 - "auth.go"
Cohesion: 0.14
Nodes (37): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+29 more)

### Community 13 - "BinaryEntry"
Cohesion: 0.05
Nodes (30): selfEventsFor(), deferredBinary, keptEntries, BinaryEntry, EventType, parseEvents(), TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyAcceptsUnrestricted() (+22 more)

### Community 14 - "GuardInodeKey"
Cohesion: 0.05
Nodes (46): BusClient, exeRow, refusedReplacements, supersededBinary, tempMaskOp, tempRow, AttestBusClient(), busClientKey() (+38 more)

### Community 15 - "time.Time"
Cohesion: 0.06
Nodes (46): LockedError, ServeConfig, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), drainEphemeral(), newDaemonModel(), runDaemon() (+38 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (71): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+63 more)

### Community 18 - "navItem"
Cohesion: 0.03
Nodes (25): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+17 more)

### Community 19 - "fileEditModel"
Cohesion: 0.07
Nodes (36): clipLabel(), humanSize(), listEntries(), newFileEditModel(), paneTitle(), sortNodes(), inodeOf(), maxLineWidth() (+28 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.17
Nodes (49): NewDaemonUseCase(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess(), TestDaemonUseCaseGrantEditAccessWidensNarrows() (+41 more)

### Community 22 - "Resource"
Cohesion: 0.06
Nodes (15): Resource, narrowInLockedVault(), GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, partitionEncryptionRoots() (+7 more)

### Community 23 - "controlServer"
Cohesion: 0.10
Nodes (22): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+14 more)

### Community 24 - "op"
Cohesion: 0.17
Nodes (12): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+4 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (101): exe_refused(), inode_dev(), add_inode_to_guard(), admit_port(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+93 more)

### Community 26 - "User"
Cohesion: 0.04
Nodes (116): askBunTmpdirUsers(), bunEntryConfigured(), bunLaunchers(), bunLaunchersFor(), gatherPerUserSetup(), setupBunTmpdir(), addedResources(), applyDiffAdditions() (+108 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "installPage"
Cohesion: 0.09
Nodes (19): actionGate, binSource, installAction, InstallMode, installPage, InstallRequest, Options, stagedBinary (+11 more)

### Community 30 - "cursor.go"
Cohesion: 0.09
Nodes (16): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+8 more)

### Community 31 - "NetworkMonitor"
Cohesion: 0.15
Nodes (8): BinariesSummary(), TestBinariesSummary(), PumpRingbuf(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey(), NetworkMonitor

### Community 32 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 33 - "render.go"
Cohesion: 0.15
Nodes (13): lineStyles, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces() (+5 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (30): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+22 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (10): checkSecret(), checkTrustLine(), trustRows(), backend, backendOp, backendState, OpenLedger(), Message (+2 more)

### Community 38 - "RunCmd"
Cohesion: 0.06
Nodes (53): offerDaemonStart(), runDiffCatalog(), installGUI(), buildBinaryIfNeeded(), certifyInstall(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary() (+45 more)

### Community 39 - "journal"
Cohesion: 0.14
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 40 - "daemonconfig_test.go"
Cohesion: 0.05
Nodes (97): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+89 more)

### Community 41 - "update_test.go"
Cohesion: 0.07
Nodes (24): fetchReleases(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor(), TestFetchGUIWithoutAsset(), TestFetchReleaseByTag(), TestFetchReleases(), TestFetchReleasesHTTPError() (+16 more)

### Community 42 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (21): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+13 more)

### Community 44 - "pinstate.go"
Cohesion: 0.13
Nodes (28): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), relockStaleVaults(), resolveConfigPath(), runLockdown(), ensurePinStateFilePlaceholder(), ensurePlaceholder() (+20 more)

### Community 46 - "updatePage"
Cohesion: 0.20
Nodes (9): installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), newUpdatePage(), boolIndex() (+1 more)

### Community 48 - "NetEventType"
Cohesion: 0.11
Nodes (14): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), newNetEventChecks(), FormatAddr(), NetEventTypes() (+6 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (15): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide() (+7 more)

### Community 50 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (13): recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+5 more)

### Community 51 - "proto.go"
Cohesion: 0.04
Nodes (36): File, Progress, TrustItem, User, backendLink, configView, forwardForm, forwardView (+28 more)

### Community 52 - "Client"
Cohesion: 0.10
Nodes (12): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+4 more)

### Community 53 - "serveWebSocket"
Cohesion: 0.17
Nodes (11): configureWebSocket(), parseResize(), readResizeLoop(), sameOrigin(), serveWebSocket(), TestParseResize(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing() (+3 more)

### Community 54 - "filevault_test.go"
Cohesion: 0.09
Nodes (47): classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), newFileVaultAEAD(), openFileVault() (+39 more)

### Community 55 - ".apply"
Cohesion: 0.11
Nodes (15): Apply(), DeleteBackup(), Outcome, ProgressFunc, TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal() (+7 more)

### Community 56 - "secretGates"
Cohesion: 0.14
Nodes (11): loggedInUsers(), newSecretGates(), secretGates, secretJudge, userGate, SecretService, SecretRelaySocket(), LiveGuardAt() (+3 more)

### Community 57 - "sources"
Cohesion: 0.24
Nodes (4): lstatOf(), outsideHardlinks(), libDirDev(), sources

### Community 58 - "engine"
Cohesion: 0.04
Nodes (30): engine, portOwner, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), TestSetInspectorsBounded(), nearestRootClaims() (+22 more)

### Community 59 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 60 - "RunWith"
Cohesion: 0.18
Nodes (13): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), Mode, Request, Check() (+5 more)

### Community 61 - "recordFlow"
Cohesion: 0.18
Nodes (11): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+3 more)

### Community 62 - "Ledger"
Cohesion: 0.08
Nodes (16): candidates(), confirmAll(), describe(), record(), run(), applySchema(), Ledger, Pending (+8 more)

### Community 63 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, handButton, Entry, fileSize(), joinRel(), relOf(), endedBanner()

### Community 64 - "hashFileShared"
Cohesion: 0.19
Nodes (9): binaryVerifyState, HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled() (+1 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "guardModel"
Cohesion: 0.06
Nodes (39): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+31 more)

### Community 68 - "runOfflineEdit"
Cohesion: 0.09
Nodes (22): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditTree(), coveredByWatch(), relOrPath(), TestAuditTree() (+14 more)

### Community 69 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 70 - "Vault"
Cohesion: 0.05
Nodes (53): checkAndApply(), applyLiveRefresh(), encryptDirectories(), runRefreshCatalogOnly(), secureResources(), softenAutomatedRefreshErr(), verifyEncryptionState(), confirmRunPrereq() (+45 more)

### Community 71 - "runBackend"
Cohesion: 0.14
Nodes (15): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), anyDaemonRunning(), probeSystem() (+7 more)

### Community 72 - "changelog.go"
Cohesion: 0.14
Nodes (27): changelogText(), cumulativeChangelog(), newChangelogModel(), newReleaseWindow(), releasesSince(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit() (+19 more)

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - "FileTarget"
Cohesion: 0.15
Nodes (10): Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps(), stopPumped() (+2 more)

### Community 75 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "NetGuard"
Cohesion: 0.06
Nodes (30): foreignPinnedLink(), KernelDev(), BtrfsDevices(), btrfsSysfsDevices(), FirstOnBtrfs(), OnBtrfs(), TestBtrfsSysfsDevices(), TestSuperblockDevMatchesStatOffBtrfs() (+22 more)

### Community 78 - "liveSession"
Cohesion: 0.15
Nodes (16): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries(), forwardCheck() (+8 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.40
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 80 - "uninstallAll"
Cohesion: 0.16
Nodes (21): deletePostBackups(), listBackups(), restoreBackups(), confirmKeyDeletion(), offerBackupCleanup(), run(), runUninstall(), RunWith() (+13 more)

### Community 81 - "buildOneGuard"
Cohesion: 0.05
Nodes (62): DrainUntilSignal(), CheckBPFLSM(), CheckEBPF(), backingDeviceUnion(), buildGuards(), buildOneGuard(), eventFilterOptions(), newPinGeneration() (+54 more)

### Community 82 - "daemon.conf reference"
Cohesion: 0.07
Nodes (26): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[electron_apps]` (+18 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "ValidateTargets"
Cohesion: 0.17
Nodes (14): existingSection(), guardedMatch(), overlaps(), refusedPath(), validateTarget(), ValidateTargets(), mustParse(), TestPlanAdmitsOnlyWhatWasRecorded() (+6 more)

### Community 85 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.20
Nodes (15): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork(), exe_stamp_free() (+7 more)

### Community 87 - "loginServer"
Cohesion: 0.11
Nodes (17): markReadyWithLogin(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir(), plantSentinel() (+9 more)

### Community 88 - "networkPage"
Cohesion: 0.07
Nodes (18): binaryList, netGuardTab, networkPage, policyEditor, policyHooks, policyTab, watchTab, verbFor() (+10 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.06
Nodes (48): binaryLaunchRules(), launchRulesByPath(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), ShortOpts, argvEntry, LaunchRule, LaunchWordForms() (+40 more)

### Community 92 - "vaultfs.go"
Cohesion: 0.15
Nodes (13): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), TestDefaultNewFileMode(), TestFileModeToUnixModeRoundTrip() (+5 more)

### Community 93 - "netinject.c"
Cohesion: 0.12
Nodes (15): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme(), do_connect() (+7 more)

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

### Community 100 - "Binary"
Cohesion: 0.20
Nodes (15): lines(), pickBinaries(), pickLibs(), reviewRecording(), beyondEvents(), Classify(), finishBinary(), Binary (+7 more)

### Community 101 - "os.File"
Cohesion: 0.03
Nodes (92): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), checkFreshDir(), openDirNoFollow(), renewDir() (+84 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "Network"
Cohesion: 0.08
Nodes (13): netGuardPill(), NetworkGuardRepository, NetworkMonitorRepository, newExeResolver(), clonePolicy(), NetEngines, NetExtra, NetPolicy (+5 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.20
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.13
Nodes (15): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+7 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "serve.go"
Cohesion: 0.15
Nodes (18): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), relayServeSignals(), runServe(), securityHeaders(), Serve() (+10 more)

### Community 110 - "FileEvent"
Cohesion: 0.13
Nodes (5): snapMonitor, FileEvent, MonitorRepository, fakeSource, fakeMonitorRepo

### Community 111 - "TrustGuard"
Cohesion: 0.05
Nodes (26): argvMatches, lsmHook, tempGrant, trustHook, trustRows, ensureBtrfsLayout(), setSupersedeTrust(), liveTrust() (+18 more)

### Community 112 - "runGenKey"
Cohesion: 0.20
Nodes (11): confirmMasterKeyOverwrite(), runGenKey(), runOneShotMode(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen() (+3 more)

### Community 113 - "runView"
Cohesion: 0.06
Nodes (13): daemonPage, logGrid, logHook, logLine, runHost, runView, journalLine(), TestJournalLine() (+5 more)

### Community 115 - "safeio.go"
Cohesion: 0.27
Nodes (12): readAtNoFollow(), upsertUnitAt(), writeAtNoFollow(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend(), DescendCreateOwned() (+4 more)

### Community 116 - "NewDumpHook"
Cohesion: 0.20
Nodes (12): applyVerbosity(), VerboseLevel, BridgeStdLog(), NewDumpHook(), TestBridgeStdLog(), TestDefaultVerboseMirrorsCurrentDisplay(), TestDumpHookFileIsSynced(), TestDumpHookFiltersByVerbosity() (+4 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "vaultfs_test.go"
Cohesion: 0.27
Nodes (11): inodeOf(), mustRead(), mustWrite(), openRootT(), TestOpenVaultRefusesSymlink(), TestWriteFileInPlace(), TestWriteFileKeepMeta(), TestWriteFileKeepMetaRefusesPlantedTempSibling() (+3 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "resolveBits"
Cohesion: 0.43
Nodes (4): statFunc, resolveBits(), statKey(), UpdaterPlan

### Community 127 - "CandidateDir"
Cohesion: 0.05
Nodes (39): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestParseGlobName() (+31 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "SelectOrphans"
Cohesion: 0.24
Nodes (16): appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors(), SelectOrphans() (+8 more)

### Community 130 - "plan_test.go"
Cohesion: 0.40
Nodes (11): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir(), TestTouches() (+3 more)

### Community 131 - "github.com/spf13/cobra.Command"
Cohesion: 0.14
Nodes (20): credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestParseServeFlagsRequiresCredentials(), TestSetupDumpLogRefusesSymlink() (+12 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "PlanDaemonUnitUpdate"
Cohesion: 0.21
Nodes (12): TestDaemonUnitWithMetadataOutput(), DaemonUnitWithMetadataOutput(), ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate() (+4 more)

### Community 142 - "session"
Cohesion: 0.09
Nodes (10): connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), readFrame(), Bus, queued (+2 more)

### Community 143 - "runNetworkMonitor"
Cohesion: 0.21
Nodes (7): runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString(), NewNetModel(), NetworkMonitorUseCase, StreamUseCase

### Community 144 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 145 - "hashCache"
Cohesion: 0.12
Nodes (17): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, BinaryStat, DurableStat, HashCache (+9 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.15
Nodes (15): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), NewNetworkMonitorUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle() (+7 more)

### Community 147 - "maintainerKeeper"
Cohesion: 0.46
Nodes (4): appRunning(), libDirSig(), maintainedApp, maintainerKeeper

### Community 148 - "btrfsLayoutFrom"
Cohesion: 0.17
Nodes (9): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), btrfsTypes(), TestBtrfsLayoutFromNestedMembers() (+1 more)

### Community 149 - "Recorder"
Cohesion: 0.19
Nodes (13): Target, Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start(), TestMonitorTargetsNameFilesByAbsolutePath() (+5 more)

### Community 150 - "batchInodeRows"
Cohesion: 0.18
Nodes (13): markReady(), notifySystemdReady(), inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows() (+5 more)

### Community 152 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 154 - "maintainer/plan.go"
Cohesion: 0.31
Nodes (7): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), opKind, walker

### Community 155 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 156 - "io/fs.FileInfo"
Cohesion: 0.36
Nodes (9): copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt(), fchownFromInfo(), futimesFromInfo(), readDirNames(), readlinkFD() (+1 more)

### Community 157 - "newBinary"
Cohesion: 0.28
Nodes (7): newBinary(), drain(), opNames(), sortedKeys(), exeVerdict, harnessSuite, RawAccessor

### Community 158 - "Installation"
Cohesion: 0.17
Nodes (12): Build from source, Bun-based apps (opencode), Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags, Installation, One-line installer (+4 more)

### Community 159 - "Plan"
Cohesion: 0.22
Nodes (6): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule

### Community 161 - "makeReloadHandler"
Cohesion: 0.33
Nodes (4): newControlManager(), startControlManager(), makeReloadHandler(), controlManager

### Community 162 - "sources_test.go"
Cohesion: 0.19
Nodes (10): SystemTrusted(), systemTool(), archiveMembers(), decompressed(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers() (+2 more)

### Community 163 - "parseGuardEvent"
Cohesion: 0.29
Nodes (8): bpfGuardEvent, decodeGuardEvent(), fsGateLabel(), parseGuardEvent(), processGateLabel(), TestDecodeGuardEventMatchesBinaryRead(), TestParseGuardEventFsGateLabels(), TestParseGuardEventSuspectLabels()

### Community 164 - "eventUnitTest"
Cohesion: 0.27
Nodes (4): BpfEvent, eventUnitTest, Cstr(), DecodeBpfEvent()

### Community 165 - "sync.Mutex"
Cohesion: 0.15
Nodes (7): counterStrip, newActivity(), TestRingKeepsNewest(), Counts, newRing(), activity, ring

### Community 166 - "shell"
Cohesion: 0.05
Nodes (53): fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+45 more)

### Community 168 - "wire.go"
Cohesion: 0.17
Nodes (11): TestClientAuth(), TestSASL(), clientAuth(), sameDict(), sameEntries(), sameList(), serverAuth(), signatureField() (+3 more)

### Community 169 - "Candidate"
Cohesion: 0.05
Nodes (55): appendSectionsAndEdit(), collectDiffAdditions(), TestDiffMergePreservesExistingAndParses(), TestUncoveredCandidates(), uncoveredCandidates(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), cleanupBackups() (+47 more)

### Community 172 - "Limitations"
Cohesion: 0.12
Nodes (17): TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations (+9 more)

### Community 173 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 174 - "ReadInstallCert"
Cohesion: 0.31
Nodes (9): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath() (+1 more)

### Community 175 - "NewEventFanout"
Cohesion: 0.22
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 176 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 177 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 178 - "AdmitSelfInHandover"
Cohesion: 0.21
Nodes (17): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+9 more)

### Community 182 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 191 - "AddServeFlags"
Cohesion: 0.43
Nodes (7): AddHeadlessFlag(), AddServeFlags(), init(), init(), init(), init(), init()

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "ParseEventsFlag"
Cohesion: 0.33
Nodes (4): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents()

### Community 194 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 196 - "SecretStoreNotes"
Cohesion: 0.43
Nodes (6): gitCredentialHelpers(), readOwnedRegular(), SecretStoreNotes(), TestReadOwnedRegular_RefusesSymlinkAndOtherOwner(), TestSecretStoreNotes(), WarnSecretStores()

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 201 - "formatEntry"
Cohesion: 0.50
Nodes (3): formatEntry(), sortedKeys(), sortStrings()

### Community 205 - "classify"
Cohesion: 0.12
Nodes (22): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestReadFrame() (+14 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 210 - "ResolvePinBase"
Cohesion: 0.50
Nodes (5): dirIsRootOwnedSafe(), isBpffs(), mountBpffs(), ResolvePinBase(), TestDirIsRootOwnedSafe()

### Community 211 - "runMonitor"
Cohesion: 0.19
Nodes (14): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+6 more)

### Community 212 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 213 - "dialLiveSession"
Cohesion: 0.11
Nodes (19): dialLiveSession(), applyEdit(), editAgain(), fetchConfig(), nextConfig(), putConfig(), runEditConfig(), promptPassword() (+11 more)

### Community 214 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 216 - "watchSet"
Cohesion: 0.19
Nodes (8): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 217 - "searchDirs"
Cohesion: 0.18
Nodes (10): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), resolveSoname() (+2 more)

### Community 218 - "linkView"
Cohesion: 0.29
Nodes (6): linkTarget(), newLinkView(), TestCheckLinksJudgesEachTarget(), entryKind, libPlan, linkView

### Community 219 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.13
Nodes (20): findButton, span, column(), findAll(), Finder, lowerRunes(), NewFinder(), newFindInput() (+12 more)

### Community 221 - "update/update.go"
Cohesion: 0.10
Nodes (41): applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit(), deploy(), deployGUI() (+33 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 227 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 228 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 231 - ".GrantTemporaryAccess"
Cohesion: 0.09
Nodes (21): forwardRequest, TemporaryGrant, TempRule, applyTempGrants(), TemporaryAccess, logTempGrant(), newExeTap(), planTempGrants() (+13 more)

### Community 234 - "mutedText"
Cohesion: 0.07
Nodes (47): checkGrid, filesPage, handCheck, homePage, recordForm, newLogo(), newBinaryList(), newBinaryRow() (+39 more)

### Community 235 - ".admitGated"
Cohesion: 0.12
Nodes (8): placedKey(), Caller, Role, placeableAttributes(), TestLearnKeyringFromFirstReply(), TestPlaceableAttributes(), withSchema(), Judge

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 237 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 238 - "GenerateConf"
Cohesion: 0.03
Nodes (95): collectFilesystemPrereqs(), askEncryption(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles() (+87 more)

### Community 239 - "gui/session.go"
Cohesion: 0.20
Nodes (15): ancestorEnv(), invokingHome(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField(), TestDisplayValue() (+7 more)

### Community 243 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 244 - "desktop.go"
Cohesion: 0.05
Nodes (50): installHooks(), releaseBuild(), Run(), staged(), TestEveryInstallModeMapped(), TestForwardFlagSurface(), actionBar, cell (+42 more)

### Community 246 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 250 - "Guard"
Cohesion: 0.05
Nodes (29): holdHeadless(), HeadlessLine(), fdStat, rootHandle, rootSlot, snapGuard, openRoot(), physicalParent() (+21 more)

### Community 251 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 252 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 254 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 256 - "absPath"
Cohesion: 0.05
Nodes (9): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite, launchCase, absPath() (+1 more)

### Community 257 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "Config"
Cohesion: 0.03
Nodes (132): newCatalogRefresher(), loadDaemonConfig(), noteReloadedSettings(), startCatalogRefresh(), inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted() (+124 more)

### Community 274 - "NetGuardEvent"
Cohesion: 0.09
Nodes (23): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), snapNetGuard (+15 more)

### Community 279 - "UI"
Cohesion: 0.09
Nodes (19): showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), cancelUI, TestEditTextMapsUICancel(), MultiSelectKeymap() (+11 more)

## Knowledge Gaps
- **34 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener/tools/codecheck` (+29 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 692 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **56 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `main_test.go`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `.netIntegrityContainer`?**
  _High betweenness centrality (0.044) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _34 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `go_pkg_strings` be split into smaller, more focused modules?**
  _Cohesion score 0.10709770480675407 - nodes in this community are weakly interconnected._
- **Why does `Selection` connect `selection.go` to `github.com/charmbracelet/bubbletea.Cmd`, `fileEditModel`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._
- **Should `testing.T` be split into smaller, more focused modules?**
  _Cohesion score 0.014087649402390438 - nodes in this community are weakly interconnected._
- **Why does `shQuote()` connect `IntegrationSuite` to `go_pkg_strings`, `absPath`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.runEditorHarness`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._