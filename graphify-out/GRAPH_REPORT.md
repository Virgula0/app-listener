# Graph Report - app-listener  (2026-12-19)

## Corpus Check
- 710 files · ~1,958,015 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 15 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 9126 nodes · 44598 edges · 266 communities (214 shown, 52 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 3756 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `151d1cdb`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Record
- installPage
- IntegrationSuite
- Vault
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- github.com/charmbracelet/bubbletea.Cmd
- guardUnitTest
- mkdirs
- IntegrationSuite
- GuardEvent
- mutedText
- FileTarget
- NetGuardEvent
- runNetworkGuard
- IntegrationSuite
- guard_trust.bpf.c
- gui/files.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- auth.go
- LaunchRule
- guard.bpf.c
- frame.go
- UnifiedDiff
- loginServer
- golang.org/x/sys/unix.Stat_t
- Network
- sqlite_test.go
- github.com/charmbracelet/bubbles/textarea.Model
- daemon.conf reference
- picker
- SelectOrphans
- Finder
- Message
- controlServer
- safeio.go
- secret_probe/main.go
- IntegrationSuite
- absPath
- Monitor
- selection_test.go
- integrity/integrity.go
- sync.Mutex
- stdio
- bufio.Reader
- fadeScroll
- KernelDev
- editView
- proto.go
- watchGroup
- pinstate_test.go
- .apply
- go_pkg_strings
- protectedPage
- GuardInodeKey
- html.go
- Config
- liveSession
- inode_dev
- fakeGuardRepo
- protected_test.go
- update_test.go
- BinaryEntry
- parseDaemonEvents
- rcUser
- unifiedDiffLines
- go_pkg_strconv
- serveWebSocket
- changelog.go
- downloadAndVerify
- bpfstats/main.go
- monitorUnitTest
- codecheck/main.go
- stubSystem
- runOfflineEdit
- supersede_probe.c
- Recorder
- maintainer/apply.go
- IntegrationSuite
- runMode
- verdict
- desktop.go
- pathCache
- feed.go
- NetworkMonitor
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- io/fs.FileInfo
- classify
- launch_probe.c
- README.md
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- GenerateConf
- ConfinedEntry
- buildOneGuard
- Well-known bypass classes
- vaultfs.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- InodeKey
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- logsView
- IntegrationSuite
- sources.go
- watchSet
- IntegrationSuite
- filevault_test.go
- editControlSession
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- User
- RefreshSection
- WebSocket /ws client
- LockdownStatus
- install.sh
- FileEvent
- Open
- make test-integration (rootful Docker suite)
- newTestTarget
- TrustGuard
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- daemon: permanent protection with encryption at rest
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- catalogRefresher
- serve.go
- time.Time
- daemon_multicall_test.go
- Ledger
- context.Context
- maintainer/plan.go
- tracingProg
- runView
- fakeStore
- NewEventFanout
- NodeID
- githubRelease
- gui/session.go
- eventUnitTest
- RawTarget
- reloadOnce
- backend_test.go
- graphify-refresh.sh
- .admitGated
- runWizard
- .run
- mc_tag.h
- NewMonitor
- shell
- Limitations
- releaseAssets
- newTestCollector
- headless/headless.go
- Finding
- mountsUnitTest
- NetEventType
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- journal_test.go
- AdmitSelfInHandover
- IntegrationSuite
- run
- EventType
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- session
- yaml.go
- TestMonitorUseCaseLifecycle
- UI
- .startForensicsDaemon
- secretgate/wire.go
- IntegrationSuite
- .netIntegrityContainer
- time.Duration
- kernel-prof.sh
- linkFixture
- lstatOf
- Installation
- DaemonEvent
- LibraryClosure
- github.com/spf13/cobra.Command
- github.com/stretchr/testify/suite.Suite
- monitor
- IntegrationSuite
- parseKernelRelease
- .runEditorHarness
- Gate
- linkView
- maintainer/run.go
- unix_connect.c
- IntegrationSuite
- recordFlow
- IntegrationSuite
- collectDeletePlan
- net_tester/main.go
- IntegrationSuite
- golang.org/x/sys/unix.Timespec
- MulticallError
- WithBottomBar
- plan_test.go
- inspector_probe.c
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- IntegrationSuite
- Guard
- Forensics
- Parse
- Troubleshooting
- os.File
- .eventTypeAllowed
- settled.go
- SanitizeText
- IntegrationSuite
- IntegrationSuite
- sshConfigScan
- runNetworkMonitor
- fileedit_symlink_test.go
- ebpf.LineageEvent
- storeError
- uninstallAll
- .TestRecord_GuardParity
- .run
- wm.go
- UnmarshalName
- go_pkg_embed
- secretJudge
- Candidate
- edit-protected
- fakeDeleteVault
- guardModel
- Development
- TestFormatAddr_NetworkOrderBytes
- bleedLayout
- go_pkg_github_com_testcontainers_testcontainers_go

## God Nodes (most connected - your core abstractions)
1. `Config` - 163 edges
2. `Guard` - 127 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 113 edges
5. `Load()` - 109 edges
6. `Record` - 107 edges
7. `shell` - 101 edges
8. `IntegrationSuite` - 83 edges
9. `writeConfig()` - 83 edges
10. `fileEditModel` - 77 edges

## Surprising Connections (you probably didn't know these)
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Forensics collection` --references--> `monitor()`  [INFERRED]
  docs/daemon.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `eBPF at three levels` --references--> `monitor()`  [INFERRED]
  docs/how-it-works.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (266 total, 52 thin omitted)

### Community 0 - "Record"
Cohesion: 0.04
Nodes (98): marks, pivotQuery, builder, tree, episodeHit, Options, enums, instance (+90 more)

### Community 1 - "installPage"
Cohesion: 0.05
Nodes (34): anyDaemonRunning(), actionGate, binSource, installAction, installedBinary, InstallMode, installPage, InstallRequest (+26 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "Vault"
Cohesion: 0.05
Nodes (45): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), entryOf(), decryptDirectories(), TestDecryptDirectoriesEmpty(), deprovisionKind, migrationTarget (+37 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.05
Nodes (108): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+100 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.07
Nodes (64): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file(), emit_file_write(), emit_kern(), emit_unix_peer() (+56 more)

### Community 7 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (12): recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+4 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (28): DrainUntilSignal(), displayEntries(), resolveGuardConfig(), runGuard(), runGuardHeadless(), runGuardTUI(), addErrKind, TestWithChmodDropWriteNeedsReadOnly() (+20 more)

### Community 9 - "mkdirs"
Cohesion: 0.09
Nodes (50): fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched(), newWatchPattern(), newFakeInotify() (+42 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 11 - "GuardEvent"
Cohesion: 0.10
Nodes (14): holdHeadless(), HeadlessLine(), fakeTapGuard, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), GuardEvent (+6 more)

### Community 12 - "mutedText"
Cohesion: 0.06
Nodes (43): binaryList, filesPage, homePage, panel, recordForm, statusTile, newLogo(), newBinaryList() (+35 more)

### Community 13 - "FileTarget"
Cohesion: 0.07
Nodes (23): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+15 more)

### Community 14 - "NetGuardEvent"
Cohesion: 0.08
Nodes (12): snapNetGuard, NetGuardEvent, NetworkGuardRepository, NetEngines, netGuardEventLine, fakeGuard, fakeMonitor, fakeNet (+4 more)

### Community 15 - "runNetworkGuard"
Cohesion: 0.11
Nodes (22): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), WithSuspectsFrom() (+14 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (73): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+65 more)

### Community 18 - "gui/files.go"
Cohesion: 0.03
Nodes (20): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panelRenderer (+12 more)

### Community 19 - "fileEditModel"
Cohesion: 0.07
Nodes (35): clipLabel(), humanSize(), newFileEditModel(), paneTitle(), sortNodes(), inodeOf(), maxLineWidth(), selectNamed() (+27 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.22
Nodes (17): BPF_KRETPROBE(), emit_event(), fill_task(), get_netns(), get_socket_proto(), read_inet_addr(), trace_accept(), trace_accept4() (+9 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.12
Nodes (57): NewDaemonUseCase(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged() (+49 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (37): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+29 more)

### Community 23 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 24 - "LaunchRule"
Cohesion: 0.05
Nodes (62): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+54 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "frame.go"
Cohesion: 0.05
Nodes (48): Service, bootID(), newForensicsRouter(), forensicsCS(), send(), TestControl_ForensicsRefusedBeforeAuth(), TestDataset_ResumeAppendsNeverRewrites(), testForensicsAutostart() (+40 more)

### Community 27 - "UnifiedDiff"
Cohesion: 0.13
Nodes (19): refreshCatalogConfig(), confirmUnit(), changedLines(), TestUnifiedDiffInsertedSectionStartsAtItsHeader(), TestUnifiedDiffMatchesDifflibWithoutHeaders(), TestUnifiedDiffRemovedSectionStartsAtItsHeader(), TestUnifiedDiff(), TestUnifiedDiffIdentical() (+11 more)

### Community 28 - "loginServer"
Cohesion: 0.07
Nodes (27): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+19 more)

### Community 29 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.08
Nodes (31): placedWalk, treeJudge, TestNoteRootMountFollowsMountID(), confineBelow(), inUserHome(), hostVouchedDevs(), isFuseType(), parseMountDev() (+23 more)

### Community 30 - "Network"
Cohesion: 0.12
Nodes (10): netGuardPill(), newExeResolver(), guardRow(), clonePolicy(), NetExtra, NetPolicy, Network, NewNetwork() (+2 more)

### Community 31 - "sqlite_test.go"
Cohesion: 0.19
Nodes (33): openForensicsStore(), testStore(), checkPrivate(), DB, Open(), preparePath(), collect(), dbPath() (+25 more)

### Community 32 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.10
Nodes (20): lineStyles, pos, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle() (+12 more)

### Community 33 - "daemon.conf reference"
Cohesion: 0.09
Nodes (22): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+14 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

### Community 36 - "Finder"
Cohesion: 0.13
Nodes (19): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+11 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (14): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), backend, backendOp (+6 more)

### Community 38 - "controlServer"
Cohesion: 0.19
Nodes (7): swapFile(), authSelfPeer(), startControlServer(), TestRecordFailureLockout(), serveAuthed(), configEditor, controlServer

### Community 39 - "safeio.go"
Cohesion: 0.07
Nodes (45): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), TestDaemonUnitWithMetadataOutput(), dupFD(), installFileAs() (+37 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.17
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.05
Nodes (8): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, absPath()

### Community 43 - "Monitor"
Cohesion: 0.11
Nodes (4): decodeEventTail(), Monitor, exeKey, watchedInode

### Community 44 - "selection_test.go"
Cohesion: 0.22
Nodes (11): clipboardText(), setClipboard(), cellOf(), repeat(), selKey(), TestSelectionEditing(), TestSelectionLargeDelete(), TestSelectionMouseDrag() (+3 more)

### Community 45 - "integrity/integrity.go"
Cohesion: 0.17
Nodes (8): Encoder, Key, Load(), fakeMaster(), TestHMAC_KeyIsHKDFDerivedNotRaw(), TestLoad_RefusesShortKey(), encodeProc(), encodeRecord()

### Community 46 - "sync.Mutex"
Cohesion: 0.10
Nodes (9): fakeEngines, fyneLogFilter, TestNetWatch_TouchAndTaintedExec(), newActivity(), TestRingKeepsNewest(), Counts, newRing(), activity (+1 more)

### Community 47 - "stdio"
Cohesion: 0.05
Nodes (15): main(), report(), denied(), main(), put(), wait_then_read(), dump_via_debugfs(), main() (+7 more)

### Community 48 - "bufio.Reader"
Cohesion: 0.14
Nodes (16): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), readTimeoutLine() (+8 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (16): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newFadeScroll(), newTestFadeScroll(), settle() (+8 more)

### Community 50 - "KernelDev"
Cohesion: 0.06
Nodes (54): fdStat, inodeBatchFn, rootSlot, BinaryStat, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot() (+46 more)

### Community 51 - "editView"
Cohesion: 0.11
Nodes (11): codeEntry, editView, handButton, Entry, showConfirm(), fileSize(), joinRel(), newCodeEntry() (+3 more)

### Community 52 - "proto.go"
Cohesion: 0.06
Nodes (28): Client, File, Progress, TrustItem, User, childEnv(), launch(), Start() (+20 more)

### Community 53 - "watchGroup"
Cohesion: 0.05
Nodes (74): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+66 more)

### Community 54 - "pinstate_test.go"
Cohesion: 0.29
Nodes (14): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+6 more)

### Community 55 - ".apply"
Cohesion: 0.12
Nodes (14): Apply(), DeleteBackup(), Outcome, ProgressFunc, TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal() (+6 more)

### Community 56 - "go_pkg_strings"
Cohesion: 0.12
Nodes (18): tempJournalRow, invalidPassword, recordTick, linkedFile, argvMatch, launchRule, trustEvent, btrfsIoctlFsInfoArgs (+10 more)

### Community 57 - "protectedPage"
Cohesion: 0.05
Nodes (20): backendLink, checkGrid, configView, forwardForm, forwardView, installUI, protectedPage, recordReview (+12 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (70): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), confineConnect() (+62 more)

### Community 59 - "html.go"
Cohesion: 0.15
Nodes (29): bytesText(), eventViewOf(), outcomeClass(), outcomeText(), procText(), renderHTML(), scoreText(), shown() (+21 more)

### Community 60 - "Config"
Cohesion: 0.03
Nodes (92): configuredUnder(), newCatalogRefresher(), TestConfiguredUnder(), loadDaemonConfig(), makeReloadHandler(), newDaemonModel(), noteReloadedSettings(), runTUI() (+84 more)

### Community 61 - "liveSession"
Cohesion: 0.09
Nodes (27): dialLiveSession(), DialForensics(), PromptForensicsPassword(), startForensics(), parseErr(), TestLiveSessionConfigAndPut(), applyEdit(), checkAndApply() (+19 more)

### Community 62 - "inode_dev"
Cohesion: 0.09
Nodes (36): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+28 more)

### Community 63 - "fakeGuardRepo"
Cohesion: 0.04
Nodes (32): ensurePinStateFilePlaceholder(), ensurePlaceholder(), writeInPlace(), bootstrapSelfProtectPlaceholders(), readTempJournal(), stripTempJournal(), TestTempJournalRoundTripInPlace(), writeTempJournal() (+24 more)

### Community 64 - "protected_test.go"
Cohesion: 0.21
Nodes (14): fakeLink, newFakeLink(), protectedShell(), TestForwardRefusesOwnExecutable(), TestProtectedEditFlow(), TestProtectedLiveCardsGated(), TestRecordReviewExtendsAnExistingSection(), confirmOpen() (+6 more)

### Community 65 - "update_test.go"
Cohesion: 0.10
Nodes (19): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchGUIWithoutAsset(), TestFetchReleases(), TestFetchReleasesHTTPError() (+11 more)

### Community 66 - "BinaryEntry"
Cohesion: 0.08
Nodes (24): binaryVerifyState, HashStore, keptEntries, sharedHashEntry, BinaryEntry, checkBtrfsKeys(), ensureBtrfsLayout(), canonicalBinaryPath() (+16 more)

### Community 67 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 68 - "rcUser"
Cohesion: 0.11
Nodes (51): rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), BunLauncherEnvCurrent(), bunTargets(), EnsureAddKeysToAgent() (+43 more)

### Community 69 - "unifiedDiffLines"
Cohesion: 0.24
Nodes (8): groupOpCodes(), isHeaderLine(), slideOp(), slideToHeaders(), TestSlideToHeadersKeepsAValidEdit(), unifiedDiffLines(), unifiedRange(), writePrefixed()

### Community 70 - "go_pkg_strconv"
Cohesion: 0.25
Nodes (6): requestError, bootPID, FileClass, DefaultClassify(), TestEnums_JSONUsesNames(), TestEnums_UnknownNameRefused()

### Community 71 - "serveWebSocket"
Cohesion: 0.17
Nodes (9): configureWebSocket(), sameOrigin(), serveWebSocket(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing(), writeSnapshot(), writeSnapshotLoop(), servedModel (+1 more)

### Community 72 - "changelog.go"
Cohesion: 0.08
Nodes (46): newChangelogModel(), showChangelog(), class, classOf(), column(), dedent(), Edit(), leadingIndent() (+38 more)

### Community 73 - "downloadAndVerify"
Cohesion: 0.18
Nodes (15): installHooks(), staged(), downloadAndVerify(), downloadFile(), downloadReleaseFiles(), FetchLatest(), fetchPair(), fetchRelease() (+7 more)

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "monitorUnitTest"
Cohesion: 0.13
Nodes (4): sameInode(), dirTarget(), newMountTable(), monitorUnitTest

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "stubSystem"
Cohesion: 0.18
Nodes (17): NewForensicsSession(), fakeForensicsDaemon(), TestForensicsSession_AuthRefused(), TestForensicsSession_AuthThenFramesThenEnd(), TestForensicsSession_RefusesLineBreakInPassword(), everyVerb(), TestForensicsCmd_BadFlagsRefusedBeforeDaemon(), TestForensicsCmd_RefusedWhenDaemonDown() (+9 more)

### Community 78 - "runOfflineEdit"
Cohesion: 0.06
Nodes (35): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource() (+27 more)

### Community 79 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 80 - "Recorder"
Cohesion: 0.07
Nodes (39): confirmExtend(), Target, appletLine(), beyondEvents(), classifyGroup(), classifyLibs(), finishBinary(), innermostResource() (+31 more)

### Community 81 - "maintainer/apply.go"
Cohesion: 0.15
Nodes (10): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openDir(), removeAll() (+2 more)

### Community 82 - "IntegrationSuite"
Cohesion: 0.22
Nodes (7): netMonitorEvent, fmtEvents(), IntegrationSuite, netEventUint(), netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 83 - "runMode"
Cohesion: 0.11
Nodes (29): offerDaemonStart(), runDiffCatalog(), needsBinary(), runMode(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary() (+21 more)

### Community 84 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 85 - "desktop.go"
Cohesion: 0.04
Nodes (47): releaseBuild(), Run(), TestEveryInstallModeMapped(), adaptiveGrid, buttonCursor, gapVBox, handCheck, handCheckGroup (+39 more)

### Community 86 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 87 - "feed.go"
Cohesion: 0.07
Nodes (38): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+30 more)

### Community 88 - "NetworkMonitor"
Cohesion: 0.13
Nodes (9): BinariesSummary(), TestBinariesSummary(), PumpRingbuf(), NewNetworkMonitor(), putBtrfsLayout(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey() (+1 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "io/fs.FileInfo"
Cohesion: 0.20
Nodes (14): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+6 more)

### Community 92 - "classify"
Cohesion: 0.19
Nodes (12): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+4 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.11
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 94 - "README.md"
Cohesion: 0.21
Nodes (8): Daemon configuration, Events, Flags, monitor: see what touches a path, Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 95 - "NetGuard"
Cohesion: 0.07
Nodes (20): reasonText(), eventTypeKey(), mcNameKey(), statInodeKey(), codeVouched(), isTraced(), judgePasses(), loaderEnv() (+12 more)

### Community 96 - "check-compatibility.sh"
Cohesion: 0.38
Nodes (11): fail(), load_config(), lsm_bpf_instructions(), note(), pass(), read_config(), require_config(), section() (+3 more)

### Community 97 - "BPF verifier 1M-insn complexity budget"
Cohesion: 0.20
Nodes (8): PR vs base verifier cost comparison, Verifier gate workflow, bpf_loop() helper, tools/bpfstats verifier cost tool, static __noinline BPF-to-BPF helpers with args struct, rename-over-guarded-file bypass, xres_move cross-resource move POC, Kernel floor (5.8 / 5.10 / 5.17)

### Community 98 - "Inode-based (dev:ino) executable identity"
Cohesion: 0.18
Nodes (7): CheckBPFLSM preflight, internal/infrastructure shared eBPF kernel, Ports & adapters layering (cmd -> usecase -> repository -> engines), jit_provenance ledger (guard_jit_origin), daemon --check / --verifier-only preflight, guard mode (LSM whitelist/blacklist), network-guard mode

### Community 99 - "GenerateConf"
Cohesion: 0.06
Nodes (45): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), askEncryption(), sectionsFromCandidates(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH() (+37 more)

### Community 100 - "ConfinedEntry"
Cohesion: 0.14
Nodes (31): ConfirmGiven(), ConfirmPending(), Inspect(), Pending(), stillHolds(), openLedger(), TestConfirmGivenNeedsTheReviewedContent(), TestConfirmPendingNeverOpensALineTheLedgerDoesNotRefuse() (+23 more)

### Community 101 - "buildOneGuard"
Cohesion: 0.11
Nodes (30): multicallAdmissible(), buildOneGuard(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), startSelfGuard(), AdmissionCheck, VettedInode (+22 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "vaultfs.go"
Cohesion: 0.08
Nodes (32): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent() (+24 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.10
Nodes (12): dump(), main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer() (+4 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "InodeKey"
Cohesion: 0.04
Nodes (42): analyzer, histKey, histState, TestLogsPrintsFilteredEntries(), Engines, Env, netFeed, netWatch (+34 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.17
Nodes (9): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), btrfsTypes(), TestBtrfsLayoutFromNestedMembers() (+1 more)

### Community 110 - "logsView"
Cohesion: 0.13
Nodes (10): printLogs(), Commands that stop working, logBatch, logsView, logCell(), setWarn(), Format(), Entry (+2 more)

### Community 112 - "sources.go"
Cohesion: 0.15
Nodes (11): archiveMembers(), decompressed(), libDirDev(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem() (+3 more)

### Community 113 - "watchSet"
Cohesion: 0.13
Nodes (14): addSystemBinary(), catalogWatchPlan(), isSymlink(), newWatchSet(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), fakeInotify, watchDir (+6 more)

### Community 115 - "filevault_test.go"
Cohesion: 0.08
Nodes (48): ensureRecoverySidecar(), harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord() (+40 more)

### Community 116 - "editControlSession"
Cohesion: 0.21
Nodes (10): readClientLines(), streamEvents(), newTestSession(), TestEditControlSessionEndIdempotent(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), countingHandler, editControlSession (+2 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "User"
Cohesion: 0.04
Nodes (91): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), catalogPatterns(), inHome() (+83 more)

### Community 121 - "RefreshSection"
Cohesion: 0.04
Nodes (83): sharedSection(), LibraryBlock, NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, IsScript() (+75 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "FileEvent"
Cohesion: 0.08
Nodes (10): fakeFiles, monitorSource, snapMonitor, FileEvent, LineageEvent, LineageType, MonitorRepository, newFakeMonitorRepo() (+2 more)

### Community 127 - "Open"
Cohesion: 0.15
Nodes (21): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+13 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 130 - "TrustGuard"
Cohesion: 0.05
Nodes (24): argvMatches, GlobChild, statFunc, tempGrant, trustRows, setSupersedeTrust(), liveTrust(), cStr() (+16 more)

### Community 131 - "testing.T"
Cohesion: 0.01
Nodes (212): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+204 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (16): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+8 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.16
Nodes (7): drain(), readEvents(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), catalogRefresher, debouncer

### Community 143 - "serve.go"
Cohesion: 0.14
Nodes (21): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals(), runServe() (+13 more)

### Community 144 - "time.Time"
Cohesion: 0.12
Nodes (10): LockedError, sweepID, sweepMemo, Progress, listEntries(), protoString(), Seen, dirEntry (+2 more)

### Community 145 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.06
Nodes (23): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), candidates(), confirmAll(), describe(), record(), run() (+15 more)

### Community 147 - "context.Context"
Cohesion: 0.05
Nodes (33): applySchema(), degradedText(), Collector, Verdict, NewEncoder(), TestEncoder_FramingIsUnambiguous(), loadDataset(), scanDataset() (+25 more)

### Community 148 - "maintainer/plan.go"
Cohesion: 0.29
Nodes (9): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), libPlan, op, opKind (+1 more)

### Community 149 - "tracingProg"
Cohesion: 0.19
Nodes (11): lsmHook, trustHook, attachments(), attachTwin(), fexit(), kernelHasUniqueFunc(), loadObjects(), putBtrfsLayout() (+3 more)

### Community 150 - "runView"
Cohesion: 0.07
Nodes (18): logGrid, logHook, logLine, runView, stageItem, stageState, logRow(), logStyle() (+10 more)

### Community 152 - "NewEventFanout"
Cohesion: 0.24
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 153 - "NodeID"
Cohesion: 0.08
Nodes (51): fixture, Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover, builder, edgeKey (+43 more)

### Community 154 - "githubRelease"
Cohesion: 0.17
Nodes (24): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), applyUpdate(), compareStableVersions(), deploy(), fetchGUI() (+16 more)

### Community 155 - "gui/session.go"
Cohesion: 0.11
Nodes (23): invokingIDs(), cleanupSessionEnv(), readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), detectWM() (+15 more)

### Community 156 - "eventUnitTest"
Cohesion: 0.27
Nodes (4): BpfEvent, eventUnitTest, Cstr(), DecodeBpfEvent()

### Community 157 - "RawTarget"
Cohesion: 0.27
Nodes (10): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+2 more)

### Community 158 - "reloadOnce"
Cohesion: 0.04
Nodes (63): CheckBPFLSM(), CheckEBPF(), newControlManager(), startControlManager(), awaitStartupOrSignal(), backingDeviceUnion(), buildGuards(), catchLifecycleSignals() (+55 more)

### Community 159 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 162 - "runWizard"
Cohesion: 0.03
Nodes (96): confirmMasterKeyOverwrite(), runGenKey(), TestVerifyEncryptionStateSkipsNoVaultRoots(), applyLiveRefresh(), buildBinaryIfNeeded(), certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled() (+88 more)

### Community 163 - ".run"
Cohesion: 0.11
Nodes (4): IntegrationSuite, IntegrationSuite, launchCase, TestClientVerifyRunsBeforeAnythingIsSent()

### Community 164 - "mc_tag.h"
Cohesion: 0.24
Nodes (10): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+2 more)

### Community 165 - "NewMonitor"
Cohesion: 0.16
Nodes (7): daemonEngines, bootNow(), NewMonitor(), WithLineage(), RealFileEngines(), monitorHarness, Option

### Community 166 - "shell"
Cohesion: 0.05
Nodes (38): daemonPage, daemonState, pageDef, pageID, reel, resizeWatch, runHost, shell (+30 more)

### Community 167 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 168 - "releaseAssets"
Cohesion: 0.21
Nodes (12): archAssets(), assetsFor(), checkUpdatePreconditions(), guiAssetsFor(), sanityCheckBinary(), TestAssetsFor(), TestGUIAssetsFor(), TestResolveAssetsPicksArch() (+4 more)

### Community 169 - "newTestCollector"
Cohesion: 0.13
Nodes (19): tapGuard, newTestCollector(), TestCollector_AnalyzesAtStopAndReportsOnce(), TestCollector_EngineFailureDegradesSegment(), TestCollector_StoresMonitorAndSealsInterrupted(), TestCollector_TapOverflowCountsDrops(), NewEventTaps(), fakeGuardRepo (+11 more)

### Community 170 - "headless/headless.go"
Cohesion: 0.36
Nodes (6): Check(), CheckGUI(), inspect(), buildTiny(), TestCheck(), TestCheckGUI()

### Community 171 - "Finding"
Cohesion: 0.06
Nodes (46): epRule, idRule, saved, findingLine(), logFinding(), loadSaved(), Fact, Finding (+38 more)

### Community 173 - "NetEventType"
Cohesion: 0.12
Nodes (12): fakeNet, snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), newNetEventChecks(), NetEventTypes() (+4 more)

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "process_vm_readv.c"
Cohesion: 0.24
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 178 - "journal_test.go"
Cohesion: 0.11
Nodes (28): clearLogs(), stubClear(), TestLogsClear(), TestLogsClearReportsVacuumError(), closeRunWarning(), daemonTestPage(), logEntries(), newTestWindow() (+20 more)

### Community 179 - "AdmitSelfInHandover"
Cohesion: 0.18
Nodes (18): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+10 more)

### Community 181 - "run"
Cohesion: 0.16
Nodes (15): installGUI(), channelOf(), deployGUI(), InstalledGUIVersion(), InstalledVersion(), Latest(), readInstalledVersion(), run() (+7 more)

### Community 182 - "EventType"
Cohesion: 0.07
Nodes (28): selfEventsFor(), bpfGuardEvent, BusClient, EventType, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), AttestBusClient(), busClientKey() (+20 more)

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 189 - "session"
Cohesion: 0.19
Nodes (6): TestReadFrame(), decodeFrame(), readFrame(), queued, senderQueue, session

### Community 190 - "yaml.go"
Cohesion: 0.37
Nodes (8): decodeYAMLContainer(), decodeYAMLNode(), emitYAMLMap(), emitYAMLSeq(), emitYAMLValue(), renderYAML(), yamlKey(), yamlNode

### Community 191 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.18
Nodes (12): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle(), TestMonitorUseCaseStartError() (+4 more)

### Community 192 - "UI"
Cohesion: 0.07
Nodes (21): nextConfig(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), cancelUI, confirmUI, deleteUI (+13 more)

### Community 194 - "secretgate/wire.go"
Cohesion: 0.26
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 197 - "time.Duration"
Cohesion: 0.12
Nodes (15): procStats, statsSample, duration(), formatClock(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 199 - "linkFixture"
Cohesion: 0.43
Nodes (7): newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget(), TestCheckLinksRefusesUserFiles(), TestCheckLinksSeesThePlannedTree()

### Community 201 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 202 - "DaemonEvent"
Cohesion: 0.10
Nodes (33): ServeConfig, UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), runDaemonUI(), runHeadless(), runServedTUI() (+25 more)

### Community 203 - "LibraryClosure"
Cohesion: 0.09
Nodes (22): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), LibraryClosure() (+14 more)

### Community 204 - "github.com/spf13/cobra.Command"
Cohesion: 0.04
Nodes (77): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+69 more)

### Community 205 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.15
Nodes (8): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), ReadMountinfo(), unescapeMountinfo(), mountTable, editorHarness

### Community 206 - "monitor"
Cohesion: 0.05
Nodes (41): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+33 more)

### Community 209 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 211 - "Gate"
Cohesion: 0.15
Nodes (6): userGate, connectionGone(), Gate, Listen(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 212 - "linkView"
Cohesion: 0.43
Nodes (3): linkTarget(), entryKind, linkView

### Community 213 - "maintainer/run.go"
Cohesion: 0.23
Nodes (12): rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), planFrom(), newStage(), Run(), runSandbox() (+4 more)

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 216 - "recordFlow"
Cohesion: 0.10
Nodes (24): encryptBlocker(), newRecordFlow(), confirmAndApply(), declined(), lines(), offerBackupDeletion(), pickBinaries(), pickEncryption() (+16 more)

### Community 218 - "collectDeletePlan"
Cohesion: 0.07
Nodes (48): systemPatterns(), systemRule(), applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptTargets(), decryptWithBar(), dropNestedRoots() (+40 more)

### Community 219 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 225 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 226 - "plan_test.go"
Cohesion: 0.40
Nodes (12): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir() (+4 more)

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 232 - "Guard"
Cohesion: 0.05
Nodes (22): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), deferredBinary, exeRow, rootHandle, supersededBinary (+14 more)

### Community 233 - "Forensics"
Cohesion: 0.25
Nodes (8): Command tree, Datasets, Defaults, Findings, Forensics, Reports, Requirements, Verdicts

### Community 234 - "Parse"
Cohesion: 0.09
Nodes (33): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+25 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 237 - "os.File"
Cohesion: 0.04
Nodes (72): heldRole, ReplacementCheck, Multicall, MulticallKind, bunAutoloadsBunfig(), bunGraphFlags(), bunSection(), TestBunGraphFlags() (+64 more)

### Community 238 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 239 - "settled.go"
Cohesion: 0.57
Nodes (5): openBeneath(), dirHoldsOnly(), entryMatches(), fileHolds(), holdsOnly()

### Community 240 - "SanitizeText"
Cohesion: 0.07
Nodes (20): newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs(), appRunning(), libDirSig() (+12 more)

### Community 247 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 248 - "runNetworkMonitor"
Cohesion: 0.10
Nodes (13): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString() (+5 more)

### Community 249 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 254 - "uninstallAll"
Cohesion: 0.06
Nodes (50): installedFacultatives(), removeFacultative(), removeFacultatives(), TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), askDecrypt(), cleanOrphanedMetadata(), confirmKeyDeletion(), decryptStep() (+42 more)

### Community 258 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 261 - ".run"
Cohesion: 0.18
Nodes (6): peerCred(), TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 262 - "wm.go"
Cohesion: 0.08
Nodes (26): reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket(), poll() (+18 more)

### Community 268 - "secretJudge"
Cohesion: 0.15
Nodes (8): placedKey(), secretJudge, SecretService, LiveGuardAt(), Caller, Role, Scope, Judge

### Community 271 - "Candidate"
Cohesion: 0.04
Nodes (46): symlinkTargetGlob(), TestUncoveredCandidates(), uncoveredCandidates(), groupCandidates(), pickDirectories(), pickFromCandidates(), TestGroupCandidates(), Candidate (+38 more)

### Community 272 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 275 - "guardModel"
Cohesion: 0.05
Nodes (44): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+36 more)

### Community 278 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 282 - "TestFormatAddr_NetworkOrderBytes"
Cohesion: 0.50
Nodes (4): rawWords(), TestFormatAddr_NetworkOrderBytes(), FormatAddr(), Ntohs()

### Community 288 - "go_pkg_github_com_testcontainers_testcontainers_go"
Cohesion: 0.11
Nodes (6): inNosuidNamespace(), infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

## Knowledge Gaps
- **36 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+31 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 791 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **52 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `go_pkg_github_com_testcontainers_testcontainers_go`, `.startForensicsDaemon`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `.run`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`?**
  _High betweenness centrality (0.047) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _36 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Record` be split into smaller, more focused modules?**
  _Cohesion score 0.044438422977916274 - nodes in this community are weakly interconnected._
- **Why does `shQuote()` connect `IntegrationSuite` to `go_pkg_github_com_testcontainers_testcontainers_go`, `IntegrationSuite`, `IntegrationSuite`, `absPath`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.runEditorHarness`, `IntegrationSuite`, `go_pkg_strings`, `IntegrationSuite`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Should `installPage` be split into smaller, more focused modules?**
  _Cohesion score 0.05454545454545454 - nodes in this community are weakly interconnected._
- **Why does `EventType` connect `EventType` to `buildOneGuard`, `Guard`, `guardUnitTest`, `secretJudge`, `FileTarget`, `NetGuardEvent`, `Recorder`, `AdmitSelfInHandover`, `verdict`, `watchGroup`, `go_pkg_strings`, `GuardInodeKey`, `eventUnitTest`, `FileEvent`, `fakeGuardRepo`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._