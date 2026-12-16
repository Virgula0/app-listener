# Graph Report - app-listener  (2026-12-16)

## Corpus Check
- 598 files · ~1,867,685 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 18 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7874 nodes · 37226 edges · 257 communities (204 shown, 53 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3255 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ea44b735`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- runView
- os.File
- IntegrationSuite
- Vault
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- guardModel
- guardUnitTest
- mkdirs
- IntegrationSuite
- BinaryEntry
- SanitizeText
- GuardInodeKey
- github.com/charmbracelet/bubbletea.Cmd
- recordFlow
- IntegrationSuite
- guard_trust.bpf.c
- tabs.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- auth.go
- LaunchRule
- guard.bpf.c
- sync.Mutex
- find_test.go
- loginServer
- OpenSystemPlaced
- Candidate
- TestMonitorUseCaseLifecycle
- Parse
- Guard
- picker
- SelectOrphans
- time.Duration
- Message
- controlServer
- guard_path_rename
- secret_probe/main.go
- IntegrationSuite
- absPath
- monitorUnitTest
- NetEventType
- fileedit_model_test.go
- IntegrationSuite
- stdio
- editView
- fadeScroll
- binaryVetter
- go_pkg_strings
- Client
- watchGroup
- FileTarget
- .apply
- WithSuspectsFrom
- protectedPage
- engine
- GuardEvent
- journal
- reloadOnce
- exe_supersede.h
- TempBinary
- Network
- runOfflineEdit
- gui/session.go
- watchSet
- rcUser
- liveSession
- .filterEvent
- update_test.go
- Monitor
- fcntl
- bpfstats/main.go
- cursor.go
- codecheck/main.go
- releasesSince
- github.com/spf13/cobra.Command
- process_vm_readv.c
- Recorder
- maintainer/apply.go
- RefreshSection
- PlanDaemonUnitUpdate
- NetGuardEvent
- BrowserPolicy
- RunCmd
- feed.go
- newTestTarget
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- networkPage
- KernelDev
- prctl_exe_swap.c
- README.md
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- FileEvent
- dialLiveSession
- buildOneGuard
- Well-known bypass classes
- compileGlobNames
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- planUpdaters
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- github.com/charmbracelet/bubbles/textarea.Model
- IntegrationSuite
- changelog.go
- Config
- IntegrationSuite
- Active
- mc_tag.h
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- .TestRecord_GuardParity
- GenerateConf
- WebSocket /ws client
- launch_probe.c
- install.sh
- maintainerKeeper
- controlManager
- make test-integration (rootful Docker suite)
- IntegrationSuite
- plan_test.go
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- RunWith
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- catalogRefresher
- serve.go
- update/update.go
- daemon_multicall_test.go
- Ledger
- vaultfs.go
- filevault.go
- .admitGated
- fakeStore
- net_tester/main.go
- IntegrationSuite
- NetworkMonitor
- session
- bufio.Reader
- maintainer/plan.go
- Installation
- backend_test.go
- graphify-refresh.sh
- layout.go
- installPage
- IntegrationSuite
- watchPattern
- Prereq
- shell
- find
- daemon.conf reference
- changelog_test.go
- .populateWatchInodes
- Binary
- Plan
- inode_dev
- IntegrationSuite
- inet_connect.c
- netinject.c
- app-listener documentation
- searchDirs
- .exeKeys
- uninstallAll
- parseDaemonEvents
- DiscoverInfraBinaries
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- tempGrantSetup
- record
- Self-updating apps and the catalog
- io.Reader
- wire.go
- TestCleanRel
- .netIntegrityContainer
- Limitations
- kernel-prof.sh
- pathCache
- RawTarget
- time.Time
- daemon: permanent protection with encryption at rest
- EventType
- mountTable
- monitor
- IntegrationSuite
- sshConfigScan
- fileedit_symlink_test.go
- .eventTypeAllowed
- sources_test.go
- run.go
- unix_connect.c
- IntegrationSuite
- Gate
- CandidateDir
- shQuote
- linkView
- edit-protected
- supersede_probe.c
- WithBottomBar
- inspector_probe.c
- io/fs.FileInfo
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- os.FileMode
- Troubleshooting
- loadDaemonConfig
- bpfLsmListed
- Development
- IntegrationSuite
- main_test.go
- classify
- hashCache
- bleedLayout
- network monitor: see what a program talks to
- monitor: see what touches a path
- runGenKey
- writeWithin
- certifyInstall
- parseKernelRelease
- golang.org/x/sys/unix.Timespec
- fileID
- MulticallError

## God Nodes (most connected - your core abstractions)
1. `Config` - 163 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 110 edges
4. `Load()` - 107 edges
5. `absPath()` - 105 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 70 edges

## Surprising Connections (you probably didn't know these)
- `Modes` --references--> `monitor()`  [INFERRED]
  docs/README.md → integrationtests/secret_probe/main.go
- `Editor keys` --references--> `Delete()`  [INFERRED]
  docs/edit-protected.md → internal/backups/backups.go
- `Commands that stop working` --references--> `find()`  [INFERRED]
  docs/limitations.md → internal/backups/backups.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (257 total, 53 thin omitted)

### Community 0 - "runView"
Cohesion: 0.06
Nodes (11): daemonPage, logGrid, runHost, runView, stageItem, stageState, journalLine(), TestJournalLine() (+3 more)

### Community 1 - "os.File"
Cohesion: 0.05
Nodes (61): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), heldRole, VettedInode, Multicall, MulticallKind (+53 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (7): configBinaryLines(), probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), watchPathsInConfig(), IntegrationSuite

### Community 3 - "Vault"
Cohesion: 0.04
Nodes (52): decryptDirectories(), TestDecryptDirectoriesEmpty(), deprovisionKind, migrationTarget, isFileVaultCiphertext(), isRegularFileTarget(), writeTempWithMetadata(), classifyDeprovision() (+44 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (94): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+86 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "guardModel"
Cohesion: 0.06
Nodes (39): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+31 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (23): addErrKind, ReplacementCheck, classifyAddErr(), eventMask(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest (+15 more)

### Community 9 - "mkdirs"
Cohesion: 0.07
Nodes (57): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+49 more)

### Community 11 - "BinaryEntry"
Cohesion: 0.09
Nodes (36): binaryVerifyState, HashStore, sharedHashEntry, BinaryEntry, checkBtrfsKeys(), ConfinedEntry(), claimHash(), hashFileShared() (+28 more)

### Community 12 - "SanitizeText"
Cohesion: 0.05
Nodes (55): binaryRow, checkGrid, counterStrip, filesPage, handCheck, homePage, iconTile, multiAnswer (+47 more)

### Community 13 - "GuardInodeKey"
Cohesion: 0.05
Nodes (49): BusClient, inodeBatchFn, keptEntries, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), AttestBusClient(), busClientKey(), execStamp(), imageOf() (+41 more)

### Community 14 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (13): recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+5 more)

### Community 15 - "recordFlow"
Cohesion: 0.14
Nodes (17): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+9 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (20): appTheme, clickPanel, iconTileRenderer, navItem, navItemRenderer, panelRenderer, pillRenderer, tabBar (+12 more)

### Community 19 - "fileEditModel"
Cohesion: 0.09
Nodes (10): clipLabel(), humanSize(), listEntries(), paneTitle(), sortNodes(), chownUser, fileEditMode, fileEditModel (+2 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.23
Nodes (16): BPF_KRETPROBE(), emit_event(), get_netns(), get_socket_proto(), is_watched_binary(), read_inet_addr(), trace_accept(), trace_accept4() (+8 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.13
Nodes (55): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+47 more)

### Community 22 - "Resource"
Cohesion: 0.05
Nodes (14): fakeDaemon, Resource, narrowInLockedVault(), GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase (+6 more)

### Community 23 - "auth.go"
Cohesion: 0.12
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 24 - "LaunchRule"
Cohesion: 0.07
Nodes (46): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+38 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (81): exe_refused(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args(), chmod_only_drops_write() (+73 more)

### Community 26 - "sync.Mutex"
Cohesion: 0.05
Nodes (19): argvMatches, refusedReplacements, tempGrant, trustRows, deleteResKeys(), setSupersedeTrust(), liveTrust(), cStr() (+11 more)

### Community 27 - "find_test.go"
Cohesion: 0.20
Nodes (20): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+12 more)

### Community 28 - "loginServer"
Cohesion: 0.06
Nodes (32): newCatalogRefresher(), markReady(), markReadyWithLogin(), notifySystemdReady(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent() (+24 more)

### Community 29 - "OpenSystemPlaced"
Cohesion: 0.06
Nodes (35): placedWalk, treeJudge, launchKey(), TestLaunchRulesFitTheKey(), confineBelow(), inUserHome(), hostVouchedDevs(), isFuseType() (+27 more)

### Community 30 - "Candidate"
Cohesion: 0.10
Nodes (27): TestUncoveredCandidates(), uncoveredCandidates(), addManualDirectories(), groupCandidates(), pickDirectories(), pickFromCandidates(), sectionsFromCandidates(), sharedSection() (+19 more)

### Community 31 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.17
Nodes (13): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+5 more)

### Community 32 - "Parse"
Cohesion: 0.10
Nodes (22): sameConfig(), swapFile(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), Parse() (+14 more)

### Community 33 - "Guard"
Cohesion: 0.06
Nodes (11): exeRow, rootHandle, supersededBinary, tempMaskOp, tempRow, SharedPinDegraded(), Guard, patternMatches() (+3 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.24
Nodes (16): appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors(), SelectOrphans() (+8 more)

### Community 36 - "time.Duration"
Cohesion: 0.13
Nodes (15): procStats, statsSample, duration(), formatAgo(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (16): checkSecret(), checkTrustLine(), trustRows(), run(), File, TrustItem, backend, backendOp (+8 more)

### Community 38 - "controlServer"
Cohesion: 0.18
Nodes (7): authSelfPeer(), readClientLines(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), controlServer, editControlSession

### Community 39 - "guard_path_rename"
Cohesion: 0.23
Nodes (21): add_inode_to_guard(), discover_guarded_parent(), get_dentry_from_path(), get_inode_from_path(), guard_inode_getattr(), guard_path_link(), guard_path_mkdir(), guard_path_mknod() (+13 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.05
Nodes (8): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, launchCase, absPath(), TestClientVerifyRunsBeforeAnythingIsSent()

### Community 44 - "NetEventType"
Cohesion: 0.08
Nodes (16): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), FormatAddr(), NetEventTypes(), Ntohs() (+8 more)

### Community 45 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (25): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChownFlow(), TestFileCreateAndDeleteFlow() (+17 more)

### Community 46 - "IntegrationSuite"
Cohesion: 0.16
Nodes (7): netMonitorEvent, IntegrationSuite, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): put(), wait_then_read(), hold_forever(), main()

### Community 48 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, handButton, Entry, fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (16): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newFadeScroll(), newTestFadeScroll(), settle() (+8 more)

### Community 50 - "binaryVetter"
Cohesion: 0.05
Nodes (33): newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted() (+25 more)

### Community 51 - "go_pkg_strings"
Cohesion: 0.10
Nodes (22): tempJournalRow, Progress, User, invalidPassword, recordTick, linkedFile, argvMatch, launchRule (+14 more)

### Community 52 - "Client"
Cohesion: 0.10
Nodes (12): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+4 more)

### Community 53 - "watchGroup"
Cohesion: 0.06
Nodes (67): SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine() (+59 more)

### Community 54 - "FileTarget"
Cohesion: 0.09
Nodes (17): guardPill(), newExeResolver(), FileEngines, Files, FileSpec, FileTarget, Policy, guardRow() (+9 more)

### Community 55 - ".apply"
Cohesion: 0.14
Nodes (9): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), applier, ledgerOps, Store (+1 more)

### Community 56 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 57 - "protectedPage"
Cohesion: 0.05
Nodes (28): backendLink, configView, forwardForm, forwardView, installUI, protectedPage, recordReview, recordView (+20 more)

### Community 58 - "engine"
Cohesion: 0.03
Nodes (36): engine, lsmHook, portOwner, resInfo, taintOwner, trustHook, TestNearestRootClaims(), TestTieRank() (+28 more)

### Community 59 - "GuardEvent"
Cohesion: 0.04
Nodes (19): holdHeadless(), HeadlessLine(), bpfGuardEvent, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary() (+11 more)

### Community 60 - "journal"
Cohesion: 0.14
Nodes (7): TestRingKeepsNewest(), fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 61 - "reloadOnce"
Cohesion: 0.04
Nodes (85): CheckBPFLSM(), CheckEBPF(), backingDeviceUnion(), buildGuards(), configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), makeReloadHandler() (+77 more)

### Community 62 - "exe_supersede.h"
Cohesion: 0.17
Nodes (18): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork(), exe_stamp_free() (+10 more)

### Community 63 - "TempBinary"
Cohesion: 0.08
Nodes (24): confirmUserPlaced(), forwardCheck(), binaryStatOf(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock() (+16 more)

### Community 64 - "Network"
Cohesion: 0.11
Nodes (10): netGuardPill(), NetworkGuardRepository, stopPumped(), clonePolicy(), NetEngines, NetExtra, NetPolicy, Network (+2 more)

### Community 65 - "runOfflineEdit"
Cohesion: 0.12
Nodes (15): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), TestPickEncryptedDirSingleSkipsPicker(), chooseResource() (+7 more)

### Community 66 - "gui/session.go"
Cohesion: 0.07
Nodes (41): ancestorEnv(), cleanupSessionEnv(), invokingHome(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField() (+33 more)

### Community 67 - "watchSet"
Cohesion: 0.18
Nodes (8): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 68 - "rcUser"
Cohesion: 0.12
Nodes (45): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), bunTargets(), EnsureAddKeysToAgent() (+37 more)

### Community 69 - "liveSession"
Cohesion: 0.19
Nodes (11): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), displayEntries(), eventsLabel(), forwardBinaries(), holdForward() (+3 more)

### Community 71 - "update_test.go"
Cohesion: 0.07
Nodes (25): downloadFile(), newerThanInstalled(), rsaPublicKeyPEM(), signedChecksum(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchGUIWithoutAsset(), TestFetchReleaseByTag() (+17 more)

### Community 72 - "Monitor"
Cohesion: 0.17
Nodes (5): NewMonitor(), putBtrfsLayout(), RealFileEngines(), Monitor, watchedInode

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "cursor.go"
Cohesion: 0.08
Nodes (16): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+8 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "releasesSince"
Cohesion: 0.28
Nodes (11): newReleaseWindow(), releasesSince(), compareStableVersions(), latestTime(), newerThanStable(), parseStableVersion(), parseVerPart(), TestNewerThanStable() (+3 more)

### Community 78 - "github.com/spf13/cobra.Command"
Cohesion: 0.05
Nodes (49): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+41 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.15
Nodes (7): dump(), dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 80 - "Recorder"
Cohesion: 0.16
Nodes (15): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+7 more)

### Community 81 - "maintainer/apply.go"
Cohesion: 0.15
Nodes (11): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+3 more)

### Community 82 - "RefreshSection"
Cohesion: 0.04
Nodes (58): logRefreshChange(), TestLogRefreshChange(), applyLiveRefresh(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), refreshCatalogConfig(), TestApplyLiveRefreshDeliversReload(), TestSoftenAutomatedRefreshErr() (+50 more)

### Community 83 - "PlanDaemonUnitUpdate"
Cohesion: 0.31
Nodes (9): ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits(), TestShippedDaemonUnit() (+1 more)

### Community 84 - "NetGuardEvent"
Cohesion: 0.05
Nodes (37): DrainUntilSignal(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runMonitor() (+29 more)

### Community 85 - "BrowserPolicy"
Cohesion: 0.24
Nodes (13): browserPolicyLabel(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies() (+5 more)

### Community 86 - "RunCmd"
Cohesion: 0.05
Nodes (57): anyDaemonRunning(), offerDaemonStart(), installGUI(), buildBinaryIfNeeded(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary(), mustCwd() (+49 more)

### Community 87 - "feed.go"
Cohesion: 0.05
Nodes (45): actionBar, cell, column, dataTable, eventFeed, feedAction, feedSpec, processView (+37 more)

### Community 88 - "newTestTarget"
Cohesion: 0.27
Nodes (14): newTestTarget(), since(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded(), TestApplyFromWhitelistStopsFirst(), TestApplyOffStopsGuard(), TestApplyOffToWhitelistStartsGuard() (+6 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "networkPage"
Cohesion: 0.08
Nodes (18): binaryList, netGuardTab, networkPage, policyEditor, policyHooks, policyTab, watchTab, newBinaryList() (+10 more)

### Community 92 - "KernelDev"
Cohesion: 0.06
Nodes (54): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot() (+46 more)

### Community 93 - "prctl_exe_swap.c"
Cohesion: 0.16
Nodes (11): main(), read_full(), serve(), do_connect(), errname(), main(), do_connect(), do_read() (+3 more)

### Community 95 - "NetGuard"
Cohesion: 0.09
Nodes (14): foreignPinnedLink(), NewMountVouch(), reasonText(), eventTypeKey(), modeLabel(), NewNetGuard(), judgePasses(), parseProcs() (+6 more)

### Community 96 - "check-compatibility.sh"
Cohesion: 0.38
Nodes (11): fail(), load_config(), lsm_bpf_instructions(), note(), pass(), read_config(), require_config(), section() (+3 more)

### Community 97 - "BPF verifier 1M-insn complexity budget"
Cohesion: 0.20
Nodes (8): PR vs base verifier cost comparison, Verifier gate workflow, bpf_loop() helper, tools/bpfstats verifier cost tool, static __noinline BPF-to-BPF helpers with args struct, rename-over-guarded-file bypass, xres_move cross-resource move POC, Kernel floor (5.8 / 5.10 / 5.17)

### Community 98 - "Inode-based (dev:ino) executable identity"
Cohesion: 0.18
Nodes (7): CheckBPFLSM preflight, internal/infrastructure shared eBPF kernel, Ports & adapters layering (cmd -> usecase -> repository -> engines), jit_provenance ledger (guard_jit_origin), daemon --check / --verifier-only preflight, guard mode (LSM whitelist/blacklist), network-guard mode

### Community 99 - "FileEvent"
Cohesion: 0.13
Nodes (5): snapMonitor, FileEvent, MonitorRepository, fakeSource, fakeMonitorRepo

### Community 100 - "dialLiveSession"
Cohesion: 0.07
Nodes (34): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditTree(), coveredByWatch(), relOrPath(), TestAuditTree() (+26 more)

### Community 101 - "buildOneGuard"
Cohesion: 0.05
Nodes (55): multicallAdmissible(), buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor(), newSelfGuards() (+47 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "compileGlobNames"
Cohesion: 0.17
Nodes (9): GlobChild, statFunc, compileGlobNames(), globText(), resolveBits(), resolveChildren(), statKey(), TestCompileGlobNames_RepeatedPatternOrsBits() (+1 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "planUpdaters"
Cohesion: 0.13
Nodes (20): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+12 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.14
Nodes (12): BtrfsLayout, fakeTypes, typeSource, ensureBtrfsLayout(), btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout() (+4 more)

### Community 110 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.10
Nodes (26): class, pos, classOf(), column(), dedent(), Edit(), leadingIndent(), lines() (+18 more)

### Community 112 - "changelog.go"
Cohesion: 0.06
Nodes (45): findButton, lineStyles, span, viewportState, New(), SetText(), TestBackspaceAndDeleteRemoveAnIndentStep(), TestCursorDoesNotBlink() (+37 more)

### Community 113 - "Config"
Cohesion: 0.04
Nodes (123): auditGroupCoverage(), findResource(), groupWatchPaths(), browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies() (+115 more)

### Community 115 - "Active"
Cohesion: 0.16
Nodes (14): competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI() (+6 more)

### Community 116 - "mc_tag.h"
Cohesion: 0.24
Nodes (10): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+2 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 121 - "GenerateConf"
Cohesion: 0.04
Nodes (79): TestDiffMergePreservesExistingAndParses(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles(), TestGeneratedLibraryBlockRoundTrips() (+71 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "maintainerKeeper"
Cohesion: 0.19
Nodes (11): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+3 more)

### Community 127 - "controlManager"
Cohesion: 0.26
Nodes (5): newControlManager(), startControlManager(), startControlServer(), configEditor, controlManager

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 130 - "plan_test.go"
Cohesion: 0.40
Nodes (11): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir(), TestTouches() (+3 more)

### Community 131 - "testing.T"
Cohesion: 0.02
Nodes (221): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+213 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "RunWith"
Cohesion: 0.14
Nodes (17): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+9 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.16
Nodes (7): drain(), readEvents(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), catalogRefresher, debouncer

### Community 143 - "serve.go"
Cohesion: 0.10
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 144 - "update/update.go"
Cohesion: 0.11
Nodes (46): installHooks(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit() (+38 more)

### Community 145 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.05
Nodes (34): formatElapsed(), orNone(), printBinary(), printRecording(), candidates(), confirmAll(), describe(), record() (+26 more)

### Community 147 - "vaultfs.go"
Cohesion: 0.09
Nodes (26): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent(), IsOctalMode(), Open(), ParseMode() (+18 more)

### Community 148 - "filevault.go"
Cohesion: 0.08
Nodes (48): harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), newFileVaultAEAD() (+40 more)

### Community 150 - ".admitGated"
Cohesion: 0.24
Nodes (3): placeableAttributes(), TestLearnKeyringFromFirstReply(), TestPlaceableAttributes()

### Community 152 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 154 - "NetworkMonitor"
Cohesion: 0.13
Nodes (8): BinariesSummary(), TestBinariesSummary(), PumpRingbuf(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey(), NetworkMonitor

### Community 155 - "session"
Cohesion: 0.12
Nodes (6): connectionGone(), peerCred(), TestConnectionGoneOnlyFromTheBus(), queued, senderQueue, session

### Community 156 - "bufio.Reader"
Cohesion: 0.17
Nodes (14): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+6 more)

### Community 157 - "maintainer/plan.go"
Cohesion: 0.29
Nodes (9): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), libPlan, op, opKind (+1 more)

### Community 158 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 159 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 161 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 162 - "installPage"
Cohesion: 0.05
Nodes (30): actionGate, binSource, installAction, installedBinary, InstallMode, installPage, InstallRequest, latestRelease (+22 more)

### Community 164 - "watchPattern"
Cohesion: 0.31
Nodes (9): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors() (+1 more)

### Community 165 - "Prereq"
Cohesion: 0.33
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 166 - "shell"
Cohesion: 0.05
Nodes (51): fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+43 more)

### Community 167 - "find"
Cohesion: 0.33
Nodes (7): Commands that stop working, candidates(), find(), findLeftovers(), TestFindLeftoversNeverBackups(), TestFindSmoke(), TestFindUnstattableResources()

### Community 168 - "daemon.conf reference"
Cohesion: 0.09
Nodes (22): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `[inspectors]`, Installer placeholder (+14 more)

### Community 169 - "changelog_test.go"
Cohesion: 0.22
Nodes (12): changelogText(), cumulativeChangelog(), newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize() (+4 more)

### Community 171 - "Binary"
Cohesion: 0.13
Nodes (22): lines(), pickBinaries(), pickLibs(), reviewRecording(), beyondEvents(), Classify(), classifyLibs(), finishBinary() (+14 more)

### Community 172 - "Plan"
Cohesion: 0.16
Nodes (8): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule, Extension, PlannedBinary

### Community 173 - "inode_dev"
Cohesion: 0.43
Nodes (4): ctx_ptr(), inode_dev(), sb_dev(), guard_inode_free()

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 178 - "searchDirs"
Cohesion: 0.18
Nodes (10): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), resolveSoname() (+2 more)

### Community 180 - "uninstallAll"
Cohesion: 0.10
Nodes (29): releaseBuild(), Run(), deletePostBackups(), listBackups(), restoreBackups(), askDecrypt(), confirmKeyDeletion(), decryptStep() (+21 more)

### Community 181 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 182 - "DiscoverInfraBinaries"
Cohesion: 0.33
Nodes (6): DiscoverInfraBinaries(), infraFromRunning(), runningExecutables(), pathIsRunning(), TestDiscoverInfraBinaries(), TestInfraFromRunning()

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 191 - "record"
Cohesion: 0.33
Nodes (3): fixtureExe(), record(), TestObserveKeysByKernelExeAndSkipsSelf()

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "io.Reader"
Cohesion: 0.40
Nodes (3): mountinfoDev(), TestMountinfoDev(), readFrame()

### Community 194 - "wire.go"
Cohesion: 0.15
Nodes (14): TestClientAuth(), TestSASL(), clientAuth(), decodeFrame(), distinctDictKeys(), header(), sameDict(), sameEntries() (+6 more)

### Community 196 - ".netIntegrityContainer"
Cohesion: 0.28
Nodes (5): IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent(), netGuardTail()

### Community 197 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 201 - "RawTarget"
Cohesion: 0.31
Nodes (9): BuildEBPFTargets(), RawTarget, isSubDir(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets(), WarnIgnoredFlags() (+1 more)

### Community 202 - "time.Time"
Cohesion: 0.06
Nodes (45): LockedError, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI() (+37 more)

### Community 203 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.13
Nodes (15): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+7 more)

### Community 204 - "EventType"
Cohesion: 0.10
Nodes (19): systemRule(), BpfEvent, EventType, eventUnitTest, parseEvents(), TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), specFromForm() (+11 more)

### Community 205 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, TestNoteRootMountFollowsMountID(), MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo() (+2 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 210 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 211 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 212 - "sources_test.go"
Cohesion: 0.16
Nodes (10): archiveMembers(), decompressed(), libDirDev(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem() (+2 more)

### Community 213 - "run.go"
Cohesion: 0.21
Nodes (13): rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), planFrom(), CleanStages(), newStage(), Run() (+5 more)

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 216 - "Gate"
Cohesion: 0.16
Nodes (7): placedKey(), Caller, Gate, Role, Listen(), Bus, Judge

### Community 219 - "CandidateDir"
Cohesion: 0.07
Nodes (28): systemPatterns(), entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName() (+20 more)

### Community 220 - "shQuote"
Cohesion: 0.14
Nodes (7): IntegrationSuite, IntegrationSuite, IntegrationSuite, overlayPlanter(), shQuote(), inNosuidNamespace(), IntegrationSuite

### Community 221 - "linkView"
Cohesion: 0.43
Nodes (3): linkTarget(), entryKind, linkView

### Community 224 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "io/fs.FileInfo"
Cohesion: 0.20
Nodes (14): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+6 more)

### Community 231 - "os.FileMode"
Cohesion: 0.05
Nodes (47): disableCompetingAgents(), TestDaemonUnitWithMetadataOutput(), dupFD(), installConfig(), installFileAs(), installServices(), installSSHAgent(), installSSHAgentEnv() (+39 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 237 - "loadDaemonConfig"
Cohesion: 0.06
Nodes (38): loadDaemonConfig(), noteReloadedSettings(), setConfinedHomes(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), binaryLaunchRules(), homeEnv() (+30 more)

### Community 241 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 242 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 246 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 248 - "classify"
Cohesion: 0.14
Nodes (20): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestReadFrame() (+12 more)

### Community 249 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 254 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 261 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 264 - "runGenKey"
Cohesion: 0.22
Nodes (10): confirmMasterKeyOverwrite(), runGenKey(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 267 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 270 - "certifyInstall"
Cohesion: 0.25
Nodes (9): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled() (+1 more)

### Community 274 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

## Knowledge Gaps
- **35 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 721 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **53 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `main_test.go`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `shQuote`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `runView` be split into smaller, more focused modules?**
  _Cohesion score 0.060408163265306125 - nodes in this community are weakly interconnected._
- **Why does `engine` connect `engine` to `Guard`, `bpfstats/main.go`, `GuardInodeKey`, `go_pkg_strings`, `sync.Mutex`, `reloadOnce`, `NetGuard`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `os.File` be split into smaller, more focused modules?**
  _Cohesion score 0.051360842844600525 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `secret_probe/main.go`, `app-listener documentation`, `time.Duration`, `Installation`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.09441441441441441 - nodes in this community are weakly interconnected._