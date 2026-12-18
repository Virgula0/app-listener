# Graph Report - app-listener  (2026-12-18)

## Corpus Check
- 628 files · ~1,899,459 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8216 nodes · 39612 edges · 255 communities (210 shown, 45 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3450 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `32ceeba4`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- Candidate
- IntegrationSuite
- buildOneGuard
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- New
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- GuardInodeKey
- github.com/charmbracelet/bubbles/textarea.Model
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- DaemonUseCase
- sync.Mutex
- editauth_test.go
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- installPage
- pinstate.go
- FileTarget
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- User
- mkdirs
- uninstallAll
- runView
- monitorUnitTest
- cursor.go
- ExeKey
- GuardEvent
- stdio
- listFacultatives
- fadeScroll
- NetGuard
- batchInodeRows
- proto.go
- LibraryClosure
- fakeGuardRepo
- expandPlaceholders
- Finder
- RefreshSection
- engine
- serve.go
- pathCache
- session
- Ledger
- IntegrationSuite
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- changelog.go
- NetEventType
- vaultfs_test.go
- wipe
- SanitizeText
- backend_test.go
- string
- TrustGuard
- update_test.go
- codecheck/main.go
- watchPattern
- op
- wait
- .filterEvent
- install_ui.go
- watchGroup
- daemon_multicall_test.go
- BinaryStat
- policyEditor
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
- runWizard
- Well-known bypass classes
- net_tester/main.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- mountTable
- Build & sign release assets (reusable workflow)
- os.File
- TestMonitorUseCaseLifecycle
- logsView
- Monitor
- BrowserPolicy
- IntegrationSuite
- time.Time
- ClassifyMulticall
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- installSSHAgent
- inet_connect.c
- install.sh
- protected_test.go
- Resource
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- UI
- ListUsers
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
- .decryptFileWithProgress
- runNetworkGuard
- .admitGated
- serverAuth
- update/update.go
- fileedit_symlink_test.go
- fakeStore
- githubRelease
- IntegrationSuite
- IntegrationSuite
- headless/headless.go
- serveWebSocket
- Gate
- golang.org/x/sys/unix.Stat_t
- `[watch <path>]`
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- Follow
- selection_test.go
- inodeChain
- shell
- newTestVetter
- wire.go
- hashCache
- BinaryEntry
- Installation
- disableCompetingAgents
- Active
- newTestTarget
- dialLiveSession
- go_pkg_strings
- plan_test.go
- Run
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- fakeDeleteVault
- safeio.go
- Config
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- gui/daemon_test.go
- .populateWatchInodes
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- Vault
- runMonitor
- filevault.go
- .apply
- Existing
- IntegrationSuite
- monitor
- liveSession
- IntegrationSuite
- lockAndDeprovision
- ReadInstallCert
- EventType
- NewDumpHook
- Prereq
- sources_test.go
- IntegrationSuite
- process_vm_readv.c
- sources
- mustSubkey
- AddServeFlags
- Parse
- rcUser
- testLimiter
- downloadFile
- netinject.c
- supersede_probe.c
- go_pkg_os
- harnessSuite
- parseDaemonEvents
- bleedLayout
- github.com/Virgula0/app-listener/tools/codecheck
- edit-protected
- inode_dev.h
- TestMain
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- SyncNarrows
- IntegrationSuite
- IntegrationSuite
- IntegrationSuite
- reloadOnce
- NetGuardEvent
- changelog_test.go
- layout.go
- WithBottomBar
- launchKey
- .eventTypeAllowed
- VouchedDevs
- tempGrantSetup
- .runEditorHarness
- bpfLsmListed

## God Nodes (most connected - your core abstractions)
1. `Config` - 173 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 109 edges
6. `shell` - 101 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `Resource` - 71 edges

## Surprising Connections (you probably didn't know these)
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `eBPF at three levels` --references--> `monitor()`  [INFERRED]
  docs/how-it-works.md → integrationtests/secret_probe/main.go
- `Why not an AppArmor profile?` --references--> `monitor()`  [INFERRED]
  docs/how-it-works.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (255 total, 45 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 1 - "Candidate"
Cohesion: 0.09
Nodes (33): appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), orphanScanPaths(), TestOrphanScanPathsSkipsRuntimeAndAnchors(), addManualDirectories() (+25 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (48): buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), systemPatterns(), systemRule(), withResourceKind(), TestEventFilterOptions(), selfEventsFor() (+40 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "New"
Cohesion: 0.05
Nodes (63): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles() (+55 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (25): addErrKind, ReplacementCheck, classifyAddErr(), commMatchesGuardedBinary(), eventMask(), guardModeKey(), addRecorder(), copySelf() (+17 more)

### Community 9 - "feed.go"
Cohesion: 0.05
Nodes (45): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+37 more)

### Community 10 - "Guard"
Cohesion: 0.07
Nodes (10): backingDeviceUnion(), rootHandle, openRoot(), SharedPinDegraded(), TestNoteRootMountFollowsMountID(), BackingDevices(), Guard, NewGuard() (+2 more)

### Community 12 - "auth.go"
Cohesion: 0.12
Nodes (42): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+34 more)

### Community 13 - "GuardInodeKey"
Cohesion: 0.06
Nodes (25): exeRow, refusedReplacements, supersededBinary, tempMaskOp, tempRow, confineConnect(), TestUnixRoleByName(), unixRole() (+17 more)

### Community 14 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.09
Nodes (26): lineStyles, pos, viewportState, dedent(), lines(), moveTo(), Navigate(), repeatKey() (+18 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.09
Nodes (36): UIDResolver, NewUIDResolver(), awaitStartupOrSignal(), catchLifecycleSignals(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemon() (+28 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.05
Nodes (14): appTheme, binaryRow, iconTile, iconTileRenderer, navItemRenderer, panel, panelRenderer, pill (+6 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (12): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, dirEntry (+4 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.12
Nodes (57): NewDaemonUseCase(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged() (+49 more)

### Community 22 - "DaemonUseCase"
Cohesion: 0.05
Nodes (17): GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, partitionEncryptionRoots(), TestPartitionEncryptionRootsSplitsDirsAndFiles(), TestRepeatLogOncePerErrorAndOnRecovery() (+9 more)

### Community 23 - "sync.Mutex"
Cohesion: 0.08
Nodes (26): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), newControlManager(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest() (+18 more)

### Community 24 - "editauth_test.go"
Cohesion: 0.12
Nodes (20): grantNewBinaries(), applySchema(), EnsurePlaceholders(), JournalPath(), Line(), Lines(), Open(), TestEnsurePlaceholdersNoInstallDir() (+12 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.04
Nodes (28): backendLink, checkGrid, codeEntry, configView, editView, forwardForm, forwardView, handButton (+20 more)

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
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "installPage"
Cohesion: 0.08
Nodes (14): anyDaemonRunning(), actionGate, binSource, installAction, installedBinary, installPage, latestRelease, updatePage (+6 more)

### Community 32 - "pinstate.go"
Cohesion: 0.17
Nodes (23): recordPinState(), ensurePinStateFilePlaceholder(), ensurePlaceholder(), pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive() (+15 more)

### Community 33 - "FileTarget"
Cohesion: 0.08
Nodes (18): Target, guardPill(), newFilesPage(), MonitorRepository, RealFileEngines(), FileEngines, Files, FileSpec (+10 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+23 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (12): checkSecret(), checkTrustLine(), trustRows(), run(), backend, backendOp, backendState, OpenLedger() (+4 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (211): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+203 more)

### Community 39 - "User"
Cohesion: 0.10
Nodes (29): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), entryWriters(), reserveChain(), TestPinAnchored(), underResource() (+21 more)

### Community 40 - "mkdirs"
Cohesion: 0.11
Nodes (42): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+34 more)

### Community 41 - "uninstallAll"
Cohesion: 0.07
Nodes (42): releaseBuild(), Run(), runDiffCatalog(), needsBinary(), runMode(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary() (+34 more)

### Community 42 - "runView"
Cohesion: 0.06
Nodes (16): logGrid, logHook, logLine, runView, asset(), coloredIcon(), logRow(), logStyle() (+8 more)

### Community 44 - "cursor.go"
Cohesion: 0.04
Nodes (27): buttonCursor, clickPanel, handCheckGroup, handRadioGroup, handSelect, navItem, tabBar, tabButton (+19 more)

### Community 45 - "ExeKey"
Cohesion: 0.08
Nodes (36): verifiedBinary(), loaderName(), LoaderRefusal(), soNames(), hostLoader(), TestLoaderRefusal(), appletTag(), ExeKey() (+28 more)

### Community 46 - "GuardEvent"
Cohesion: 0.05
Nodes (42): holdHeadless(), HeadlessLine(), snapGuard, GuardEvent, logBacklogDenial(), listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine() (+34 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "listFacultatives"
Cohesion: 0.09
Nodes (39): claudePolicyLabel(), installClaudePolicy(), offerClaudePolicy(), listFacultatives(), facultativeUser(), TestListFacultativesIgnoresDaemonConf(), TestListFacultativesMarksGuardedSSH(), TestListFacultativesOffersBrowserPolicy() (+31 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (31): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+23 more)

### Community 50 - "NetGuard"
Cohesion: 0.04
Nodes (47): fdStat, lsmHook, rootSlot, trustHook, physicalParent(), slotOf(), statAt(), statFD() (+39 more)

### Community 51 - "batchInodeRows"
Cohesion: 0.31
Nodes (9): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+1 more)

### Community 52 - "proto.go"
Cohesion: 0.07
Nodes (19): Client, File, Progress, TrustItem, User, childEnv(), launch(), Start() (+11 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.08
Nodes (25): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+17 more)

### Community 54 - "fakeGuardRepo"
Cohesion: 0.06
Nodes (19): binaryStatOf(), TempBinary, TemporaryGrant, TempRule, ResolveTempBinary(), TestResolveTempBinaryClassesRuntime(), applyTempGrants(), closeTempBinaries() (+11 more)

### Community 55 - "expandPlaceholders"
Cohesion: 0.07
Nodes (22): symlinkTargetGlob(), confSafeMatch(), expandPlaceholders(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestExpandWhitelist(), TestExtraWatchPathsForSkipsMissing() (+14 more)

### Community 56 - "Finder"
Cohesion: 0.13
Nodes (20): findButton, span, column(), findAll(), Finder, lowerRunes(), NewFinder(), newFindInput() (+12 more)

### Community 57 - "RefreshSection"
Cohesion: 0.09
Nodes (31): RefreshOptions, ScopedRule, SectionScan, IsScript(), TestIsScript(), BinaryRule, SortWhitelist(), TestFilterExistingWhitelist() (+23 more)

### Community 58 - "engine"
Cohesion: 0.03
Nodes (36): engine, portOwner, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), dropAgentRole(), releasedRootOf() (+28 more)

### Community 59 - "serve.go"
Cohesion: 0.13
Nodes (21): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals(), runServe() (+13 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.15
Nodes (4): peerCred(), queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.08
Nodes (24): candidates(), confirmAll(), describe(), record(), `deny_args`, `warn_args`, fyneLogFilter, Ledger, Pending (+16 more)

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

### Community 67 - "changelog.go"
Cohesion: 0.09
Nodes (36): class, classOf(), Edit(), leadingIndent(), New(), onlySpaces(), SetText(), softTabBack() (+28 more)

### Community 68 - "NetEventType"
Cohesion: 0.04
Nodes (32): runNetworkMonitor(), runTUI(), snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary() (+24 more)

### Community 69 - "vaultfs_test.go"
Cohesion: 0.08
Nodes (29): entryOf(), writeTempWithMetadata(), readClassifiedFile(), stampCopyMetadata(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent() (+21 more)

### Community 70 - "wipe"
Cohesion: 0.21
Nodes (10): isRegularFileTarget(), isLockedRegularFileErr(), isNotEncryptedErr(), newBoundedKeyFn(), readKey(), TestIsNotEncryptedErr(), TestNewBoundedKeyFnFirstCall(), TestNewBoundedKeyFnRetryAborts() (+2 more)

### Community 71 - "SanitizeText"
Cohesion: 0.09
Nodes (19): multicallAdmissible(), ownerPaths(), scriptIdentity(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs() (+11 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.06
Nodes (26): tempGrant, trustRows, ensureBtrfsLayout(), deleteResKeys(), droppableFreed(), freedSuperseded(), PruneSuperseded(), setSupersedeTrust() (+18 more)

### Community 75 - "update_test.go"
Cohesion: 0.08
Nodes (26): fetchReleases(), newerThanInstalled(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchGUIWithoutAsset(), TestFetchReleaseByTag() (+18 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "watchPattern"
Cohesion: 0.22
Nodes (11): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), watchPattern, `[inspectors]`, rootOwnedInode() (+3 more)

### Community 78 - "op"
Cohesion: 0.14
Nodes (18): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+10 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "install_ui.go"
Cohesion: 0.11
Nodes (15): installUI, multiAnswer, sizedDialog, textAnswer, scrollable(), selectable(), newFadeScroll(), ask() (+7 more)

### Community 82 - "watchGroup"
Cohesion: 0.06
Nodes (63): SecretScope, watchGroup, applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine(), applyDirective() (+55 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "BinaryStat"
Cohesion: 0.29
Nodes (10): BinaryStat, binaryStatOf(), StatBinary(), StatBinaryFile(), durableFS(), fsidOf(), hostVouches(), StatDurable() (+2 more)

### Community 85 - "policyEditor"
Cohesion: 0.13
Nodes (13): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+5 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.06
Nodes (32): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+24 more)

### Community 88 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (15): recordTickCmd(), recordModel, diffModel, editorModel, Highlighter, renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented() (+7 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (69): binaryLaunchRules(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules(), ShortOpts, argvEntry (+61 more)

### Community 92 - "mutedText"
Cohesion: 0.06
Nodes (44): binaryList, filesPage, newLogo(), newBinaryList(), newBinaryRow(), newCheck(), newRadioGroup(), newSelect() (+36 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 94 - "README.md"
Cohesion: 0.16
Nodes (14): Daemon configuration, Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests, Events (+6 more)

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
Cohesion: 0.10
Nodes (18): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer, procStats, statsSample, duration(), cpuTime() (+10 more)

### Community 100 - "ConfinedEntry"
Cohesion: 0.13
Nodes (29): binaryVerifyState, HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared(), hashPathShared(), HashStats() (+21 more)

### Community 101 - "runWizard"
Cohesion: 0.09
Nodes (33): browserPolicyOffer(), offerBrowserPolicies(), askBunTmpdirUsers(), bunQuestion(), bunRedirectCurrent(), bunRedirectInstalled(), gatherPerUserSetup(), setupBunTmpdir() (+25 more)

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

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "os.File"
Cohesion: 0.10
Nodes (28): openOrMakeDir(), checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+20 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.17
Nodes (13): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+5 more)

### Community 111 - "logsView"
Cohesion: 0.11
Nodes (11): Commands that stop working, logBatch, logsView, logCell(), encodeTable(), TestEncodeTable(), setWarn(), Format() (+3 more)

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.15
Nodes (19): browserPolicyLabel(), installBrowserPolicy(), installFacultatives(), runFacultatives(), TestInstallSSHAgentFacultative(), BrowserPolicy, facultative, facultativeKind (+11 more)

### Community 115 - "time.Time"
Cohesion: 0.09
Nodes (13): LockedError, sweepID, sweepMemo, handCheck, trustPage, uninstallCard, PwState, TrustRow (+5 more)

### Community 116 - "ClassifyMulticall"
Cohesion: 0.10
Nodes (20): GlobChild, statFunc, Multicall, MulticallKind, multicallFamily(), singleBinaryPaths(), compileGlobNames(), globText() (+12 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.18
Nodes (8): isSymlink(), newWatchSet(), TestDecryptTargetsKeepsVaultsStillInUse(), fakeInotify, watchDir, watchPos, watchSet, TestBlockedAndFilter()

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "installSSHAgent"
Cohesion: 0.13
Nodes (21): TestDaemonUnitWithMetadataOutput(), dupFD(), installFileAs(), installServices(), installSSHAgent(), installSSHAgentEnv(), installUnit(), TestInstallSSHAgentRefusesSymlinkedUnitDir() (+13 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "protected_test.go"
Cohesion: 0.21
Nodes (14): fakeLink, newFakeLink(), protectedShell(), TestForwardRefusesOwnExecutable(), TestProtectedEditFlow(), TestProtectedLiveCardsGated(), TestRecordReviewExtendsAnExistingSection(), confirmOpen() (+6 more)

### Community 127 - "Resource"
Cohesion: 0.05
Nodes (41): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+33 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.16
Nodes (18): credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestSetupDumpLogRefusesSymlink() (+10 more)

### Community 130 - "UI"
Cohesion: 0.09
Nodes (16): InstallMode, InstallRequest, Options, UninstallHooks, UninstallRequest, UpdateHooks, cancelUI, confirmUI (+8 more)

### Community 131 - "ListUsers"
Cohesion: 0.09
Nodes (24): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), TestPickEncryptedDirSingleSkipsPicker(), chooseResource() (+16 more)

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
Cohesion: 0.06
Nodes (50): applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptTargets(), decryptWithBar(), dropNestedRoots(), isStrictlyInside(), libraryBlockName() (+42 more)

### Community 142 - "classify"
Cohesion: 0.19
Nodes (14): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+6 more)

### Community 143 - "Recorder"
Cohesion: 0.08
Nodes (24): snapMonitor, FileEvent, newBinary(), drain(), Recorder, Target, monitorTargets(), newRecorder() (+16 more)

### Community 144 - "recordFlow"
Cohesion: 0.08
Nodes (35): encryptBlocker(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries(), pickEncryption() (+27 more)

### Community 145 - ".decryptFileWithProgress"
Cohesion: 0.24
Nodes (3): migrationTarget, classifyRegularFileTarget(), classifyMigrationTarget()

### Community 146 - "runNetworkGuard"
Cohesion: 0.06
Nodes (31): DrainUntilSignal(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), computeGuardBinaries(), confirmUnsafe(), discoverInfra() (+23 more)

### Community 147 - ".admitGated"
Cohesion: 0.13
Nodes (8): placedKey(), Caller, Role, Scope, placeableAttributes(), TestPlaceableAttributes(), withSchema(), Judge

### Community 148 - "serverAuth"
Cohesion: 0.32
Nodes (5): TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 149 - "update/update.go"
Cohesion: 0.12
Nodes (36): installHooks(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit() (+28 more)

### Community 150 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 152 - "githubRelease"
Cohesion: 0.23
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), fetchGUI(), filterChannel(), hasAsset() (+9 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "headless/headless.go"
Cohesion: 0.23
Nodes (10): stagedBinary, hashFile(), hashReader(), stageRelease(), Check(), CheckGUI(), inspect(), buildTiny() (+2 more)

### Community 156 - "serveWebSocket"
Cohesion: 0.18
Nodes (9): configureWebSocket(), sameOrigin(), serveWebSocket(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing(), writeSnapshot(), writeSnapshotLoop(), servedModel (+1 more)

### Community 157 - "Gate"
Cohesion: 0.15
Nodes (6): userGate, connectionGone(), Gate, Listen(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.12
Nodes (22): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+14 more)

### Community 159 - "`[watch <path>]`"
Cohesion: 0.25
Nodes (8): Installer placeholder, `[narrow <path>]`, `need_encryption`, `[readable <path>]`, `runtime:`, `scoped_binary`, `watch:`, `[watch <path>]`

### Community 162 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 163 - "Follow"
Cohesion: 0.15
Nodes (15): printLogs(), TestLogsPrintsFilteredEntries(), Follow(), followArgs(), Options, Parse(), fakeJournalctl(), parseAll() (+7 more)

### Community 164 - "selection_test.go"
Cohesion: 0.22
Nodes (11): clipboardText(), setClipboard(), cellOf(), repeat(), selKey(), TestSelectionEditing(), TestSelectionLargeDelete(), TestSelectionMouseDrag() (+3 more)

### Community 165 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (46): daemonPage, homePage, pageDef, pageID, reel, resizeWatch, runHost, shell (+38 more)

### Community 167 - "newTestVetter"
Cohesion: 0.13
Nodes (22): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+14 more)

### Community 168 - "wire.go"
Cohesion: 0.16
Nodes (16): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header() (+8 more)

### Community 169 - "hashCache"
Cohesion: 0.19
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 170 - "BinaryEntry"
Cohesion: 0.05
Nodes (29): deferredBinary, keptEntries, VettedInode, BinaryEntry, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), checkBtrfsKeys() (+21 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "disableCompetingAgents"
Cohesion: 0.19
Nodes (14): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), readFileAt(), restoreCompetingAgents(), TestRestoreCompetingAgentsRefusesSymlinkedUnitDir() (+6 more)

### Community 173 - "Active"
Cohesion: 0.19
Nodes (11): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), EditText(), Active() (+3 more)

### Community 174 - "newTestTarget"
Cohesion: 0.27
Nodes (14): newTestTarget(), since(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded(), TestApplyFromWhitelistStopsFirst(), TestApplyOffStopsGuard(), TestApplyOffToWhitelistStartsGuard() (+6 more)

### Community 175 - "dialLiveSession"
Cohesion: 0.07
Nodes (32): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditTree(), coveredByWatch(), relOrPath(), TestAuditTree() (+24 more)

### Community 176 - "go_pkg_strings"
Cohesion: 0.07
Nodes (140): confirmMasterKeyOverwrite(), runGenKey(), newLockdownReporter(), TestLockdownReporterMarksSelf(), offerDaemonStart(), installGUI(), applyLiveRefresh(), asRoot() (+132 more)

### Community 177 - "plan_test.go"
Cohesion: 0.27
Nodes (15): isWhiteout(), opaque(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent() (+7 more)

### Community 178 - "Run"
Cohesion: 0.33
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

### Community 190 - "safeio.go"
Cohesion: 0.17
Nodes (16): readAtNoFollow(), upsertUnitAt(), writeAtNoFollow(), invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned() (+8 more)

### Community 191 - "Config"
Cohesion: 0.05
Nodes (53): newBinaryVetter(), openBinaryVetter(), configuredUnder(), newCatalogRefresher(), TestConfiguredUnder(), makeReloadHandler(), noteReloadedSettings(), startCatalogRefresh() (+45 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.11
Nodes (9): drain(), readEvents(), swapFile(), catalogRefresher, NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs() (+1 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.11
Nodes (19): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_env`, `warn_env`, `[electron_apps]`, File format (+11 more)

### Community 195 - "gui/daemon_test.go"
Cohesion: 0.33
Nodes (10): closeRunWarning(), daemonTestPage(), logEntries(), newTestWindow(), TestCloseRunWarningNamesMigrationLeftovers(), TestDaemonLogsClear(), TestDaemonLogsClearNeedsRoot(), TestDaemonLogsFilter() (+2 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "Vault"
Cohesion: 0.23
Nodes (10): encryptDirectories(), secureResources(), confirmRunPrereq(), resolveFilesystemPrereqs(), askEncryption(), isFileVaultCiphertext(), Vault, hasEncryptionPolicy() (+2 more)

### Community 201 - "runMonitor"
Cohesion: 0.19
Nodes (14): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+6 more)

### Community 202 - "filevault.go"
Cohesion: 0.23
Nodes (15): clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), openFileVaultWithMasterKey(), recoverFileInPlace(), rejectSidecarSymlink() (+7 more)

### Community 203 - ".apply"
Cohesion: 0.10
Nodes (12): Source, Apply(), DeleteBackup(), Outcome, ProgressFunc, TestDeleteBackupOnlyItsOwn(), applier, fakeLedger (+4 more)

### Community 204 - "Existing"
Cohesion: 0.22
Nodes (6): existingSection(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 206 - "monitor"
Cohesion: 0.05
Nodes (40): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+32 more)

### Community 207 - "liveSession"
Cohesion: 0.17
Nodes (12): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries(), forwardCheck() (+4 more)

### Community 209 - "lockAndDeprovision"
Cohesion: 0.21
Nodes (8): deprovisionKind, classifyDeprovision(), classifyDeprovisionErr(), applyRawKeyPolicy(), isDeprovisionBusy(), isDeprovisionMissing(), lockAndDeprovision(), modifiedContextWithSource()

### Community 210 - "ReadInstallCert"
Cohesion: 0.43
Nodes (7): InstallCert, ReadInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 211 - "EventType"
Cohesion: 0.05
Nodes (31): bpfGuardEvent, BusClient, BpfEvent, EventType, eventUnitTest, AttestBusClient(), busClientKey(), execStamp() (+23 more)

### Community 212 - "NewDumpHook"
Cohesion: 0.24
Nodes (11): applyVerbosity(), VerboseLevel, BridgeStdLog(), NewDumpHook(), TestBridgeStdLog(), TestDefaultVerboseMirrorsCurrentDisplay(), TestDumpHookFileIsSynced(), TestDumpHookFiltersByVerbosity() (+3 more)

### Community 213 - "Prereq"
Cohesion: 0.20
Nodes (6): classifySetupError(), TestClassifySetupErrorGeneric(), TestClassifySetupErrorNotSetup(), TestClassifySetupErrorNotSupported(), Prereq, fakeVault

### Community 214 - "sources_test.go"
Cohesion: 0.24
Nodes (8): archiveMembers(), decompressed(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar()

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "sources"
Cohesion: 0.24
Nodes (5): pathByte(), pathRecord(), TestPathRecord(), libDirDev(), sources

### Community 218 - "mustSubkey"
Cohesion: 0.31
Nodes (9): newFileVaultAEAD(), openFileVault(), sealFileVault(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated(), TestIsFileVaultRecordShape(), TestOpenFileVaultRejectsTampering(), TestSealFileVaultNoncesNeverRepeat() (+1 more)

### Community 219 - "AddServeFlags"
Cohesion: 0.36
Nodes (8): AddHeadlessFlag(), AddServeFlags(), TestParseServeFlagsRequiresCredentials(), init(), init(), init(), init(), init()

### Community 220 - "Parse"
Cohesion: 0.05
Nodes (54): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+46 more)

### Community 221 - "rcUser"
Cohesion: 0.11
Nodes (51): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), BunLauncherEnvCurrent(), bunTargets() (+43 more)

### Community 222 - "testLimiter"
Cohesion: 0.43
Nodes (8): gateEvent(), TestGateLogLimiterFlushesOnShutdown(), TestGateLogLimiterFoldsAcrossThreadsAndPids(), TestGateLogLimiterFoldsReadRepeats(), TestGateLogLimiterKeysOnTarget(), TestGateLogLimiterNeverFoldsWhatMatters(), testLimiter(), TestNoLogMetadataBlocks()

### Community 223 - "downloadFile"
Cohesion: 0.32
Nodes (5): downloadFile(), downloadReleaseFiles(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), progressReader

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "go_pkg_os"
Cohesion: 0.10
Nodes (42): atomicWriteAt(), writeAndSync(), tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent (+34 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 232 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 233 - "TestMain"
Cohesion: 0.50
Nodes (3): TestMain(), helperChild(), TestMain()

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "SyncNarrows"
Cohesion: 0.06
Nodes (50): LibraryBlock, NarrowSection, NestedPresence, nestedSpecs(), TestCatalogNarrowedNameWhitelistedBinaries(), AppendSectionWhitelist(), ConfSafePath(), findSectionEnd() (+42 more)

### Community 245 - "reloadOnce"
Cohesion: 0.04
Nodes (73): CheckBPFLSM(), CheckEBPF(), buildGuards(), configureDaemonLogging(), loadDaemonConfig(), lockOneRoot(), lockRootRecovering(), newPinGeneration() (+65 more)

### Community 248 - "NetGuardEvent"
Cohesion: 0.18
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 252 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 254 - "layout.go"
Cohesion: 0.43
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
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 265 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 739 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **45 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Guard` connect `Guard` to `buildOneGuard`, `guardUnitTest`, `GuardInodeKey`, `DaemonEvent`, `sync.Mutex`, `BinaryEntry`, `GuardEvent`, `NetGuard`, `engine`, `TrustGuard`, `EventType`, `loginServer`, `go_pkg_os`, `time.Duration`, `ConfinedEntry`, `os.File`, `time.Time`, `reloadOnce`, `Resource`?**
  _High betweenness centrality (0.037) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.043922369765066395 - nodes in this community are weakly interconnected._
- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `go_pkg_os`, `.netIntegrityContainer`, `TestMain`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **Should `Candidate` be split into smaller, more focused modules?**
  _Cohesion score 0.09390243902439024 - nodes in this community are weakly interconnected._
- **Why does `shQuote()` connect `IntegrationSuite` to `absPath`, `IntegrationSuite`, `go_pkg_os`, `.runEditorHarness`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._