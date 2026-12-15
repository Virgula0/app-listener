# Graph Report - app-listener  (2026-12-15)

## Corpus Check
- 586 files · ~1,842,854 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7710 nodes · 36283 edges · 275 communities (227 shown, 48 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3191 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `958e417b`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- go_pkg_strings
- runView
- IntegrationSuite
- policyEditor
- catalogRefresher
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- mkdirs
- go_pkg_path_filepath
- New
- auth_test.go
- time.Time
- RefreshCatalog
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- tabs.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- maintainer/apply.go
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- globBuilder
- github.com/charmbracelet/bubbletea.Cmd
- update_test.go
- absPath
- guardModel
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- SampleContent
- newTestTarget
- daemonconfig_test.go
- newTestVetter
- golang.org/x/sys/unix.Stat_t
- monitorUnitTest
- UI
- FileTarget
- parseGuardEvent
- stdio
- cursor.go
- fadeScroll
- NetGuard
- fileedit_model_test.go
- Client
- NetEvent
- journal
- EventType
- Recorder
- Vault
- engine
- listFacultatives
- pathCache
- trustManager
- Ledger
- changelog.go
- run
- unix_connect.c
- IntegrationSuite
- highlight_test.go
- recoverFileInPlace
- RunCmd
- Vault
- github.com/charmbracelet/bubbles/textarea.Model
- backend_test.go
- fcntl
- NetGuardEvent
- uninstall/uninstall.go
- codecheck/main.go
- expandPlaceholders
- liveSession
- process_vm_readv.c
- PathCovered
- fakeDaemon
- daemon.conf reference
- daemon_multicall_test.go
- pinstate.go
- bpfstats/main.go
- inode_dev
- loginServer
- vaultfs.go
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- mutedText
- netinject.c
- README.md
- safeio.go
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- Config
- GuardInodeKey
- Well-known bypass classes
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- IntegrationSuite
- Build & sign release assets (reusable workflow)
- FetchLatest
- secretJudge
- TrustGuard
- BrowserPolicy
- ConfinedEntry
- IntegrationSuite
- Serve
- classify
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- vaultfs_test.go
- IntegrationSuite
- WebSocket /ws client
- watchSet
- inet_connect.c
- install.sh
- lockAndDeprovision
- batchInodeRows
- make test-integration (rootful Docker suite)
- orphans_test.go
- maintainerKeeper
- NewDumpHook
- trace-app-libs.sh
- IntegrationSuite
- NetworkMonitor
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- auditGroupCoverage
- network-monitor mode
- uninstall subcommand
- SanitizeText
- dialLiveSession
- Monitor
- Limitations
- TestMonitorUseCaseLifecycle
- configedit_test.go
- btrfsLayoutFrom
- planUpdaters
- gui/session.go
- fakeStore
- Network
- IntegrationSuite
- IntegrationSuite
- installPage
- deploy
- fileedit_symlink_test.go
- runMonitor
- RunWith
- graphify-refresh.sh
- net_tester/main.go
- changelog_test.go
- Gate
- buildOneGuard
- feed.go
- shell
- Candidate
- .apply
- FileEvent
- Installation
- daemon: permanent protection with encryption at rest
- Finder
- .populateWatchInodes
- BinaryEntry
- session
- recordFlow
- allowedEnv
- IntegrationSuite
- github.com/Virgula0/app-listener
- .judgeProcess
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- pickfs.go
- io.Writer
- Self-updating apps and the catalog
- edit-protected
- testing.T
- .netIntegrityContainer
- hashCache
- inspector_probe.c
- kernel-prof.sh
- IntegrationSuite
- startCatalogRefresh
- sources_test.go
- wire.go
- Desktop GUI
- serverAuth
- DumpHook
- monitor
- IntegrationSuite
- plan_test.go
- updatePage
- copytree.go
- run.go
- writeWithin
- harnessSuite
- .awaitDaemonUpOrDead
- dialog_test.go
- mountsUnitTest
- LibraryClosure
- sources
- DiscoverInfraBinaries
- openBunTmp
- github.com/spf13/cobra.Command
- mustSubkey
- options.go
- supersede_probe.c
- KernelDev
- IntegrationSuite
- launch_probe.c
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- sync.Mutex
- taint_victim.c
- verdict
- daemon/ports.go
- refreshAdmits
- Troubleshooting
- bpfLsmListed
- GenerateConf
- VouchedDevs
- IntegrationSuite
- linkView
- rcUser
- .keyringObject
- main_test.go
- procstats.go
- network monitor: see what a program talks to
- maintainer/plan.go
- NetEventType
- .eventTypeAllowed
- Guard
- TestCleanRel
- logLine
- .Layout
- IntegrationSuite
- parseDaemonEvents
- AddServeFlags
- parseKernelRelease
- ParseServeFlags
- logGrid
- downloadFile
- .exeKeys
- SecretMatch
- prctl_gate
- ResolvePinBase
- daemonconfig.go
- ParseNestedSection
- namedGeneralTool
- parsePasswd
- Execute
- TestCatalogSanity
- LiveEmptyWhitelistRejected

## God Nodes (most connected - your core abstractions)
1. `Config` - 160 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `Load()` - 106 edges
5. `absPath()` - 99 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 69 edges

## Surprising Connections (you probably didn't know these)
- `Commands that stop working` --references--> `find()`  [INFERRED]
  docs/limitations.md → internal/backups/backups.go
- `Editor keys` --references--> `Delete()`  [INFERRED]
  docs/edit-protected.md → internal/backups/backups.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (275 total, 48 thin omitted)

### Community 0 - "go_pkg_strings"
Cohesion: 0.11
Nodes (27): tempJournalRow, Progress, User, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent (+19 more)

### Community 1 - "runView"
Cohesion: 0.07
Nodes (13): daemonPage, daemonState, installUI, multiAnswer, runHost, runView, stageItem, stageState (+5 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (7): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), watchPathsInConfig()

### Community 3 - "policyEditor"
Cohesion: 0.12
Nodes (13): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+5 more)

### Community 4 - "catalogRefresher"
Cohesion: 0.12
Nodes (11): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), swapFile(), TestConfiguredUnder(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap() (+3 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.10
Nodes (48): admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader(), env_step(), exe_inode_of() (+40 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "IntegrationSuite"
Cohesion: 0.16
Nodes (7): netMonitorEvent, IntegrationSuite, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 8 - "guardUnitTest"
Cohesion: 0.06
Nodes (22): addErrKind, ReplacementCheck, RegisterBusDir(), classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest (+14 more)

### Community 9 - "mkdirs"
Cohesion: 0.13
Nodes (39): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+31 more)

### Community 11 - "New"
Cohesion: 0.13
Nodes (24): runOfflineEdit(), decryptDirectories(), TestDecryptDirectoriesEmpty(), looksLikeFileVaultRecord(), TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestUnlockFileInPlaceWrongKeyFails() (+16 more)

### Community 12 - "auth_test.go"
Cohesion: 0.12
Nodes (41): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+33 more)

### Community 13 - "time.Time"
Cohesion: 0.08
Nodes (13): LockedError, sweepID, sweepMemo, codeEntry, editView, handButton, Entry, fileSize() (+5 more)

### Community 14 - "RefreshCatalog"
Cohesion: 0.12
Nodes (20): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+12 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.09
Nodes (38): ServeConfig, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), drainEphemeral(), newDaemonModel(), runDaemonUI(), runHeadless() (+30 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.09
Nodes (67): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+59 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (24): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panelRenderer (+16 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), paneTitle(), sortNodes(), chownUser, dirEntry, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (62): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+54 more)

### Community 22 - "Resource"
Cohesion: 0.06
Nodes (13): Resource, narrowInLockedVault(), GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, TestRepeatLogOncePerErrorAndOnRecovery() (+5 more)

### Community 23 - "controlServer"
Cohesion: 0.10
Nodes (22): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+14 more)

### Community 24 - "maintainer/apply.go"
Cohesion: 0.17
Nodes (12): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+4 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (87): add_inode_to_guard(), admit_port(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect(), confine_peer() (+79 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (25): backendLink, configView, forwardForm, forwardView, handCheck, protectedPage, recordReview, recordView (+17 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "globBuilder"
Cohesion: 0.21
Nodes (9): reserveChain(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestGlobReservationsLibTrusted(), TestParseGlobName(), inOwnTree() (+1 more)

### Community 30 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (14): formatElapsed(), recordTickCmd(), recordModel, diffModel, editorModel, clamp(), renderBullets(), TestNoticeViewFitsAndPlacesOKLast() (+6 more)

### Community 31 - "update_test.go"
Cohesion: 0.10
Nodes (18): parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFilterChannel(), testKeyPair(), TestNewerThanInstalled(), TestNewerThanInstalledAcrossTagFormats() (+10 more)

### Community 32 - "absPath"
Cohesion: 0.09
Nodes (7): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, launchCase, absPath(), TestClientVerifyRunsBeforeAnythingIsSent()

### Community 33 - "guardModel"
Cohesion: 0.06
Nodes (32): runNetworkMonitor(), runTUI(), formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), listenForGuardEvents(), tickGuardStats() (+24 more)

### Community 34 - "picker"
Cohesion: 0.10
Nodes (7): binaryList, keyEntry, picker, errText(), isFindShortcut(), newKeyEntry(), newPickRow()

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (15): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem (+7 more)

### Community 38 - "SampleContent"
Cohesion: 0.07
Nodes (39): applyEdit(), checkAndApply(), editAgain(), fetchConfig(), nextConfig(), runEditConfig(), TestDaemonUnitWithMetadataOutput(), refreshCatalogConfig() (+31 more)

### Community 39 - "newTestTarget"
Cohesion: 0.18
Nodes (20): Target, monitorTargets(), TestMonitorTargetsNameFilesByAbsolutePath(), FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap() (+12 more)

### Community 40 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (89): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+81 more)

### Community 41 - "newTestVetter"
Cohesion: 0.29
Nodes (11): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+3 more)

### Community 42 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (21): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+13 more)

### Community 44 - "UI"
Cohesion: 0.08
Nodes (23): showChangelog(), channelOf(), confirmUpdate(), isTerminal(), Latest(), RunWith(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses() (+15 more)

### Community 45 - "FileTarget"
Cohesion: 0.09
Nodes (16): filesPage, specFromForm(), specSummary(), EventTypes(), maskFor(), Files, FileSpec, FileTarget (+8 more)

### Community 46 - "parseGuardEvent"
Cohesion: 0.11
Nodes (16): bpfGuardEvent, BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity() (+8 more)

### Community 48 - "cursor.go"
Cohesion: 0.08
Nodes (23): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+15 more)

### Community 49 - "fadeScroll"
Cohesion: 0.07
Nodes (19): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, encodeTable(), TestAdaptiveGridDropsColumns(), TestEncodeTable(), fadeScrollOf() (+11 more)

### Community 50 - "NetGuard"
Cohesion: 0.11
Nodes (9): PumpRingbuf(), eventTypeKey(), judgePasses(), parseProcs(), TestJudgePasses(), TestParseProcs(), hook, NetGuard (+1 more)

### Community 51 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (25): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChownFlow(), TestFileCreateAndDeleteFlow() (+17 more)

### Community 52 - "Client"
Cohesion: 0.09
Nodes (16): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), Client, launch() (+8 more)

### Community 53 - "NetEvent"
Cohesion: 0.09
Nodes (11): snapNetMonitor, NetEvent, NetRecord, FormatAddr(), Ntohs(), NetworkMonitorRepository, NetworkMonitorUseCase, NewNetworkMonitorUseCase() (+3 more)

### Community 54 - "journal"
Cohesion: 0.15
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 55 - "EventType"
Cohesion: 0.09
Nodes (26): takeHandover(), walkReadable(), selfEventsFor(), BpfEvent, EventType, eventUnitTest, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+18 more)

### Community 56 - "Recorder"
Cohesion: 0.16
Nodes (14): newBinary(), drain(), Recorder, newRecorder(), opNames(), selfExe(), sortedKeys(), Start() (+6 more)

### Community 57 - "Vault"
Cohesion: 0.24
Nodes (3): Vault, Open(), TestOpenVaultRefusesSymlink()

### Community 58 - "engine"
Cohesion: 0.03
Nodes (40): engine, portOwner, resInfo, taintOwner, nextLabel(), TestDeliverLabelsCrossResourceProcessGates(), TestSetInspectorsBounded(), pathWithin() (+32 more)

### Community 59 - "listFacultatives"
Cohesion: 0.16
Nodes (22): browserPolicyOffer(), claudePolicyLabel(), installClaudePolicy(), listFacultatives(), facultativeUser(), TestListFacultativesIgnoresDaemonConf(), TestListFacultativesMarksGuardedSSH(), TestListFacultativesOffersBrowserPolicy() (+14 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "trustManager"
Cohesion: 0.09
Nodes (22): newBinaryVetter(), openBinaryVetter(), inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure() (+14 more)

### Community 62 - "Ledger"
Cohesion: 0.07
Nodes (22): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+14 more)

### Community 63 - "changelog.go"
Cohesion: 0.25
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+9 more)

### Community 64 - "run"
Cohesion: 0.31
Nodes (9): deployGUI(), InstalledGUIVersion(), InstalledVersion(), readInstalledVersion(), run(), runUpdate(), syncGUI(), TestReadInstalledVersion() (+1 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "highlight_test.go"
Cohesion: 0.11
Nodes (19): fg(), lexerFor(), NewHighlighter(), shebangLexer(), editSession(), sampleGo(), TestDaemonConfTokens(), TestGutterKeepsTextColumnAligned() (+11 more)

### Community 68 - "recoverFileInPlace"
Cohesion: 0.23
Nodes (17): ensureRecoverySidecar(), classifyRegularFileTarget(), clearRecovery(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), openFileVaultWithMasterKey(), recoverFileInPlace(), rejectSidecarSymlink() (+9 more)

### Community 69 - "RunCmd"
Cohesion: 0.04
Nodes (70): anyDaemonRunning(), offerDaemonStart(), runDiffCatalog(), installGUI(), applyLiveRefresh(), buildBinaryIfNeeded(), certifyInstall(), encryptDirectories() (+62 more)

### Community 70 - "Vault"
Cohesion: 0.16
Nodes (13): isFileVaultCiphertext(), isRegularFileTarget(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr(), newBoundedKeyFn(), readKey(), TestNewBoundedKeyFnFirstCall() (+5 more)

### Community 71 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.07
Nodes (44): class, lineStyles, pos, viewportState, classOf(), column(), dedent(), Edit() (+36 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - "NetGuardEvent"
Cohesion: 0.10
Nodes (18): DrainUntilSignal(), computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI() (+10 more)

### Community 75 - "uninstall/uninstall.go"
Cohesion: 0.08
Nodes (42): asRoot(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), ensureInstalledBinary(), ensureMasterKey(), fileSHA256(), prepareInstallation(), runInstall() (+34 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "expandPlaceholders"
Cohesion: 0.07
Nodes (25): symlinkTargetGlob(), BinaryRule, confSafeMatch(), expandPlaceholders(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestExpandWhitelist() (+17 more)

### Community 78 - "liveSession"
Cohesion: 0.22
Nodes (10): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries(), forwardCheck(), normalizedEvents() (+2 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.40
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 80 - "PathCovered"
Cohesion: 0.20
Nodes (13): catalogEntryMatch(), findCatalogRoot(), findCatalogWatchSubPath(), isInsidePath(), ResolveCatalogEntry(), PathCovered(), TestPathCovered(), gitCredentialHelpers() (+5 more)

### Community 82 - "daemon.conf reference"
Cohesion: 0.10
Nodes (21): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+13 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "pinstate.go"
Cohesion: 0.13
Nodes (28): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), relockStaleVaults(), resolveConfigPath(), runLockdown(), ensurePinStateFilePlaceholder(), ensurePlaceholder() (+20 more)

### Community 85 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 86 - "inode_dev"
Cohesion: 0.09
Nodes (36): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+28 more)

### Community 87 - "loginServer"
Cohesion: 0.09
Nodes (20): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+12 more)

### Community 88 - "vaultfs.go"
Cohesion: 0.14
Nodes (13): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), TestDefaultNewFileMode(), TestFileModeToUnixModeRoundTrip() (+5 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.07
Nodes (44): ShortOpts, argvEntry, LaunchRule, LaunchWordForms(), EncodeLaunchRules(), ShortRefused(), asciiLower(), canonLaunchRules() (+36 more)

### Community 92 - "mutedText"
Cohesion: 0.07
Nodes (44): checkGrid, homePage, panel, recordForm, statusTile, newLogo(), newBinaryList(), newBinaryRow() (+36 more)

### Community 93 - "netinject.c"
Cohesion: 0.12
Nodes (15): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme(), do_connect() (+7 more)

### Community 94 - "README.md"
Cohesion: 0.29
Nodes (4): Daemon configuration, Events, Flags, monitor: see what touches a path

### Community 95 - "safeio.go"
Cohesion: 0.27
Nodes (12): invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend(), DescendCreateOwned() (+4 more)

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
Cohesion: 0.13
Nodes (15): procStats, statsSample, duration(), formatClock(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 100 - "Config"
Cohesion: 0.07
Nodes (60): entryWriters(), entryConfigured(), entryPresent(), offerBrowserPolicies(), askBunTmpdirUsers(), bunEntryConfigured(), bunLaunchers(), bunLaunchersFor() (+52 more)

### Community 101 - "GuardInodeKey"
Cohesion: 0.04
Nodes (81): multicallAdmissible(), scriptIdentity(), setConfinedHomes(), heldRole, refusedReplacements, VettedInode, childEnv(), Start() (+73 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.20
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "IntegrationSuite"
Cohesion: 0.10
Nodes (4): shQuote(), IntegrationSuite, inNosuidNamespace(), IntegrationSuite

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "FetchLatest"
Cohesion: 0.24
Nodes (12): installHooks(), staged(), FetchLatest(), fetchPair(), fetchRelease(), fetchReleases(), FetchVerified(), Release (+4 more)

### Community 110 - "secretJudge"
Cohesion: 0.28
Nodes (4): secretJudge, SecretService, LiveGuardAt(), Scope

### Community 111 - "TrustGuard"
Cohesion: 0.05
Nodes (25): GlobChild, lsmHook, statFunc, tempGrant, trustHook, trustRows, Multicall, MulticallKind (+17 more)

### Community 112 - "BrowserPolicy"
Cohesion: 0.07
Nodes (42): browserPolicyLabel(), installBrowserPolicy(), installFacultatives(), installSSHAgentFacultative(), runFacultatives(), TestInstallSSHAgentFacultative(), removeFacultative(), removeFacultatives() (+34 more)

### Community 113 - "ConfinedEntry"
Cohesion: 0.29
Nodes (18): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+10 more)

### Community 115 - "Serve"
Cohesion: 0.09
Nodes (28): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+20 more)

### Community 116 - "classify"
Cohesion: 0.20
Nodes (12): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestReadFrame() (+4 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "vaultfs_test.go"
Cohesion: 0.30
Nodes (10): inodeOf(), mustRead(), mustWrite(), openRootT(), TestWriteFileInPlace(), TestWriteFileKeepMeta(), TestWriteFileKeepMetaRefusesPlantedTempSibling(), TestWriteFileKeepMetaRefusesSymlink() (+2 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "watchSet"
Cohesion: 0.13
Nodes (15): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), isSymlink(), newWatchSet(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), fakeInotify (+7 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "lockAndDeprovision"
Cohesion: 0.13
Nodes (11): deprovisionKind, migrationTarget, writeTempWithMetadata(), classifyDeprovision(), classifyDeprovisionErr(), classifyMigrationTarget(), isDeprovisionBusy(), isDeprovisionMissing() (+3 more)

### Community 127 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "orphans_test.go"
Cohesion: 0.20
Nodes (20): cleanOrphanedMetadata(), appProtectorSet(), CleanOrphanedMetadata(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), LivePolicyDescriptors() (+12 more)

### Community 130 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 131 - "NewDumpHook"
Cohesion: 0.24
Nodes (11): applyVerbosity(), VerboseLevel, BridgeStdLog(), NewDumpHook(), TestBridgeStdLog(), TestDefaultVerboseMirrorsCurrentDisplay(), TestDumpHookFileIsSynced(), TestDumpHookFiltersByVerbosity() (+3 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "NetworkMonitor"
Cohesion: 0.14
Nodes (7): BinariesSummary(), TestBinariesSummary(), NewNetworkMonitor(), statInodeKey(), TestNetworkMonitor_NewFailure(), TestStatInodeKey(), NetworkMonitor

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "auditGroupCoverage"
Cohesion: 0.20
Nodes (12): auditEntry(), auditFindings(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths() (+4 more)

### Community 142 - "SanitizeText"
Cohesion: 0.10
Nodes (12): ownerPaths(), placedKey(), binaryVetter, vetDecision, argvMatches, cStr(), launchKey(), TestLaunchRulesFitTheKey() (+4 more)

### Community 143 - "dialLiveSession"
Cohesion: 0.12
Nodes (19): auditAfterEdit(), dialLiveSession(), putConfig(), TestPickEncryptedDirSingleSkipsPicker(), chooseResource(), promptPassword(), promptPasswordWith(), readPutContent() (+11 more)

### Community 144 - "Monitor"
Cohesion: 0.13
Nodes (5): NewMonitor(), putBtrfsLayout(), exeKey, Monitor, watchedInode

### Community 145 - "Limitations"
Cohesion: 0.17
Nodes (12): Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root (+4 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.18
Nodes (12): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle(), TestMonitorUseCaseStartError() (+4 more)

### Community 147 - "configedit_test.go"
Cohesion: 0.35
Nodes (10): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+2 more)

### Community 148 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 149 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 150 - "gui/session.go"
Cohesion: 0.21
Nodes (15): ancestorEnv(), invokingHome(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField(), TestDisplayValue() (+7 more)

### Community 152 - "Network"
Cohesion: 0.12
Nodes (7): netGuardPill(), NetworkGuardRepository, clonePolicy(), NetExtra, NetPolicy, Network, verifyHashes()

### Community 155 - "installPage"
Cohesion: 0.12
Nodes (7): actionGate, binSource, installAction, installPage, uninstallCard, optionHint(), daemonStopNote()

### Community 156 - "deploy"
Cohesion: 0.17
Nodes (19): applyUpdate(), archAssets(), assetsFor(), checkUpdatePreconditions(), deploy(), downloadAndVerify(), downloadReleaseFiles(), fetchGUI() (+11 more)

### Community 157 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 158 - "runMonitor"
Cohesion: 0.08
Nodes (25): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), pathWithinDir() (+17 more)

### Community 159 - "RunWith"
Cohesion: 0.06
Nodes (46): releaseBuild(), Run(), needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), deletePostBackups() (+38 more)

### Community 161 - "net_tester/main.go"
Cohesion: 0.21
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 162 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 163 - "Gate"
Cohesion: 0.16
Nodes (7): userGate, Caller, Gate, Role, Listen(), Bus, Judge

### Community 164 - "buildOneGuard"
Cohesion: 0.04
Nodes (69): CheckBPFLSM(), CheckEBPF(), backingDeviceUnion(), buildGuards(), buildOneGuard(), confirmMasterKeyOverwrite(), eventFilterOptions(), newPinGeneration() (+61 more)

### Community 165 - "feed.go"
Cohesion: 0.05
Nodes (46): actionBar, bleedLayout, cell, column, counterStrip, dataTable, eventFeed, feedAction (+38 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (57): fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+49 more)

### Community 167 - "Candidate"
Cohesion: 0.08
Nodes (35): appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), editConfig(), groupCandidates() (+27 more)

### Community 168 - ".apply"
Cohesion: 0.09
Nodes (16): Prereq, Apply(), DeleteBackup(), Outcome, ProgressFunc, TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything() (+8 more)

### Community 170 - "FileEvent"
Cohesion: 0.12
Nodes (6): snapMonitor, FileEvent, MonitorRepository, newFakeMonitorRepo(), fakeSource, fakeMonitorRepo

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.13
Nodes (15): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+7 more)

### Community 173 - "Finder"
Cohesion: 0.09
Nodes (30): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+22 more)

### Community 175 - "BinaryEntry"
Cohesion: 0.09
Nodes (18): binaryVerifyState, deferredBinary, HashStore, keptEntries, sharedHashEntry, BinaryEntry, checkBtrfsKeys(), canonicalBinaryPath() (+10 more)

### Community 176 - "session"
Cohesion: 0.16
Nodes (5): peerCred(), readFrame(), queued, senderQueue, session

### Community 177 - "recordFlow"
Cohesion: 0.06
Nodes (36): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+28 more)

### Community 178 - "allowedEnv"
Cohesion: 0.25
Nodes (8): allowedEnv(), TestAllowedEnvKeepsOnlyRootPlaced(), applyLaunchRule(), envName(), ParseAllowEnv(), parseLaunchRule(), BuiltinAllowedEnv(), TestBuiltinAllowedEnvFits()

### Community 182 - ".judgeProcess"
Cohesion: 0.16
Nodes (12): reasonText(), codeVouched(), isTraced(), loaderEnv(), readMountDevs(), roFor(), TestCodeVouched(), TestLoaderEnv() (+4 more)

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

### Community 190 - "pickfs.go"
Cohesion: 0.29
Nodes (12): listOpts, pickEntry, treeSearch, plural(), entryIsDir(), filterEntries(), listDir(), matchesTerms() (+4 more)

### Community 191 - "io.Writer"
Cohesion: 0.15
Nodes (10): orNone(), printBinary(), printRecording(), TestProgressReader(), fyneLogFilter, bottomBar, newBottomBar(), renderBar() (+2 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 194 - "testing.T"
Cohesion: 0.01
Nodes (198): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestAwaitStartupOrSignalAbortsAndLocksDown(), TestAwaitStartupOrSignalAbortWithFailedStartup() (+190 more)

### Community 195 - ".netIntegrityContainer"
Cohesion: 0.28
Nodes (5): IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent(), netGuardTail()

### Community 196 - "hashCache"
Cohesion: 0.19
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "startCatalogRefresh"
Cohesion: 0.22
Nodes (6): newControlManager(), startControlManager(), makeReloadHandler(), startCatalogRefresh(), controlManager, SetSupersedeHold()

### Community 201 - "sources_test.go"
Cohesion: 0.24
Nodes (8): archiveMembers(), decompressed(), newSources(), tarMembers(), TestArchiveMembersIgnoresNonArchives(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar()

### Community 202 - "wire.go"
Cohesion: 0.29
Nodes (9): decodeFrame(), distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue() (+1 more)

### Community 203 - "Desktop GUI"
Cohesion: 0.15
Nodes (13): Actions, Daemon, Desktop GUI, File and folder pickers, Home, Install, Network, Protected (+5 more)

### Community 204 - "serverAuth"
Cohesion: 0.16
Nodes (7): connectionGone(), TestClientAuth(), TestConnectionGoneOnlyFromTheBus(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 205 - "DumpHook"
Cohesion: 0.24
Nodes (5): logHook, formatEntry(), sortedKeys(), sortStrings(), DumpHook

### Community 206 - "monitor"
Cohesion: 0.08
Nodes (26): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+18 more)

### Community 209 - "plan_test.go"
Cohesion: 0.40
Nodes (11): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir(), TestTouches() (+3 more)

### Community 210 - "updatePage"
Cohesion: 0.31
Nodes (4): latestRelease, updatePage, boolIndex(), isPreRelease()

### Community 211 - "copytree.go"
Cohesion: 0.21
Nodes (17): copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt(), copyTreeRoot(), CopyTreeWithProgress(), fchownFromInfo(), futimesFromInfo() (+9 more)

### Community 212 - "run.go"
Cohesion: 0.23
Nodes (12): rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), planFrom(), newStage(), Run(), runSandbox() (+4 more)

### Community 213 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 216 - "dialog_test.go"
Cohesion: 0.36
Nodes (12): pickMode, openPicker(), pickerTree(), shownNames(), TestPickerArrowHighlightsFolderEnterOpensIt(), TestPickerCtrlFFocusesSearch(), TestPickerFolderModeChoosesShownFolder(), TestPickerSearchFiltersFolder() (+4 more)

### Community 218 - "LibraryClosure"
Cohesion: 0.08
Nodes (25): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+17 more)

### Community 219 - "sources"
Cohesion: 0.21
Nodes (4): lstatOf(), outsideHardlinks(), libDirDev(), sources

### Community 220 - "DiscoverInfraBinaries"
Cohesion: 0.33
Nodes (6): DiscoverInfraBinaries(), infraFromRunning(), runningExecutables(), pathIsRunning(), TestDiscoverInfraBinaries(), TestInfraFromRunning()

### Community 221 - "openBunTmp"
Cohesion: 0.26
Nodes (11): checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir() (+3 more)

### Community 222 - "github.com/spf13/cobra.Command"
Cohesion: 0.27
Nodes (10): TestSetupDumpLogRefusesSymlink(), TestMovedFlagError(), closeDumpFile(), effectiveVerbose(), headlessRequested(), movedFlagError(), postRun(), preRun() (+2 more)

### Community 223 - "mustSubkey"
Cohesion: 0.27
Nodes (10): deriveFileVaultSubkey(), newFileVaultAEAD(), openFileVault(), sealFileVault(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated(), TestIsFileVaultRecordShape(), TestOpenFileVaultRejectsTampering() (+2 more)

### Community 224 - "options.go"
Cohesion: 0.31
Nodes (9): InstallMode, InstallRequest, Options, UninstallHooks, UninstallRequest, UpdateHooks, InstallHooks, StagedRelease (+1 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "KernelDev"
Cohesion: 0.07
Nodes (44): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot() (+36 more)

### Community 228 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 229 - "IntegrationSuite"
Cohesion: 0.24
Nodes (7): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests, IntegrationSuite

### Community 231 - "sync.Mutex"
Cohesion: 0.04
Nodes (29): holdHeadless(), HeadlessLine(), snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), commMatchesGuardedBinary(), GuardEvent, logBacklogDenial() (+21 more)

### Community 233 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 234 - "daemon/ports.go"
Cohesion: 0.13
Nodes (20): loadDaemonConfig(), noteReloadedSettings(), binaryLaunchRules(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules() (+12 more)

### Community 235 - "refreshAdmits"
Cohesion: 0.67
Nodes (3): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome()

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 237 - "bpfLsmListed"
Cohesion: 0.40
Nodes (6): bpfLsmListed(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 238 - "GenerateConf"
Cohesion: 0.03
Nodes (98): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles() (+90 more)

### Community 239 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 241 - "linkView"
Cohesion: 0.31
Nodes (5): linkTarget(), newLinkView(), TestCheckLinksJudgesEachTarget(), entryKind, linkView

### Community 242 - "rcUser"
Cohesion: 0.11
Nodes (44): installedFacultatives(), rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), applyRC(), bunTargets(), EnsureAddKeysToAgent() (+36 more)

### Community 243 - ".keyringObject"
Cohesion: 0.24
Nodes (3): placeableAttributes(), TestLearnKeyringFromFirstReply(), TestPlaceableAttributes()

### Community 244 - "main_test.go"
Cohesion: 0.20
Nodes (5): infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 245 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 246 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 247 - "maintainer/plan.go"
Cohesion: 0.31
Nodes (8): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), op, opKind, walker

### Community 248 - "NetEventType"
Cohesion: 0.16
Nodes (13): NetEventType, eventsOrAll(), NetEventTypes(), ParseNetEventType(), WithSuspectsFrom(), eventsetSummary(), modeLabel(), NewNetGuard() (+5 more)

### Community 249 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 250 - "Guard"
Cohesion: 0.05
Nodes (19): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), exeRow, rootHandle, supersededBinary, tempMaskOp (+11 more)

### Community 252 - "logLine"
Cohesion: 0.25
Nodes (5): logLine, journalLine(), TestJournalLine(), logRow(), logStyle()

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 256 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 257 - "AddServeFlags"
Cohesion: 0.43
Nodes (7): AddHeadlessFlag(), AddServeFlags(), init(), init(), init(), init(), init()

### Community 258 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 259 - "ParseServeFlags"
Cohesion: 0.33
Nodes (7): credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestParseServeFlagsRequiresCredentials()

### Community 261 - "downloadFile"
Cohesion: 0.33
Nodes (4): downloadFile(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), progressReader

### Community 263 - "SecretMatch"
Cohesion: 0.40
Nodes (4): SecretScope, SecretMatch, parseSecretMatch(), TestSecretMatch()

### Community 264 - "prctl_gate"
Cohesion: 0.40
Nodes (3): prctl_gate(), guard_task_prctl(), netg_task_prctl()

### Community 266 - "ResolvePinBase"
Cohesion: 0.50
Nodes (5): dirIsRootOwnedSafe(), isBpffs(), mountBpffs(), ResolvePinBase(), TestDirIsRootOwnedSafe()

### Community 267 - "daemonconfig.go"
Cohesion: 0.07
Nodes (74): systemPatterns(), systemRule(), runtimePathsFor(), watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine() (+66 more)

### Community 268 - "ParseNestedSection"
Cohesion: 0.67
Nodes (4): ParseNarrowSection(), ParseNestedSection(), parseNestedSection(), ParseReadableSection()

### Community 269 - "namedGeneralTool"
Cohesion: 0.50
Nodes (4): namedGeneralTool(), TestCatalogWhitelistsNoGeneralTool(), TestFileTransferToolsAreGeneral(), TestNamedGeneralTool()

### Community 270 - "parsePasswd"
Cohesion: 0.50
Nodes (4): parsePasswd(), shell(), TestParsePasswd(), TestParsePasswdMalformed()

### Community 271 - "Execute"
Cohesion: 0.67
Nodes (3): Execute(), initLogger(), main()

## Knowledge Gaps
- **34 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener`, `github.com/Virgula0/app-listener/tools/codecheck` (+29 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 702 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **48 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `main_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _34 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `go_pkg_strings` be split into smaller, more focused modules?**
  _Cohesion score 0.10704370685207479 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `go_pkg_strings`, `KernelDev`, `time.Duration`, `buildOneGuard`, `GuardInodeKey`, `sync.Mutex`, `guardUnitTest`, `daemonconfig.go`, `time.Time`, `secretJudge`, `DaemonEvent`, `TrustGuard`, `fakeDaemon`, `BinaryEntry`, `engine`?**
  _High betweenness centrality (0.037) - this node is a cross-community bridge._
- **Should `runView` be split into smaller, more focused modules?**
  _Cohesion score 0.06936026936026936 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.09441441441441441 - nodes in this community are weakly interconnected._