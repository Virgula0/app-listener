# Graph Report - app-listener  (2026-12-15)

## Corpus Check
- 589 files · ~1,851,561 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7746 nodes · 36528 edges · 270 communities (222 shown, 48 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3206 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1e7aba13`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- daemon/daemon.go
- logGrid
- IntegrationSuite
- looksLikeFileVaultRecord
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- expandPlaceholders
- Guard
- KernelDev
- auth.go
- fakeGuardRepo
- BinaryEntry
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- tabButtonRenderer
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- DaemonUseCase
- controlServer
- installPage
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm_test.go
- pinstate.go
- Finder
- update_test.go
- newTestVetter
- fileedit_model_test.go
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- UI
- mkdirs
- CandidateDir
- golang.org/x/sys/unix.Stat_t
- monitorUnitTest
- Network
- TrustGuard
- AdmitSelfInHandover
- stdio
- tabButton
- fadeScroll
- NetGuard
- updatePage
- Client
- daemon.conf reference
- github.com/charmbracelet/bubbles/textarea.Model
- liveSession
- Recorder
- editView
- engine
- serve.go
- pathCache
- Binary
- Ledger
- go_pkg_path_filepath
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- backend.go
- .posAt
- runView
- Vault
- plan_test.go
- backend_test.go
- fcntl
- bufio.Reader
- runNetworkGuard
- codecheck/main.go
- Config
- op
- process_vm_readv.c
- .filterEvent
- RunWith
- downloadAndVerify
- IntegrationSuite
- debouncer
- bpfstats/main.go
- exe_supersede.h
- loginServer
- newTestTarget
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- LaunchRule
- mutedText
- prctl_exe_swap.c
- README.md
- SelectOrphans
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- time.Duration
- changelog_test.go
- os.File
- Well-known bypass classes
- compileGlobNames
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- github.com/charmbracelet/bubbletea.Cmd
- Build & sign release assets (reusable workflow)
- GenerateConf
- journal
- batchInodeRows
- runBackend
- classify
- IntegrationSuite
- NetGuardEvent
- promptPassword
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- FileEvent
- IntegrationSuite
- WebSocket /ws client
- Limitations
- inet_connect.c
- install.sh
- runNetworkMonitor
- User
- make test-integration (rootful Docker suite)
- policyEditor
- BrowserPolicy
- lockAndDeprovision
- trace-app-libs.sh
- IntegrationSuite
- githubRelease
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- time.Time
- network-monitor mode
- uninstall subcommand
- watchSet
- os.FileInfo
- fileedit_model.go
- os.FileMode
- TestMonitorUseCaseLifecycle
- NetEventType
- go_pkg_strings
- hashCache
- .populateWatchInodes
- fakeStore
- Vault
- IntegrationSuite
- IntegrationSuite
- Prereq
- fileedit_symlink_test.go
- guardModel
- tempGrantSetup
- graphify-refresh.sh
- IntegrationSuite
- SanitizeText
- LibraryClosure
- buildOneGuard
- feed.go
- shell
- WithBottomBar
- sync.Mutex
- secretJudge
- recordFlow
- Installation
- Monitor
- find_test.go
- maintainerKeeper
- eventUnitTest
- Resource
- fadeBar
- .Refresh
- IntegrationSuite
- github.com/Virgula0/app-listener
- ConfinedEntry
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- navItem
- rcUser
- Self-updating apps and the catalog
- EventType
- SecretStoreNotes
- runMonitor
- RefreshCatalog
- inspector_probe.c
- kernel-prof.sh
- UnifiedDiff
- Plan
- run
- vaultfs_test.go
- .apply
- edit-protected
- procstats.go
- monitor
- IntegrationSuite
- .judgeProcess
- find
- daemon: permanent protection with encryption at rest
- IntegrationSuite
- fadescroll_test.go
- github.com/spf13/cobra.Command
- .awaitDaemonUpOrDead
- .netIntegrityContainer
- mountsUnitTest
- runOfflineEdit
- launch_probe.c
- releaseAssets
- fyne.io/fyne/v2/driver/desktop.MouseEvent
- New
- inodeChain
- netinject.c
- supersede_probe.c
- linkView
- dialog_test.go
- parseDaemonEvents
- runGenKey
- github.com/Virgula0/app-listener/tools/codecheck
- GuardEvent
- io/fs.FileInfo
- wire.go
- bleedLayout
- IntegrationSuite
- Troubleshooting
- openLedger
- RefreshSection
- watchPattern
- IntegrationSuite
- IntegrationSuite
- User
- controlManager
- mustSubkey
- .runEditorHarness
- binaryList
- github.com/stretchr/testify/suite.Suite
- refuseOutsideHardlinks
- .eventTypeAllowed
- IntegrationSuite
- fakeVault
- mayUpdate
- .Layout
- browserPolicy
- absPath
- ReadInstallCert
- auditAfterEdit
- bpfLsmListed
- Development
- app-listener documentation
- unlockUnderGuard
- inode_dev.h
- parseReservedPorts
- network monitor: see what a program talks to
- monitor: see what touches a path
- watchGroup
- TestCleanRel

## God Nodes (most connected - your core abstractions)
1. `Config` - 162 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `Load()` - 107 edges
5. `absPath()` - 101 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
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

## Communities (270 total, 48 thin omitted)

### Community 0 - "daemon/daemon.go"
Cohesion: 0.19
Nodes (29): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+21 more)

### Community 1 - "logGrid"
Cohesion: 0.09
Nodes (12): logGrid, logHook, logLine, journalLine(), TestJournalLine(), logRow(), logStyle(), newLogGrid() (+4 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "looksLikeFileVaultRecord"
Cohesion: 0.18
Nodes (21): ensureRecoverySidecar(), classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), openFileVaultWithMasterKey() (+13 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (97): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+89 more)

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
Cohesion: 0.06
Nodes (26): addErrKind, ReplacementCheck, TestWithChmodDropWriteNeedsReadOnly(), canonicalPaths(), classifyAddErr(), modeString(), NewGuard(), addRecorder() (+18 more)

### Community 9 - "expandPlaceholders"
Cohesion: 0.09
Nodes (16): reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestGlobReservationsLibTrusted(), TestParseGlobName() (+8 more)

### Community 10 - "Guard"
Cohesion: 0.04
Nodes (35): backingDeviceUnion(), BusClient, exeRow, portOwner, refusedReplacements, rootHandle, supersededBinary, tempMaskOp (+27 more)

### Community 11 - "KernelDev"
Cohesion: 0.09
Nodes (34): fdStat, rootSlot, BinaryStat, physicalParent(), slotOf(), statAt(), statFD(), slotFixture() (+26 more)

### Community 12 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 13 - "fakeGuardRepo"
Cohesion: 0.05
Nodes (25): confirmUserPlaced(), forwardCheck(), binaryStatOf(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock() (+17 more)

### Community 14 - "BinaryEntry"
Cohesion: 0.05
Nodes (33): binaryVerifyState, deferredBinary, HashStore, keptEntries, sharedHashEntry, BinaryEntry, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+25 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.10
Nodes (34): UIDResolver, NewUIDResolver(), awaitStartupOrSignal(), drainEphemeral(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+26 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (72): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+64 more)

### Community 18 - "tabButtonRenderer"
Cohesion: 0.11
Nodes (5): iconTileRenderer, panelRenderer, pillRenderer, tabButtonRenderer, tabItem

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (13): newFindInput(), clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser (+5 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.17
Nodes (49): NewDaemonUseCase(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess(), TestDaemonUseCaseGrantEditAccessWidensNarrows() (+41 more)

### Community 22 - "DaemonUseCase"
Cohesion: 0.06
Nodes (13): GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, partitionEncryptionRoots(), TestPartitionEncryptionRootsSplitsDirsAndFiles(), TestRepeatLogOncePerErrorAndOnRecovery() (+5 more)

### Community 23 - "controlServer"
Cohesion: 0.14
Nodes (11): swapFile(), authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor (+3 more)

### Community 24 - "installPage"
Cohesion: 0.06
Nodes (26): actionGate, binaryRow, binSource, buttonCursor, handButton, iconTile, installAction, InstallMode (+18 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (100): exe_refused(), inode_dev(), add_inode_to_guard(), admit_port(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+92 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (25): backendLink, configView, installUI, multiAnswer, protectedPage, recordReview, recordView, trustPage (+17 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm_test.go"
Cohesion: 0.11
Nodes (24): reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket(), poll() (+16 more)

### Community 29 - "pinstate.go"
Cohesion: 0.11
Nodes (33): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), relockStaleVaults(), resolveConfigPath(), runLockdown(), ensurePinStateFilePlaceholder(), ensurePlaceholder() (+25 more)

### Community 30 - "Finder"
Cohesion: 0.14
Nodes (11): findButton, span, findAll(), Finder, lowerRunes(), overlay(), runesEqual(), TestFindAllSmartCase() (+3 more)

### Community 31 - "update_test.go"
Cohesion: 0.09
Nodes (21): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchGUIWithoutAsset(), TestFetchReleases(), TestFetchReleasesHTTPError() (+13 more)

### Community 32 - "newTestVetter"
Cohesion: 0.13
Nodes (23): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+15 more)

### Community 33 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (25): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChownFlow(), TestFileCreateAndDeleteFlow() (+17 more)

### Community 34 - "picker"
Cohesion: 0.10
Nodes (19): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, errText(), isFindShortcut() (+11 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (13): checkTrustLine(), trustRows(), File, TrustItem, backend, backendOp, backendState, OpenLedger() (+5 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (165): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+157 more)

### Community 39 - "UI"
Cohesion: 0.08
Nodes (27): nextConfig(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), TestRunWithRefusesConcurrentRun(), uninstallAll(), showChangelog() (+19 more)

### Community 40 - "mkdirs"
Cohesion: 0.12
Nodes (41): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+33 more)

### Community 41 - "CandidateDir"
Cohesion: 0.05
Nodes (60): appendSectionsAndEdit(), collectDiffAdditions(), TestDiffMergePreservesExistingAndParses(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), editConfig() (+52 more)

### Community 42 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.11
Nodes (24): placedWalk, treeJudge, confineBelow(), inUserHome(), hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs() (+16 more)

### Community 44 - "Network"
Cohesion: 0.06
Nodes (26): Target, guardPill(), netGuardPill(), NetworkGuardRepository, newActivity(), newExeResolver(), Files, FileSpec (+18 more)

### Community 45 - "TrustGuard"
Cohesion: 0.05
Nodes (30): argvMatches, lsmHook, tempGrant, trustHook, trustRows, deleteInoKeys(), deleteFsDevices(), droppableFreed() (+22 more)

### Community 46 - "AdmitSelfInHandover"
Cohesion: 0.13
Nodes (23): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+15 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): put(), wait_then_read(), hold_forever(), main()

### Community 48 - "tabButton"
Cohesion: 0.08
Nodes (11): handCheckGroup, handRadioGroup, handSelect, tabBar, tabButton, handCursor(), TestTabBarShowsOnlySelectedPage(), asset() (+3 more)

### Community 49 - "fadeScroll"
Cohesion: 0.18
Nodes (3): fadeScroll, fadeScrollRenderer, fadeScrollOf()

### Community 50 - "NetGuard"
Cohesion: 0.09
Nodes (12): foreignPinnedLink(), PumpRingbuf(), eventTypeKey(), mcNameKey(), statInodeKey(), judgePasses(), parseProcs(), TestJudgePasses() (+4 more)

### Community 51 - "updatePage"
Cohesion: 0.16
Nodes (10): installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), boolIndex(), isPreRelease() (+2 more)

### Community 52 - "Client"
Cohesion: 0.12
Nodes (11): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+3 more)

### Community 53 - "daemon.conf reference"
Cohesion: 0.08
Nodes (26): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[electron_apps]` (+18 more)

### Community 54 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.10
Nodes (44): class, pos, classOf(), column(), dedent(), Edit(), leadingIndent(), lines() (+36 more)

### Community 55 - "liveSession"
Cohesion: 0.12
Nodes (18): checkSecret(), dialLiveSession(), parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), putConfig(), chooseResources(), eventsLabel() (+10 more)

### Community 56 - "Recorder"
Cohesion: 0.14
Nodes (16): drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start(), record() (+8 more)

### Community 57 - "editView"
Cohesion: 0.08
Nodes (16): codeEntry, editView, Entry, handCursors(), handCursorsOn(), showConfirm(), showCustomConfirm(), showDialog() (+8 more)

### Community 58 - "engine"
Cohesion: 0.05
Nodes (24): engine, resInfo, taintOwner, nextLabel(), TestDeliverLabelsCrossResourceProcessGates(), TestSetInspectorsBounded(), guardLSMHooks(), TestGuardLSMHooksIoctlCompatOnlyWhenPresent() (+16 more)

### Community 59 - "serve.go"
Cohesion: 0.05
Nodes (41): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker(), basicAuth() (+33 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "Binary"
Cohesion: 0.15
Nodes (19): lines(), pickBinaries(), pickLibs(), reviewRecording(), beyondEvents(), Classify(), classifyLibs(), finishBinary() (+11 more)

### Community 62 - "Ledger"
Cohesion: 0.09
Nodes (13): candidates(), confirmAll(), describe(), record(), run(), applySchema(), Ledger, Pending (+5 more)

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.14
Nodes (12): BtrfsLayout, fakeTypes, typeSource, ensureBtrfsLayout(), btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout() (+4 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "backend.go"
Cohesion: 0.06
Nodes (72): TestPickEncryptedDirSingleSkipsPicker(), pickDir(), pickEncryptedDir(), offerDaemonStart(), installGUI(), asRoot(), buildBinaryIfNeeded(), checkInstalledMatchesSource() (+64 more)

### Community 68 - ".posAt"
Cohesion: 0.09
Nodes (17): lineStyles, viewportState, fg(), TestDaemonConfTokens(), TestTokenizeKeepsLineCount(), tokenClassOf(), baseStyle(), gutterLabel() (+9 more)

### Community 69 - "runView"
Cohesion: 0.10
Nodes (5): daemonPage, runHost, runView, captureLogs(), orDefault()

### Community 70 - "Vault"
Cohesion: 0.17
Nodes (14): isFileVaultCiphertext(), isRegularFileTarget(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr(), isNotEncryptedErr(), newBoundedKeyFn(), readKey() (+6 more)

### Community 71 - "plan_test.go"
Cohesion: 0.07
Nodes (44): SystemTrusted(), systemTool(), newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget(), TestCheckLinksRefusesUserFiles() (+36 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - "bufio.Reader"
Cohesion: 0.12
Nodes (18): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+10 more)

### Community 75 - "runNetworkGuard"
Cohesion: 0.13
Nodes (18): CheckBPFLSM(), runBPFCheck(), computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard() (+10 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Config"
Cohesion: 0.05
Nodes (57): drain(), newCatalogRefresher(), readEvents(), makeReloadHandler(), noteReloadedSettings(), startCatalogRefresh(), inspectorPaths(), resolveInspectors() (+49 more)

### Community 78 - "op"
Cohesion: 0.17
Nodes (13): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+5 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.15
Nodes (7): dump(), dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 81 - "RunWith"
Cohesion: 0.20
Nodes (12): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+4 more)

### Community 82 - "downloadAndVerify"
Cohesion: 0.13
Nodes (19): installHooks(), releaseBuild(), Run(), staged(), channelOf(), downloadAndVerify(), downloadFile(), downloadReleaseFiles() (+11 more)

### Community 83 - "IntegrationSuite"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "debouncer"
Cohesion: 0.29
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 85 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.20
Nodes (15): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork(), exe_stamp_free() (+7 more)

### Community 87 - "loginServer"
Cohesion: 0.08
Nodes (24): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+16 more)

### Community 88 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.06
Nodes (54): ShortOpts, argvEntry, LaunchRule, LaunchWordForms(), TestLaunchWordForms(), EncodeLaunchRules(), KeywordRefused(), ShortRefused() (+46 more)

### Community 92 - "mutedText"
Cohesion: 0.07
Nodes (46): checkGrid, filesPage, handCheck, recordForm, newBinaryList(), newBinaryRow(), newCheck(), newCheckGroup() (+38 more)

### Community 93 - "prctl_exe_swap.c"
Cohesion: 0.16
Nodes (11): main(), read_full(), serve(), do_connect(), errname(), main(), do_connect(), do_read() (+3 more)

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

### Community 100 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 101 - "os.File"
Cohesion: 0.03
Nodes (83): scriptIdentity(), checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+75 more)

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

### Community 107 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.06
Nodes (26): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), listenForGuardEvents(), tickGuardStats() (+18 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "GenerateConf"
Cohesion: 0.09
Nodes (33): collectFilesystemPrereqs(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles(), TestGeneratedLibraryBlockRoundTrips() (+25 more)

### Community 110 - "journal"
Cohesion: 0.16
Nodes (5): fakeGuard, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 111 - "batchInodeRows"
Cohesion: 0.22
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 112 - "runBackend"
Cohesion: 0.16
Nodes (9): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), anyDaemonRunning(), changePasswordLive() (+1 more)

### Community 113 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 115 - "NetGuardEvent"
Cohesion: 0.18
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 116 - "promptPassword"
Cohesion: 0.24
Nodes (10): applyEdit(), editAgain(), fetchConfig(), runEditConfig(), promptPassword(), promptPasswordWith(), PromptNewPassword(), promptNewPassword() (+2 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "FileEvent"
Cohesion: 0.11
Nodes (7): snapMonitor, FileEvent, MonitorRepository, newFakeMonitorRepo(), fakeSource, fakeMonitorRepo, fakeMonitor

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "runNetworkMonitor"
Cohesion: 0.14
Nodes (9): runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString(), NetworkMonitorRepository, NewNetModel(), NetworkMonitorUseCase, NewNetworkMonitorUseCase() (+1 more)

### Community 127 - "User"
Cohesion: 0.04
Nodes (109): entryWriters(), browserPolicyLabel(), browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies(), askBunTmpdirUsers() (+101 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "policyEditor"
Cohesion: 0.13
Nodes (12): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+4 more)

### Community 130 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 131 - "lockAndDeprovision"
Cohesion: 0.12
Nodes (11): deprovisionKind, migrationTarget, writeTempWithMetadata(), classifyDeprovision(), classifyDeprovisionErr(), classifyMigrationTarget(), isDeprovisionBusy(), isDeprovisionMissing() (+3 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "githubRelease"
Cohesion: 0.20
Nodes (21): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), deploy(), fetchGUI(), filterChannel() (+13 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "time.Time"
Cohesion: 0.08
Nodes (12): LockedError, sweepID, sweepMemo, forwardForm, forwardView, Event, TrustRow, endedBanner() (+4 more)

### Community 142 - "watchSet"
Cohesion: 0.14
Nodes (11): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[inspectors]`, `[secret <name>]` (+3 more)

### Community 143 - "os.FileInfo"
Cohesion: 0.20
Nodes (9): auditEntry(), auditTree(), relOrPath(), TestAuditTree(), entryOf(), FileModeToUnixMode(), TestFileModeToUnixModeRoundTrip(), TestUnixModeToFileMode() (+1 more)

### Community 145 - "os.FileMode"
Cohesion: 0.12
Nodes (20): readAtNoFollow(), upsertUnitAt(), writeAtNoFollow(), invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), createOwned(), EnsureBunTmpDir() (+12 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.18
Nodes (12): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle(), TestMonitorUseCaseStartError() (+4 more)

### Community 147 - "NetEventType"
Cohesion: 0.07
Nodes (17): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+9 more)

### Community 148 - "go_pkg_strings"
Cohesion: 0.05
Nodes (30): atomicWriteAt(), writeAndSync(), closeDumpFile(), Execute(), initLogger(), postRun(), Progress, User (+22 more)

### Community 149 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 152 - "Vault"
Cohesion: 0.21
Nodes (4): Vault, Open(), TestOpenVaultRefusesSymlink(), Unopened()

### Community 154 - "IntegrationSuite"
Cohesion: 0.21
Nodes (6): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "Prereq"
Cohesion: 0.13
Nodes (11): classifySetupError(), classifySupportError(), TestClassifySetupErrorGeneric(), TestClassifySetupErrorNotSetup(), TestClassifySetupErrorNotSupported(), TestClassifySupportErrorEncryptionNotEnabled(), TestClassifySupportErrorEncryptionNotEnabledF2fs(), TestClassifySupportErrorGeneric() (+3 more)

### Community 156 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 158 - "guardModel"
Cohesion: 0.08
Nodes (23): formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), appendCapped(), clipToWidth(), formatResourceBar(), formatType() (+15 more)

### Community 159 - "tempGrantSetup"
Cohesion: 0.27
Nodes (9): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), TestGrantTemporaryAccessStreamsOnlyGrantedExeEvents() (+1 more)

### Community 162 - "SanitizeText"
Cohesion: 0.08
Nodes (18): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), agentSocketEnv(), allowedEnv(), homeEnv(), sectionRoots(), TestAllowedEnvKeepsOnlyRootPlaced() (+10 more)

### Community 163 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 164 - "buildOneGuard"
Cohesion: 0.04
Nodes (71): CheckEBPF(), buildGuards(), buildOneGuard(), catchLifecycleSignals(), eventFilterOptions(), loadDaemonConfig(), newPinGeneration(), prepareDaemonStart() (+63 more)

### Community 165 - "feed.go"
Cohesion: 0.05
Nodes (46): TestForwardFlagSurface(), actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction (+38 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (63): fakeLink, homePage, pageDef, pageID, reel, resizeWatch, shell, sizedDialog (+55 more)

### Community 167 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 168 - "sync.Mutex"
Cohesion: 0.09
Nodes (11): fyneLogFilter, connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), readFrame(), Bus (+3 more)

### Community 169 - "secretJudge"
Cohesion: 0.09
Nodes (11): placedKey(), secretJudge, SecretService, LiveGuardAt(), Caller, Role, Scope, placeableAttributes() (+3 more)

### Community 170 - "recordFlow"
Cohesion: 0.14
Nodes (17): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+9 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 173 - "find_test.go"
Cohesion: 0.21
Nodes (18): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+10 more)

### Community 174 - "maintainerKeeper"
Cohesion: 0.13
Nodes (16): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), grantNewBinaries() (+8 more)

### Community 175 - "eventUnitTest"
Cohesion: 0.27
Nodes (4): BpfEvent, eventUnitTest, Cstr(), DecodeBpfEvent()

### Community 176 - "Resource"
Cohesion: 0.06
Nodes (30): ownerPaths(), libBinaries(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning(), TestMayUpdate_HardLinkWaivedForUserWritableLibBinary() (+22 more)

### Community 178 - ".Refresh"
Cohesion: 0.14
Nodes (3): appTheme, themeColor(), tint()

### Community 182 - "ConfinedEntry"
Cohesion: 0.24
Nodes (21): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+13 more)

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
Cohesion: 0.18
Nodes (11): MountInfo, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), RootPlacedName(), rootOnlyTree(), TestRootPlacedName() (+3 more)

### Community 190 - "navItem"
Cohesion: 0.14
Nodes (3): navItem, navItemRenderer, newNavItem()

### Community 191 - "rcUser"
Cohesion: 0.22
Nodes (18): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), EnsureAddKeysToAgent(), EnsureSSHAgentEnv(), RemoveSSHAgentEnv(), TestEnsureSSHAgentEnvRefusesSymlinkedParent(), TestRemoveSSHAgentEnvRemovesOnlyTheCheckedFile(), rcUser() (+10 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "EventType"
Cohesion: 0.16
Nodes (14): selfEventsFor(), EventType, parseEvents(), TestAddBinaryActionsRefusesBeforeWriting(), specFromForm(), specSummary(), EventTypes(), ParseEventType() (+6 more)

### Community 194 - "SecretStoreNotes"
Cohesion: 0.43
Nodes (6): gitCredentialHelpers(), readOwnedRegular(), SecretStoreNotes(), TestReadOwnedRegular_RefusesSymlinkAndOtherOwner(), TestSecretStoreNotes(), WarnSecretStores()

### Community 195 - "runMonitor"
Cohesion: 0.13
Nodes (18): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), pathWithinDir() (+10 more)

### Community 196 - "RefreshCatalog"
Cohesion: 0.12
Nodes (21): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+13 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 199 - "UnifiedDiff"
Cohesion: 0.12
Nodes (19): checkAndApply(), applyLiveRefresh(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), refreshCatalogConfig(), TestApplyLiveRefreshDeliversReload(), TestSoftenAutomatedRefreshErr(), installConfig() (+11 more)

### Community 200 - "Plan"
Cohesion: 0.20
Nodes (6): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule

### Community 201 - "run"
Cohesion: 0.31
Nodes (9): deployGUI(), InstalledGUIVersion(), InstalledVersion(), readInstalledVersion(), run(), runUpdate(), syncGUI(), TestReadInstalledVersion() (+1 more)

### Community 202 - "vaultfs_test.go"
Cohesion: 0.18
Nodes (15): IsBinaryContent(), IsOctalMode(), ParseMode(), inodeOf(), mustRead(), mustWrite(), openRootT(), TestIsBinaryContent() (+7 more)

### Community 203 - ".apply"
Cohesion: 0.11
Nodes (14): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), TestPlanAdmitsOnlyWhatWasRecorded(), TestPlanExtendsAnExistingSection(), testRecording() (+6 more)

### Community 204 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 205 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - ".judgeProcess"
Cohesion: 0.18
Nodes (10): reasonText(), codeVouched(), isTraced(), loaderEnv(), roFor(), TestCodeVouched(), TestLoaderEnv(), TestReasonText() (+2 more)

### Community 210 - "find"
Cohesion: 0.24
Nodes (15): deletePostBackups(), listBackups(), restoreBackups(), offerBackupCleanup(), Commands that stop working, Delete(), Find(), find() (+7 more)

### Community 211 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.13
Nodes (15): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+7 more)

### Community 213 - "fadescroll_test.go"
Cohesion: 0.32
Nodes (10): newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide(), TestFadeBarDragMovesContent(), TestFadeBarTapPages(), TestFadeScrollBarsHiddenWhenContentFits(), TestFadeScrollBothDirections(), TestFadeScrollClampsOffset() (+2 more)

### Community 214 - "github.com/spf13/cobra.Command"
Cohesion: 0.09
Nodes (34): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+26 more)

### Community 218 - "runOfflineEdit"
Cohesion: 0.18
Nodes (11): runOfflineEdit(), askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), VerifyEncryptedKeys(), ScanEncryptedCatalogDirs() (+3 more)

### Community 219 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 220 - "releaseAssets"
Cohesion: 0.21
Nodes (12): archAssets(), assetsFor(), checkUpdatePreconditions(), guiAssetsFor(), sanityCheckBinary(), TestAssetsFor(), TestGUIAssetsFor(), TestResolveAssetsPicksArch() (+4 more)

### Community 222 - "New"
Cohesion: 0.16
Nodes (18): harnessSuite, TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestUnlockFileInPlaceWrongKeyFails(), TestUnlockLockFileInPlacePreservesInode(), TestUnlockLockFileInPlaceRoundTrip(), TestVerifyKeyForFile() (+10 more)

### Community 223 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "linkView"
Cohesion: 0.36
Nodes (4): linkTarget(), entryKind, libPlan, linkView

### Community 227 - "dialog_test.go"
Cohesion: 0.41
Nodes (11): openPicker(), pickerTree(), shownNames(), TestPickerArrowHighlightsFolderEnterOpensIt(), TestPickerCtrlFFocusesSearch(), TestPickerFolderModeChoosesShownFolder(), TestPickerSearchFiltersFolder(), TestPickerSubfolderSearchPicksFile() (+3 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 229 - "runGenKey"
Cohesion: 0.20
Nodes (11): confirmMasterKeyOverwrite(), runGenKey(), runOneShotMode(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen() (+3 more)

### Community 231 - "GuardEvent"
Cohesion: 0.06
Nodes (26): DrainUntilSignal(), displayEntries(), holdHeadless(), HeadlessLine(), resolveGuardConfig(), runGuard(), runGuardHeadless(), runGuardTUI() (+18 more)

### Community 232 - "io/fs.FileInfo"
Cohesion: 0.31
Nodes (10): copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt(), copyTreeRoot(), fchownFromInfo(), futimesFromInfo(), readDirNames() (+2 more)

### Community 233 - "wire.go"
Cohesion: 0.19
Nodes (14): dictFrame(), TestDuplicateDictKeyRefused(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header(), sameDict() (+6 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 237 - "openLedger"
Cohesion: 0.25
Nodes (11): ConfirmGiven(), ConfirmPending(), Inspect(), stillHolds(), openLedger(), TestConfirmGivenNeedsTheReviewedContent(), TestConfirmPendingNeverOpensALineTheLedgerDoesNotRefuse(), TestConfirmPendingOnlyWhatWasRefusedAndIsStillThere() (+3 more)

### Community 238 - "RefreshSection"
Cohesion: 0.05
Nodes (55): LibraryBlock, NarrowSection, RefreshOptions, IsScript(), TestIsScript(), nestedSpecs(), TestCatalogNarrowedNameWhitelistedBinaries(), AppendSectionWhitelist() (+47 more)

### Community 239 - "watchPattern"
Cohesion: 0.31
Nodes (9): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors() (+1 more)

### Community 242 - "User"
Cohesion: 0.19
Nodes (23): rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), applyRC(), bunTargets(), EnsureBunLauncherEnv(), ensureRCBlock(), HasBunLauncherEnv() (+15 more)

### Community 243 - "controlManager"
Cohesion: 0.29
Nodes (3): newControlManager(), startControlManager(), controlManager

### Community 244 - "mustSubkey"
Cohesion: 0.31
Nodes (9): newFileVaultAEAD(), openFileVault(), sealFileVault(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated(), TestIsFileVaultRecordShape(), TestOpenFileVaultRejectsTampering(), TestSealFileVaultNoncesNeverRepeat() (+1 more)

### Community 247 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.20
Nodes (3): mountinfoUnitTest, unescapeMountinfo(), editorHarness

### Community 248 - "refuseOutsideHardlinks"
Cohesion: 0.24
Nodes (8): lstatOf(), outsideHardlinks(), refuseOutsideHardlinks(), TestRefuseOutsideHardlinks_FileRoot(), TestRefuseOutsideHardlinks_InTreeLinksAccepted(), TestRefuseOutsideHardlinks_MissingRootFails(), TestRefuseOutsideHardlinks_OutsideLinkRefused(), writeFile()

### Community 249 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 251 - "fakeVault"
Cohesion: 0.42
Nodes (3): TestDaemonUseCaseReloadRefusedDuringShutdown(), TestDaemonUseCaseStopBlocksUntilAllLocked(), fakeVault

### Community 252 - "mayUpdate"
Cohesion: 0.22
Nodes (9): hardLinked(), mayUpdate(), TestIsGeneralTool(), TestIsGeneralToolJudgesTheInode(), namedGeneralTool(), ResolvesToGeneralTool(), TestCatalogWhitelistsNoGeneralTool(), TestFileTransferToolsAreGeneral() (+1 more)

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 255 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 256 - "absPath"
Cohesion: 0.05
Nodes (13): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite, launchCase (+5 more)

### Community 257 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 258 - "auditAfterEdit"
Cohesion: 0.29
Nodes (7): auditAfterEdit(), coveredByWatch(), TestWithin(), within(), readPutContent(), runPut(), ShowNotice()

### Community 259 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 260 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 261 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 262 - "unlockUnderGuard"
Cohesion: 0.50
Nodes (5): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), SectionScan

### Community 263 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 264 - "parseReservedPorts"
Cohesion: 0.50
Nodes (3): parseReservedPorts(), readReservedPorts(), TestParseReservedPorts()

### Community 265 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 266 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 267 - "watchGroup"
Cohesion: 0.06
Nodes (63): SecretScope, watchGroup, applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine(), applyDirective() (+55 more)

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 703 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **48 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.051) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `logGrid` be split into smaller, more focused modules?**
  _Cohesion score 0.09116809116809117 - nodes in this community are weakly interconnected._
- **Why does `backend` connect `Message` to `backend.go`, `time.Duration`, `Vault`, `backend_test.go`, `sync.Mutex`, `recordFlow`, `TestCleanRel`, `runBackend`, `Resource`, `Client`, `liveSession`, `Vault`?**
  _High betweenness centrality (0.019) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._
- **Why does `shQuote()` connect `IntegrationSuite` to `daemon/daemon.go`, `absPath`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.runEditorHarness`, `IntegrationSuite`, `IntegrationSuite`?**
  _High betweenness centrality (0.019) - this node is a cross-community bridge._
- **Should `daemonconfig_test.go` be split into smaller, more focused modules?**
  _Cohesion score 0.05554386703134862 - nodes in this community are weakly interconnected._