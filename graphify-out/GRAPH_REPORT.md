# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 614 files · ~1,886,827 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8029 nodes · 38419 edges · 252 communities (205 shown, 47 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3360 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `0c237373`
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
- safeio.go
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth.go
- rootHandle
- render.go
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- tabs.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- journal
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
- RunWith
- runView
- monitorUnitTest
- cursor.go
- os.File
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- Config
- fadeScroll
- NetGuard
- Vault
- Client
- LibraryClosure
- Open
- Network
- github.com/charmbracelet/bubbles/textarea.Model
- runNetworkMonitor
- GuardInodeKey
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
- vaultfs.go
- Vault
- binaryList
- backend_test.go
- string
- TrustGuard
- codeedit.go
- codecheck/main.go
- disableCompetingAgents
- maintainer/apply.go
- wait
- .filterEvent
- migrate_test.go
- watchGroup
- daemon_multicall_test.go
- update/update.go
- DeployInstalledBinary
- exe_supersede.h
- loginServer
- time.Time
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
- Pulse
- ConfinedEntry
- User
- Well-known bypass classes
- net_tester/main.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- .populateWatchInodes
- Build & sign release assets (reusable workflow)
- buildTrustedSet
- TestMonitorUseCaseLifecycle
- runOfflineEdit
- Monitor
- BrowserPolicy
- IntegrationSuite
- time.Duration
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
- sync.Mutex
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- UI
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- Limitations
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- GenerateConf
- network-monitor mode
- uninstall subcommand
- classify
- Recorder
- github.com/stretchr/testify/suite.Suite
- Binary
- NetGuardEvent
- Gate
- bufio.Reader
- update_test.go
- fileedit_symlink_test.go
- fakeStore
- FindDaemonProcesses
- IntegrationSuite
- IntegrationSuite
- headless/headless.go
- rcTarget
- configedit_test.go
- golang.org/x/sys/unix.Stat_t
- Prereq
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- runGenKey
- selection.go
- RunCmd
- shell
- SampleContent
- wire.go
- certifyInstall
- EventType
- Installation
- releaseAssets
- githubRelease
- newTestTarget
- revertSystemFiles
- LockdownStatus
- plan_test.go
- run.go
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- hashCache
- SanitizeText
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- downloadAndVerify
- maintainer/plan.go
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- sources
- RawTarget
- sshConfigScan
- recordFlow
- IntegrationSuite
- IntegrationSuite
- monitor
- auditGroupCoverage
- IntegrationSuite
- WriteLockdownStatus
- ReadInstallCert
- parseGuardEvent
- WithSuspectsFrom
- maintainerKeeper
- sources_test.go
- IntegrationSuite
- process_vm_readv.c
- FindHolders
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
- RefreshSection
- fileID
- IntegrationSuite
- main_test.go
- inode_dev.h
- MulticallError
- reloadOnce
- network monitor: see what a program talks to
- monitor: see what touches a path
- .Layout
- .eventTypeAllowed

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

## Communities (252 total, 47 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 1 - "CandidateDir"
Cohesion: 0.03
Nodes (71): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource() (+63 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (50): DrainUntilSignal(), CheckEBPF(), buildOneGuard(), eventFilterOptions(), systemPatterns(), systemRule(), withResourceKind(), TestEventFilterOptions() (+42 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "safeio.go"
Cohesion: 0.20
Nodes (13): invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned(), AtomicWriteAt(), CreateExclNoFollow(), descend() (+5 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (22): addErrKind, ReplacementCheck, TestWithChmodDropWriteNeedsReadOnly(), classifyAddErr(), guardModeKey(), modeString(), addRecorder(), copySelf() (+14 more)

### Community 9 - "feed.go"
Cohesion: 0.07
Nodes (37): actionBar, cell, column, dataTable, eventFeed, feedAction, feedSpec, networkPage (+29 more)

### Community 10 - "Guard"
Cohesion: 0.05
Nodes (34): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), binaryVerifyState, deferredBinary, exeRow, keptEntries (+26 more)

### Community 12 - "auth.go"
Cohesion: 0.12
Nodes (42): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+34 more)

### Community 13 - "rootHandle"
Cohesion: 0.09
Nodes (26): fdStat, rootHandle, rootSlot, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot() (+18 more)

### Community 14 - "render.go"
Cohesion: 0.14
Nodes (14): lineStyles, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces() (+6 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.11
Nodes (34): UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+26 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (21): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panelRenderer (+13 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.09
Nodes (68): NewDaemonUseCase(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged() (+60 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (22): ownerPaths(), fakeDaemon, Resource, narrowInLockedVault(), narrowParent(), NestedLabel(), GeneralToolsOf(), guardedMatch() (+14 more)

### Community 23 - "controlServer"
Cohesion: 0.14
Nodes (10): authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor, controlServer (+2 more)

### Community 24 - "journal"
Cohesion: 0.14
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (26): backendLink, configView, forwardForm, forwardView, handCheck, protectedPage, recordForm, recordReview (+18 more)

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

### Community 31 - "editView"
Cohesion: 0.12
Nodes (8): codeEntry, editView, Entry, selectable(), fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 32 - "pinstate_test.go"
Cohesion: 0.10
Nodes (31): configureDaemonLogging(), loadDaemonConfig(), noteReloadedSettings(), resolveConfigPath(), runLockdown(), ensurePinStateFilePlaceholder(), ensurePlaceholder(), pinOwnerLikelyAlive() (+23 more)

### Community 33 - "FileTarget"
Cohesion: 0.13
Nodes (11): guardPill(), Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps() (+3 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (30): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+22 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.08
Nodes (16): checkSecret(), checkTrustLine(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem, backend (+8 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (180): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestAwaitStartupOrSignalAbortsAndLocksDown(), TestAwaitStartupOrSignalAbortWithFailedStartup() (+172 more)

### Community 39 - "GuardEvent"
Cohesion: 0.04
Nodes (25): holdHeadless(), HeadlessLine(), snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary(), GuardEvent (+17 more)

### Community 40 - "mkdirs"
Cohesion: 0.10
Nodes (47): fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched(), newWatchPattern(), newFakeInotify() (+39 more)

### Community 41 - "RunWith"
Cohesion: 0.06
Nodes (45): releaseBuild(), Run(), needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), deletePostBackups() (+37 more)

### Community 42 - "runView"
Cohesion: 0.05
Nodes (16): daemonPage, logGrid, logLine, runHost, runView, stageItem, stageState, journalLine() (+8 more)

### Community 44 - "cursor.go"
Cohesion: 0.08
Nodes (23): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+15 more)

### Community 45 - "os.File"
Cohesion: 0.03
Nodes (95): multicallAdmissible(), scriptIdentity(), setConfinedHomes(), placedKey(), heldRole, VettedInode, BinaryStat, verifiedBinary() (+87 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (44): recordTickCmd(), recordModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts() (+36 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "Config"
Cohesion: 0.03
Nodes (141): agentSocketEnv(), agentSocketPaths(), allowedEnv(), homeEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), TestAllowedEnvKeepsOnlyRootPlaced(), TestHomeEnvAllowsEachUsersOwnDirs() (+133 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (31): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+23 more)

### Community 50 - "NetGuard"
Cohesion: 0.06
Nodes (25): lsmHook, foreignPinnedLink(), PumpRingbuf(), reasonText(), eventTypeKey(), mcNameKey(), statInodeKey(), codeVouched() (+17 more)

### Community 51 - "Vault"
Cohesion: 0.19
Nodes (6): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), Vault, Open()

### Community 52 - "Client"
Cohesion: 0.10
Nodes (13): Client, childEnv(), launch(), Start(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines(), Reader (+5 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.09
Nodes (22): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths(), LibraryClosure() (+14 more)

### Community 54 - "Open"
Cohesion: 0.15
Nodes (21): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+13 more)

### Community 55 - "Network"
Cohesion: 0.10
Nodes (9): netGuardPill(), NetworkGuardRepository, NetworkMonitorRepository, clonePolicy(), NetEngines, NetExtra, NetPolicy, Network (+1 more)

### Community 56 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.12
Nodes (22): findButton, span, diffModel, column(), findAll(), Finder, lowerRunes(), NewFinder() (+14 more)

### Community 57 - "runNetworkMonitor"
Cohesion: 0.13
Nodes (11): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString() (+3 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (72): engine, inodeBatchFn, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank() (+64 more)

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
Nodes (31): trustRows(), candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args` (+23 more)

### Community 63 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.17
Nodes (9): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), btrfsTypes(), TestBtrfsLayoutFromNestedMembers() (+1 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "changelog.go"
Cohesion: 0.10
Nodes (30): newChangelogModel(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestNewChangelogModelViewContainsTitleAndNotes(), New(), SetText(), TestBackspaceAndDeleteRemoveAnIndentStep() (+22 more)

### Community 68 - "NetEventType"
Cohesion: 0.07
Nodes (18): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), newNetEventChecks(), BinariesSummary(), TestBinariesSummary() (+10 more)

### Community 69 - "vaultfs.go"
Cohesion: 0.12
Nodes (25): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), inodeOf(), mustRead() (+17 more)

### Community 70 - "Vault"
Cohesion: 0.06
Nodes (37): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), encryptDirectories(), askDecrypt(), cleanOrphanedMetadata(), decryptDirectories(), decryptStep() (+29 more)

### Community 71 - "binaryList"
Cohesion: 0.09
Nodes (13): binaryList, netGuardTab, policyEditor, policyHooks, policyTab, newBinaryList(), newPolicyTab(), verbFor() (+5 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.04
Nodes (29): argvMatches, tempGrant, tempMaskOp, tempRow, trustHook, trustRows, Multicall, MulticallKind (+21 more)

### Community 75 - "codeedit.go"
Cohesion: 0.12
Nodes (21): class, pos, classOf(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+13 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "disableCompetingAgents"
Cohesion: 0.15
Nodes (17): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), readAtNoFollow(), upsertUnitAt(), writeAtNoFollow() (+9 more)

### Community 78 - "maintainer/apply.go"
Cohesion: 0.13
Nodes (15): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+7 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "migrate_test.go"
Cohesion: 0.05
Nodes (44): offerLeftoverCleanup(), migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), RemoveLeftover(), stampCopyMetadata(), stripImmutableFlags() (+36 more)

### Community 82 - "watchGroup"
Cohesion: 0.05
Nodes (78): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+70 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "update/update.go"
Cohesion: 0.19
Nodes (19): applyUpdate(), channelOf(), confirmUnit(), deploy(), deployGUI(), fetchGUI(), findUpdate(), hasAsset() (+11 more)

### Community 85 - "DeployInstalledBinary"
Cohesion: 0.18
Nodes (16): installGUI(), installBinaryOnly(), WriteLoginDropIn(), installFile(), DaemonUnitInstalled(), DeployGUIBinary(), DeployInstalledBinary(), DeployInstalledBinaryNoRestart() (+8 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.07
Nodes (26): markReadyWithLogin(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir(), plantSentinel() (+18 more)

### Community 88 - "time.Time"
Cohesion: 0.16
Nodes (9): LockedError, sweepID, sweepMemo, Progress, guardRow(), Seen, dirEntry, exeCached (+1 more)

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
Cohesion: 0.05
Nodes (56): actionGate, binSource, checkGrid, counterStrip, filesPage, handButton, homePage, installAction (+48 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "SelectOrphans"
Cohesion: 0.24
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

### Community 99 - "Pulse"
Cohesion: 0.28
Nodes (7): New(), recv(), TestSubDeliversMissedTickLate(), TestSubFiresEveryPeriod(), TestSubscribeDoesNotFireImmediately(), Pulse, Sub

### Community 100 - "ConfinedEntry"
Cohesion: 0.10
Nodes (31): markReady(), notifySystemdReady(), HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared(), hashPathShared() (+23 more)

### Community 101 - "User"
Cohesion: 0.29
Nodes (14): setupBunTmpdir(), BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), applyRC(), bunTargets(), EnsureBunLauncherEnv(), EnsureBunTmpDir(), HasBunLauncherEnv() (+6 more)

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

### Community 109 - "buildTrustedSet"
Cohesion: 0.07
Nodes (30): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), TestPinAnchored(), inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet() (+22 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.15
Nodes (15): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), NewNetworkMonitorUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle() (+7 more)

### Community 111 - "runOfflineEdit"
Cohesion: 0.13
Nodes (15): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), TestPickEncryptedDirSingleSkipsPicker(), chooseResource() (+7 more)

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.24
Nodes (13): browserPolicyLabel(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies() (+5 more)

### Community 115 - "time.Duration"
Cohesion: 0.14
Nodes (11): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer, procStats, statsSample, duration(), cpuTime() (+3 more)

### Community 116 - "filevault.go"
Cohesion: 0.09
Nodes (48): ensureRecoverySidecar(), classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), newFileVaultAEAD() (+40 more)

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
Cohesion: 0.20
Nodes (14): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+6 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "sync.Mutex"
Cohesion: 0.18
Nodes (7): fyneLogFilter, newActivity(), TestRingKeepsNewest(), Counts, newRing(), activity, ring

### Community 127 - "planUpdaters"
Cohesion: 0.13
Nodes (19): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+11 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.06
Nodes (46): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+38 more)

### Community 130 - "UI"
Cohesion: 0.06
Nodes (29): nextConfig(), showChangelog(), InstallMode, InstallRequest, installUI, multiAnswer, Options, UninstallHooks (+21 more)

### Community 131 - "liveSession"
Cohesion: 0.08
Nodes (29): auditAfterEdit(), auditFindings(), dialLiveSession(), parseErr(), TestLiveSessionConfigAndPut(), applyEdit(), editAgain(), fetchConfig() (+21 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "GenerateConf"
Cohesion: 0.07
Nodes (40): TestDiffMergePreservesExistingAndParses(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles(), TestGeneratedLibraryBlockRoundTrips() (+32 more)

### Community 142 - "classify"
Cohesion: 0.19
Nodes (14): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+6 more)

### Community 143 - "Recorder"
Cohesion: 0.13
Nodes (19): Target, newBinary(), drain(), Recorder, Target, monitorTargets(), newRecorder(), opNames() (+11 more)

### Community 144 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.20
Nodes (3): mountinfoUnitTest, unescapeMountinfo(), editorHarness

### Community 145 - "Binary"
Cohesion: 0.10
Nodes (22): lines(), pickBinaries(), pickLibs(), reviewRecording(), beyondEvents(), Classify(), finishBinary(), Binary (+14 more)

### Community 146 - "NetGuardEvent"
Cohesion: 0.08
Nodes (24): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), snapNetGuard (+16 more)

### Community 147 - "Gate"
Cohesion: 0.12
Nodes (9): userGate, connectionGone(), Caller, Gate, Role, Listen(), TestConnectionGoneOnlyFromTheBus(), Bus (+1 more)

### Community 148 - "bufio.Reader"
Cohesion: 0.18
Nodes (13): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+5 more)

### Community 149 - "update_test.go"
Cohesion: 0.08
Nodes (24): confirmUpdate(), isTerminal(), newerThanInstalled(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestConfirmUpdateRoutesToActiveUI() (+16 more)

### Community 150 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 152 - "FindDaemonProcesses"
Cohesion: 0.19
Nodes (13): markInstallComplete(), daemonState, readDaemonState(), FindDaemonProcesses(), isDaemonCmdline(), TestFindDaemonProcessesEmpty(), TestIsDaemonCmdline(), WriteInstallCert() (+5 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "headless/headless.go"
Cohesion: 0.23
Nodes (10): stagedBinary, hashFile(), hashReader(), stageRelease(), Check(), CheckGUI(), inspect(), buildTiny() (+2 more)

### Community 156 - "rcTarget"
Cohesion: 0.33
Nodes (11): rcTarget, appendRCBlock(), ensureLastRCBlock(), ensureRCBlock(), lastRCText(), openOwnedRegular(), removeCheckedFile(), removeRCBlock() (+3 more)

### Community 157 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.09
Nodes (28): placedWalk, treeJudge, FirstOnBtrfs(), OnBtrfs(), SuperblockDev(), TestSuperblockDevMatchesStatOffBtrfs(), confineBelow(), inUserHome() (+20 more)

### Community 159 - "Prereq"
Cohesion: 0.29
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 162 - "procstats.go"
Cohesion: 0.30
Nodes (9): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+1 more)

### Community 163 - "runGenKey"
Cohesion: 0.22
Nodes (10): confirmMasterKeyOverwrite(), runGenKey(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 164 - "selection.go"
Cohesion: 0.14
Nodes (13): clipboardText(), osc52Copy(), setClipboard(), cellOf(), repeat(), selKey(), TestOSC52Wrapping(), TestSelectionEditing() (+5 more)

### Community 165 - "RunCmd"
Cohesion: 0.20
Nodes (10): buildBinaryIfNeeded(), preflightDeployedBinary(), mustCwd(), LegacyCatalogRefreshFiles(), removeLegacy(), RemoveLegacyCatalogRefresh(), RunCmd(), TestLegacyCatalogRefreshFilesCoverEveryTrigger() (+2 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (65): anyDaemonRunning(), fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog (+57 more)

### Community 167 - "SampleContent"
Cohesion: 0.09
Nodes (27): TestDaemonUnitWithMetadataOutput(), installFileAs(), installUnit(), upsertFile(), isInstallerSSHAgentUnit(), TestIsInstallerSSHAgentUnit(), TestDaemonUnitCmdPrintsBundledUnit(), SampleContent() (+19 more)

### Community 168 - "wire.go"
Cohesion: 0.10
Nodes (21): dictFrame(), TestClientAuth(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), TestSASL(), clientAuth(), decodeFrame() (+13 more)

### Community 169 - "certifyInstall"
Cohesion: 0.25
Nodes (9): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled() (+1 more)

### Community 170 - "EventType"
Cohesion: 0.07
Nodes (19): snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), planTempBlock() (+11 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "releaseAssets"
Cohesion: 0.21
Nodes (13): archAssets(), assetsFor(), checkUpdatePreconditions(), guiAssetsFor(), resolveAssets(), sanityCheckBinary(), TestAssetsFor(), TestGUIAssetsFor() (+5 more)

### Community 173 - "githubRelease"
Cohesion: 0.19
Nodes (19): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), rel(), tags(), TestChangelogText(), TestCumulativeChangelog() (+11 more)

### Community 174 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 175 - "revertSystemFiles"
Cohesion: 0.28
Nodes (9): removeSessionHooks(), revertSystemFiles(), RemoveLoginDropIn(), removeFile(), SyncSecretServiceFiles(), RemoveBinSymlink(), RemoveBinSymlinkAt(), RemoveGUIBinary() (+1 more)

### Community 176 - "LockdownStatus"
Cohesion: 0.25
Nodes (8): LockdownStatus, lockdownNotice(), TestLockdownNoticeSelf(), TestWaitDaemonStopped(), TestWaitDaemonStoppedFailed(), waitDaemonStopped(), BlockedVault, Holder

### Community 177 - "plan_test.go"
Cohesion: 0.40
Nodes (12): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir() (+4 more)

### Community 178 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 182 - "linkView"
Cohesion: 0.31
Nodes (5): linkTarget(), newLinkView(), TestCheckLinksJudgesEachTarget(), entryKind, linkView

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

### Community 190 - "hashCache"
Cohesion: 0.19
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 191 - "SanitizeText"
Cohesion: 0.07
Nodes (21): newBinaryVetter(), openBinaryVetter(), resolveInspectors(), TestResolveInspectorsKeepsOnlyAdmitted(), formatElapsed(), orNone(), printBinary(), printRecording() (+13 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.13
Nodes (13): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), swapFile(), addSystemBinary(), catalogPatterns(), catalogWatchPlan() (+5 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.08
Nodes (23): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `[inspectors]`, Installer placeholder (+15 more)

### Community 195 - "downloadAndVerify"
Cohesion: 0.15
Nodes (18): installHooks(), staged(), downloadAndVerify(), downloadFile(), downloadReleaseFiles(), FetchLatest(), fetchPair(), fetchRelease() (+10 more)

### Community 196 - "maintainer/plan.go"
Cohesion: 0.29
Nodes (9): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), libPlan, op, opKind (+1 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "sources"
Cohesion: 0.24
Nodes (4): lstatOf(), outsideHardlinks(), libDirDev(), sources

### Community 201 - "RawTarget"
Cohesion: 0.27
Nodes (10): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+2 more)

### Community 202 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 203 - "recordFlow"
Cohesion: 0.08
Nodes (22): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+14 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 207 - "auditGroupCoverage"
Cohesion: 0.22
Nodes (11): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+3 more)

### Community 209 - "WriteLockdownStatus"
Cohesion: 0.36
Nodes (6): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, ReadLockdownStatus(), TestLockdownStatusRoundTrip(), WriteLockdownStatus()

### Community 210 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 211 - "parseGuardEvent"
Cohesion: 0.11
Nodes (17): bpfGuardEvent, BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity() (+9 more)

### Community 212 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 213 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 214 - "sources_test.go"
Cohesion: 0.16
Nodes (12): rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), archiveMembers(), decompressed(), newSources(), tarMembers() (+4 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "FindHolders"
Cohesion: 0.40
Nodes (6): FindHolders(), holds(), mapsHold(), fakeProc(), TestFindHolders(), within()

### Community 218 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 220 - "Parse"
Cohesion: 0.05
Nodes (58): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+50 more)

### Community 221 - "rcUser"
Cohesion: 0.20
Nodes (24): TestRemoveSSHAgentShellEnvKeepsSSHConfig(), EnsureAddKeysToAgent(), EnsureSSHAgentEnv(), rcBlock(), rcTargets(), RemoveSSHAgentEnv(), SSHAgentEnvCurrent(), sshConfigTarget() (+16 more)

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
Cohesion: 0.09
Nodes (22): tempJournalRow, Progress, User, invalidPassword, recordTick, linkedFile, argvMatch, launchRule (+14 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 231 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "RefreshSection"
Cohesion: 0.04
Nodes (72): LibraryBlock, NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, IsScript(), TestIsScript() (+64 more)

### Community 241 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 242 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 245 - "reloadOnce"
Cohesion: 0.04
Nodes (66): CheckBPFLSM(), newControlManager(), startControlManager(), backingDeviceUnion(), buildGuards(), catchLifecycleSignals(), makeReloadHandler(), newPinGeneration() (+58 more)

### Community 246 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 250 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 725 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **47 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `main_test.go`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.043922369765066395 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`, `app-listener documentation`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `CandidateDir` be split into smaller, more focused modules?**
  _Cohesion score 0.03426640926640927 - nodes in this community are weakly interconnected._
- **Why does `guardUnitTest` connect `guardUnitTest` to `go_pkg_strings`, `GuardEvent`, `EventType`, `Guard`, `TrustGuard`, `github.com/stretchr/testify/suite.Suite`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._