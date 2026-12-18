# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 614 files · ~1,887,599 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8041 nodes · 38358 edges · 274 communities (220 shown, 54 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3362 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `d8886f69`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- ListUsers
- IntegrationSuite
- buildOneGuard
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- .objs
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth_test.go
- GenerateConf
- render.go
- time.Time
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
- Backup
- runView
- monitorUnitTest
- cursor.go
- os.File
- guardModel
- stdio
- listFacultatives
- fadeScroll
- NetGuard
- batchInodeRows
- Client
- .FilterExistingWhitelist
- TempBinary
- Network
- github.com/charmbracelet/bubbles/textarea.Model
- ParseEventsFlag
- GuardInodeKey
- serve.go
- pathCache
- session
- Ledger
- IntegrationSuite
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- trustManager
- NetworkMonitorRepository
- vaultfs.go
- Vault
- policyEditor
- backend_test.go
- string
- TrustGuard
- codeedit.go
- codecheck/main.go
- Open
- op
- wait
- .filterEvent
- copyXattrs
- Config
- daemon_multicall_test.go
- update/update.go
- applyDiffAdditions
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
- RunWith
- Well-known bypass classes
- net_tester/main.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- mountTable
- Build & sign release assets (reusable workflow)
- User
- TestMonitorUseCaseLifecycle
- promptBody
- Monitor
- BrowserPolicy
- IntegrationSuite
- runDaemonUndumpable
- UnifiedDiff
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- io/fs.FileInfo
- inet_connect.c
- install.sh
- sources_test.go
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- UI
- runOfflineEdit
- trace-app-libs.sh
- IntegrationSuite
- Limitations
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- serveWebSocket
- network-monitor mode
- uninstall subcommand
- classify
- Recorder
- ValidateTargets
- runNetworkGuard
- Gate
- bufio.Reader
- update_test.go
- fileedit_symlink_test.go
- fakeStore
- installPage
- IntegrationSuite
- IntegrationSuite
- headless/headless.go
- sync.Mutex
- expandPlaceholders
- KernelDev
- .populateWatchInodes
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- runGenKey
- selection.go
- PlanDaemonUnitUpdate
- shell
- os.FileMode
- wire.go
- daemon: permanent protection with encryption at rest
- EventType
- Installation
- configedit_test.go
- changelog.go
- newTestTarget
- recordFlow
- LockdownStatus
- plan_test.go
- run.go
- shQuote
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- NetEventType
- maintainerKeeper
- SanitizeText
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- AdmitSelfInHandover
- maintainer/plan.go
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- sources
- RawTarget
- filevault_test.go
- .apply
- fakeDaemon
- IntegrationSuite
- monitor
- liveSession
- IntegrationSuite
- hashFileShared
- ReadInstallCert
- BusClient
- sshConfigScan
- TestDuplicateDictKeyRefused
- .refreshOnce
- IntegrationSuite
- process_vm_readv.c
- controlManager
- Development
- downloadFile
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
- NewEventFanout
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- RefreshSection
- ParseServeFlags
- IntegrationSuite
- main_test.go
- inode_dev.h
- MulticallError
- run
- reloadOnce
- network monitor: see what a program talks to
- NetGuardEvent
- serverAuth
- monitor: see what touches a path
- inodeChain
- changelog_test.go
- layout.go
- .handle
- WithBottomBar
- AddServeFlags
- browserPolicy
- .eventTypeAllowed
- uninstallAll
- .exeKeys
- Vault
- tempGrantSetup
- parseReservedPorts
- bpfLsmListed
- TestCleanRel
- placeableAttributes
- fileID

## God Nodes (most connected - your core abstractions)
1. `Config` - 165 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 109 edges
6. `shell` - 96 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 71 edges

## Surprising Connections (you probably didn't know these)
- `Modes` --references--> `monitor()`  [INFERRED]
  docs/README.md → integrationtests/secret_probe/main.go
- `Editor keys` --references--> `Delete()`  [INFERRED]
  docs/edit-protected.md → internal/backups/backups.go
- `Workspaces` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (274 total, 54 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.05
Nodes (10): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, launchCase (+2 more)

### Community 1 - "ListUsers"
Cohesion: 0.06
Nodes (47): systemPatterns(), systemRule(), appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), cleanOrphanedFscrypt() (+39 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (7): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (44): DrainUntilSignal(), multicallAdmissible(), buildOneGuard(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), newSelfGuards(), selfProtectSpecs() (+36 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.05
Nodes (108): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+100 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - ".objs"
Cohesion: 0.08
Nodes (11): exeRow, supersededBinary, tempGrant, tempMaskOp, tempRow, confineConnect(), TestUnixRoleByName(), unixRole() (+3 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.06
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+14 more)

### Community 9 - "feed.go"
Cohesion: 0.05
Nodes (46): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+38 more)

### Community 10 - "Guard"
Cohesion: 0.04
Nodes (34): backingDeviceUnion(), lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), deferredBinary, keptEntries, rootHandle (+26 more)

### Community 12 - "auth_test.go"
Cohesion: 0.11
Nodes (44): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+36 more)

### Community 13 - "GenerateConf"
Cohesion: 0.07
Nodes (44): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH() (+36 more)

### Community 14 - "render.go"
Cohesion: 0.15
Nodes (13): lineStyles, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces() (+5 more)

### Community 15 - "time.Time"
Cohesion: 0.07
Nodes (40): LockedError, UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless() (+32 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (26): appTheme, binaryRow, clickPanel, homePage, iconTile, iconTileRenderer, navItem, navItemRenderer (+18 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (12): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, dirEntry (+4 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.16
Nodes (53): NewDaemonUseCase(), newFakeVault(), resource(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+45 more)

### Community 22 - "Resource"
Cohesion: 0.05
Nodes (21): ownerPaths(), buildGuards(), ensureRecoverySidecar(), Resource, narrowInLockedVault(), NestedLabel(), guardedMatch(), overlaps() (+13 more)

### Community 23 - "controlServer"
Cohesion: 0.16
Nodes (9): authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), controlServer, editControlSession (+1 more)

### Community 24 - "journal"
Cohesion: 0.14
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (26): backendLink, checkGrid, configView, forwardForm, forwardView, protectedPage, recordForm, recordView (+18 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.06
Nodes (45): invokingIDs(), readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), detectWM(), CopyToClipboard() (+37 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, Entry, fileSize(), joinRel(), newCodeEntry(), newEditView(), relOf()

### Community 32 - "pinstate_test.go"
Cohesion: 0.13
Nodes (24): configureDaemonLogging(), loadDaemonConfig(), noteReloadedSettings(), resolveConfigPath(), runLockdown(), refuseUnfitLaunchRules(), TestRefuseUnfitLaunchRules(), pinOwnerLikelyAlive() (+16 more)

### Community 33 - "FileTarget"
Cohesion: 0.09
Nodes (17): specFromForm(), guardPill(), specSummary(), EventTypes(), maskFor(), Files, FileSpec, FileTarget (+9 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (30): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+22 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (12): TestLiveSessionWatchAndPinger(), putConfig(), holdForward(), pingInterval(), File, TrustItem, backend, backendOp (+4 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (179): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestEveryInstallModeMapped(), TestForwardFlagSurface(), atomicWriteAt() (+171 more)

### Community 39 - "GuardEvent"
Cohesion: 0.05
Nodes (19): holdHeadless(), HeadlessLine(), bpfGuardEvent, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary() (+11 more)

### Community 40 - "mkdirs"
Cohesion: 0.13
Nodes (39): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+31 more)

### Community 41 - "Backup"
Cohesion: 0.26
Nodes (14): deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), Delete(), Find(), FindLeftovers() (+6 more)

### Community 42 - "runView"
Cohesion: 0.05
Nodes (19): daemonPage, logGrid, logHook, logLine, runHost, runView, stageItem, stageState (+11 more)

### Community 44 - "cursor.go"
Cohesion: 0.07
Nodes (22): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+14 more)

### Community 45 - "os.File"
Cohesion: 0.04
Nodes (77): setConfinedHomes(), heldRole, Multicall, MulticallKind, verifiedBinary(), bunAutoloadsBunfig(), bunGraphFlags(), bunSection() (+69 more)

### Community 46 - "guardModel"
Cohesion: 0.06
Nodes (34): runNetworkMonitor(), runTUI(), formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), listenForGuardEvents(), tickGuardStats() (+26 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "listFacultatives"
Cohesion: 0.07
Nodes (49): browserPolicyLabel(), claudePolicyLabel(), installClaudePolicy(), offerClaudePolicy(), installFacultatives(), installSSHAgentFacultative(), listFacultatives(), runFacultatives() (+41 more)

### Community 49 - "fadeScroll"
Cohesion: 0.07
Nodes (16): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newFadeScroll(), newTestFadeScroll(), settle() (+8 more)

### Community 50 - "NetGuard"
Cohesion: 0.07
Nodes (23): lsmHook, foreignPinnedLink(), PumpRingbuf(), reasonText(), eventTypeKey(), codeVouched(), isTraced(), judgePasses() (+15 more)

### Community 51 - "batchInodeRows"
Cohesion: 0.22
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 52 - "Client"
Cohesion: 0.09
Nodes (14): Client, childEnv(), launch(), Start(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines(), Hello (+6 more)

### Community 53 - ".FilterExistingWhitelist"
Cohesion: 0.04
Nodes (49): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), IsScript(), ldConfInclude(), ldSoConfDirs() (+41 more)

### Community 54 - "TempBinary"
Cohesion: 0.07
Nodes (31): ensurePinStateFilePlaceholder(), ensurePlaceholder(), writeInPlace(), bootstrapSelfProtectPlaceholders(), readTempJournal(), stripTempJournal(), TestTempJournalRoundTripInPlace(), writeTempJournal() (+23 more)

### Community 55 - "Network"
Cohesion: 0.11
Nodes (9): netGuardPill(), NetworkGuardRepository, clonePolicy(), NetEngines, NetExtra, NetPolicy, Network, verifyHashes() (+1 more)

### Community 56 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.14
Nodes (19): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+11 more)

### Community 57 - "ParseEventsFlag"
Cohesion: 0.33
Nodes (4): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents()

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (65): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestTieRank(), dropAgentRole(), releasedRootOf() (+57 more)

### Community 59 - "serve.go"
Cohesion: 0.16
Nodes (18): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), relayServeSignals(), runServe(), securityHeaders(), Serve() (+10 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.18
Nodes (3): Caller, Judge, session

### Community 62 - "Ledger"
Cohesion: 0.08
Nodes (19): checkTrustLine(), trustRows(), candidates(), confirmAll(), describe(), record(), run(), applySchema() (+11 more)

### Community 63 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.14
Nodes (12): BtrfsLayout, fakeTypes, typeSource, ensureBtrfsLayout(), btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout() (+4 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "trustManager"
Cohesion: 0.08
Nodes (30): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), homeEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit() (+22 more)

### Community 68 - "NetworkMonitorRepository"
Cohesion: 0.15
Nodes (6): runHeadless(), ProtocolString(), NetworkMonitorRepository, NetworkMonitorUseCase, NewNetworkMonitorUseCase(), StreamUseCase

### Community 69 - "vaultfs.go"
Cohesion: 0.06
Nodes (39): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), entryOf(), migrationTarget, writeTempWithMetadata(), classifyMigrationTarget() (+31 more)

### Community 70 - "Vault"
Cohesion: 0.11
Nodes (23): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr() (+15 more)

### Community 71 - "policyEditor"
Cohesion: 0.14
Nodes (11): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), confirmWarnings() (+3 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.06
Nodes (18): statFunc, trustHook, trustRows, setSupersedeTrust(), TestPlanTrustedDirs_DuplicateWriterAddsNoEmptyLoader(), TestPlanTrustedDirs_LibDirsOnlyForTheirWriters(), TestPlanTrustedDirs_OverflowFailsClosed(), resolveBits() (+10 more)

### Community 75 - "codeedit.go"
Cohesion: 0.09
Nodes (44): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+36 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Open"
Cohesion: 0.10
Nodes (30): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+22 more)

### Community 78 - "op"
Cohesion: 0.15
Nodes (17): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+9 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "copyXattrs"
Cohesion: 0.50
Nodes (4): TestCopyXattrsPreservesUserAttributes(), copyXattrs(), listXattrNames(), splitXattrNames()

### Community 82 - "Config"
Cohesion: 0.04
Nodes (99): ensureAnchor(), ensurePortAnchors(), ensureRootDir(), ephemeralRange(), ensureSecretAnchors(), encryptDirectories(), secureResources(), verifyEncryptionState() (+91 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "update/update.go"
Cohesion: 0.10
Nodes (37): installHooks(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit() (+29 more)

### Community 85 - "applyDiffAdditions"
Cohesion: 0.10
Nodes (26): askBunTmpdirUsers(), gatherPerUserSetup(), setupBunTmpdir(), addedResources(), applyDiffAdditions(), TestAddedResourcesSkipsAlreadyGuardedSSH(), deploy(), deployFiles() (+18 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.06
Nodes (29): markReady(), markReadyWithLogin(), notifySystemdReady(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir() (+21 more)

### Community 88 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (14): recordTickCmd(), recordModel, diffModel, editorModel, renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented(), assertViewFits() (+6 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (62): binaryLaunchRules(), launchRulesByPath(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), ShortOpts, argvEntry, LaunchRule, LaunchWordForms() (+54 more)

### Community 92 - "mutedText"
Cohesion: 0.06
Nodes (47): actionGate, binaryList, filesPage, handButton, handCheck, recordReview, uninstallCard, newLogo() (+39 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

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

### Community 100 - "ConfinedEntry"
Cohesion: 0.24
Nodes (21): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+13 more)

### Community 101 - "RunWith"
Cohesion: 0.04
Nodes (68): offerDaemonStart(), runDiffCatalog(), installGUI(), needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary() (+60 more)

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

### Community 107 - "mountTable"
Cohesion: 0.13
Nodes (12): MountInfo, mountinfoUnitTest, MountByID(), parseMountDev(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo() (+4 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "User"
Cohesion: 0.05
Nodes (51): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+43 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.13
Nodes (15): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError() (+7 more)

### Community 111 - "promptBody"
Cohesion: 0.15
Nodes (8): installUI, multiAnswer, ask(), diffText(), promptBody(), MultiSelectKeymap(), Choice, MultiSelect()

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.21
Nodes (15): browserPolicyOffer(), installBrowserPolicy(), offerBrowserPolicies(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter() (+7 more)

### Community 115 - "runDaemonUndumpable"
Cohesion: 0.11
Nodes (19): CheckBPFLSM(), CheckEBPF(), MakeDisplayPaths(), catchLifecycleSignals(), newPinGeneration(), prepareDaemonStart(), runBPFCheck(), runDaemon() (+11 more)

### Community 116 - "UnifiedDiff"
Cohesion: 0.11
Nodes (20): checkAndApply(), applyLiveRefresh(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), refreshCatalogConfig(), TestApplyLiveRefreshDeliversReload(), TestSoftenAutomatedRefreshErr(), installConfig() (+12 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.14
Nodes (11): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[inspectors]`, `[secret <name>]` (+3 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "io/fs.FileInfo"
Cohesion: 0.22
Nodes (13): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+5 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "sources_test.go"
Cohesion: 0.38
Nodes (4): newSources(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar()

### Community 127 - "planUpdaters"
Cohesion: 0.13
Nodes (20): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+12 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.12
Nodes (24): TestSetupDumpLogRefusesSymlink(), asRoot(), runInstall(), applyVerbosity(), closeDumpFile(), effectiveVerbose(), Execute(), headlessRequested() (+16 more)

### Community 130 - "UI"
Cohesion: 0.09
Nodes (18): showChangelog(), confirmUpdate(), isTerminal(), RunWith(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), TestRunWithRefusesConcurrentRun(), cancelUI (+10 more)

### Community 131 - "runOfflineEdit"
Cohesion: 0.06
Nodes (36): auditAfterEdit(), auditEntry(), auditFindings(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource() (+28 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Limitations"
Cohesion: 0.11
Nodes (20): TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations (+12 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "serveWebSocket"
Cohesion: 0.17
Nodes (11): configureWebSocket(), parseResize(), readResizeLoop(), sameOrigin(), serveWebSocket(), TestParseResize(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing() (+3 more)

### Community 142 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 143 - "Recorder"
Cohesion: 0.14
Nodes (18): Target, newBinary(), drain(), Recorder, Target, monitorTargets(), newRecorder(), opNames() (+10 more)

### Community 145 - "ValidateTargets"
Cohesion: 0.14
Nodes (14): refusedPath(), validateTarget(), ValidateTargets(), fixtureExe(), mustParse(), privateTempRoots(), record(), TestClassifyLibs() (+6 more)

### Community 146 - "runNetworkGuard"
Cohesion: 0.11
Nodes (22): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), WithSuspectsFrom() (+14 more)

### Community 147 - "Gate"
Cohesion: 0.12
Nodes (6): connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 148 - "bufio.Reader"
Cohesion: 0.18
Nodes (13): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+5 more)

### Community 149 - "update_test.go"
Cohesion: 0.11
Nodes (15): fetchReleases(), rsaPublicKeyPEM(), signedChecksum(), TestFetchReleases(), TestFetchReleasesHTTPError(), TestFilterChannel(), testKeyPair(), TestNewerThanInstalled() (+7 more)

### Community 150 - "fileedit_symlink_test.go"
Cohesion: 0.23
Nodes (10): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+2 more)

### Community 152 - "installPage"
Cohesion: 0.06
Nodes (28): anyDaemonRunning(), binSource, installAction, installedBinary, InstallMode, installPage, InstallRequest, latestRelease (+20 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "headless/headless.go"
Cohesion: 0.23
Nodes (10): stagedBinary, hashFile(), hashReader(), stageRelease(), Check(), CheckGUI(), inspect(), buildTiny() (+2 more)

### Community 156 - "sync.Mutex"
Cohesion: 0.23
Nodes (5): fyneLogFilter, slicesClone(), TestDaemonUseCaseReloadRefusedDuringShutdown(), fakeLockdownReporter, fakeVault

### Community 157 - "expandPlaceholders"
Cohesion: 0.14
Nodes (8): symlinkTargetGlob(), expandPlaceholders(), TestExpandWhitelist(), TestExtraWatchPathsForSkipsMissing(), LibDirGlob, TrustGlob, reservedGlobs(), splitTrustGlob()

### Community 158 - "KernelDev"
Cohesion: 0.05
Nodes (54): placedKey(), fdStat, rootSlot, BinaryStat, placedWalk, treeJudge, physicalParent(), slotOf() (+46 more)

### Community 162 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 163 - "runGenKey"
Cohesion: 0.33
Nodes (7): confirmMasterKeyOverwrite(), runGenKey(), ensureMasterKey(), checkKeyLen(), GenerateMasterKey(), MasterKeyExists(), readOrCreateKey()

### Community 164 - "selection.go"
Cohesion: 0.10
Nodes (18): pos, cellToRune(), clipboardText(), cursorPos(), Selection, offset(), osc52Copy(), setClipboard() (+10 more)

### Community 165 - "PlanDaemonUnitUpdate"
Cohesion: 0.15
Nodes (14): TestDaemonUnitWithMetadataOutput(), DaemonUnitWithMetadataOutput(), ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate() (+6 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (54): fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog, snapEngines (+46 more)

### Community 167 - "os.FileMode"
Cohesion: 0.06
Nodes (46): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), dupFD(), installFileAs(), installServices() (+38 more)

### Community 168 - "wire.go"
Cohesion: 0.26
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 169 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (16): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+8 more)

### Community 170 - "EventType"
Cohesion: 0.08
Nodes (14): selfEventsFor(), snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+6 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "configedit_test.go"
Cohesion: 0.28
Nodes (11): swapFile(), newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket() (+3 more)

### Community 173 - "changelog.go"
Cohesion: 0.29
Nodes (15): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+7 more)

### Community 174 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 175 - "recordFlow"
Cohesion: 0.06
Nodes (38): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+30 more)

### Community 176 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 177 - "plan_test.go"
Cohesion: 0.40
Nodes (12): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir() (+4 more)

### Community 178 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 180 - "shQuote"
Cohesion: 0.14
Nodes (7): IntegrationSuite, IntegrationSuite, IntegrationSuite, overlayPlanter(), shQuote(), inNosuidNamespace(), IntegrationSuite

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

### Community 189 - "NetEventType"
Cohesion: 0.08
Nodes (17): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), newNetEventChecks(), BinariesSummary(), TestBinariesSummary() (+9 more)

### Community 190 - "maintainerKeeper"
Cohesion: 0.30
Nodes (6): appRunning(), libDirSig(), startMaintainers(), maintainedApp, maintainerKeeper, CleanStages()

### Community 191 - "SanitizeText"
Cohesion: 0.05
Nodes (30): newBinaryVetter(), openBinaryVetter(), scriptIdentity(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), newHashCache(), ds() (+22 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.10
Nodes (18): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns() (+10 more)

### Community 194 - "daemon.conf reference"
Cohesion: 0.07
Nodes (27): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[electron_apps]` (+19 more)

### Community 195 - "AdmitSelfInHandover"
Cohesion: 0.23
Nodes (16): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+8 more)

### Community 196 - "maintainer/plan.go"
Cohesion: 0.31
Nodes (7): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), opKind, walker

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "sources"
Cohesion: 0.19
Nodes (5): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), libDirDev(), sources

### Community 201 - "RawTarget"
Cohesion: 0.31
Nodes (9): BuildEBPFTargets(), RawTarget, isSubDir(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets(), WarnIgnoredFlags() (+1 more)

### Community 202 - "filevault_test.go"
Cohesion: 0.08
Nodes (51): decryptDirectories(), TestDecryptDirectoriesEmpty(), harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath() (+43 more)

### Community 203 - ".apply"
Cohesion: 0.11
Nodes (10): Prereq, Apply(), Outcome, ProgressFunc, applier, fakeVault, ledgerOps, PlannedBinary (+2 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 207 - "liveSession"
Cohesion: 0.11
Nodes (20): TestValidatePassword(), ValidatePassword(), checkSecret(), dialLiveSession(), parseErr(), TestLiveSessionConfigAndPut(), applyEdit(), editAgain() (+12 more)

### Community 209 - "hashFileShared"
Cohesion: 0.21
Nodes (9): binaryVerifyState, HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled() (+1 more)

### Community 210 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 211 - "BusClient"
Cohesion: 0.27
Nodes (7): BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity()

### Community 212 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 213 - "TestDuplicateDictKeyRefused"
Cohesion: 0.23
Nodes (8): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), decodeFrame(), encodeWithSerial(), readFrame(), propEntry

### Community 214 - ".refreshOnce"
Cohesion: 0.27
Nodes (9): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+1 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "controlManager"
Cohesion: 0.29
Nodes (3): newControlManager(), startControlManager(), controlManager

### Community 218 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 219 - "downloadFile"
Cohesion: 0.24
Nodes (7): downloadFile(), downloadReleaseFiles(), fetchRelease(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleaseByTag(), progressReader

### Community 220 - "Parse"
Cohesion: 0.14
Nodes (24): Parse(), TestParsePortSection(), TestParsePortSectionRefusals(), TestPortSectionTakesNoFilesystemPath(), resourceAt(), rulePaths(), scopedFixture(), TestScopedBinaryDeferredOnItsWatchPath() (+16 more)

### Community 221 - "rcUser"
Cohesion: 0.11
Nodes (49): installedFacultatives(), rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), bunTargets() (+41 more)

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

### Community 233 - "NewEventFanout"
Cohesion: 0.24
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "RefreshSection"
Cohesion: 0.05
Nodes (66): LibraryBlock, NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, SplitScopedBinary(), nestedSpecs() (+58 more)

### Community 239 - "ParseServeFlags"
Cohesion: 0.32
Nodes (8): credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress(), TestParseServeFlagsRequiresCredentials()

### Community 241 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 242 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 244 - "run"
Cohesion: 0.36
Nodes (8): InstalledGUIVersion(), InstalledVersion(), readInstalledVersion(), run(), runUpdate(), syncGUI(), TestReadInstalledVersion(), GUIInstalled()

### Community 245 - "reloadOnce"
Cohesion: 0.09
Nodes (26): awaitStartupOrSignal(), makeReloadHandler(), recordPinState(), reloadOnce(), reloadSlotsNeeded(), startGuardedDaemon(), startGuardedDaemonAbortable(), unlockPendingGroupRoots() (+18 more)

### Community 246 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 248 - "NetGuardEvent"
Cohesion: 0.18
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 249 - "serverAuth"
Cohesion: 0.32
Nodes (5): TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 250 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 251 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 252 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 254 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 256 - "WithBottomBar"
Cohesion: 0.31
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 257 - "AddServeFlags"
Cohesion: 0.43
Nodes (7): AddHeadlessFlag(), AddServeFlags(), init(), init(), init(), init(), init()

### Community 258 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 260 - "uninstallAll"
Cohesion: 0.14
Nodes (17): releaseBuild(), Run(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), removeKeyAndEmptyDir(), removeMasterKey() (+9 more)

### Community 263 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 264 - "parseReservedPorts"
Cohesion: 0.50
Nodes (3): parseReservedPorts(), readReservedPorts(), TestParseReservedPorts()

### Community 265 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

## Knowledge Gaps
- **35 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 732 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **54 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `main_test.go`, `daemon_multicall_test.go`, `shQuote`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.04623803009575923 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`, `app-listener documentation`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._
- **Should `ListUsers` be split into smaller, more focused modules?**
  _Cohesion score 0.06103896103896104 - nodes in this community are weakly interconnected._
- **Why does `fileEditModel` connect `fileEditModel` to `go_pkg_strings`, `selection.go`, `vaultfs.go`, `codeedit.go`, `fileedit_symlink_test.go`, `github.com/charmbracelet/bubbles/textarea.Model`, `github.com/charmbracelet/bubbletea.Cmd`, `fileedit_model_test.go`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.09441441441441441 - nodes in this community are weakly interconnected._