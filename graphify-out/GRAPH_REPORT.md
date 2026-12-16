# Graph Report - app-listener  (2026-12-16)

## Corpus Check
- 595 files · ~1,862,406 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7831 nodes · 36757 edges · 258 communities (211 shown, 47 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3236 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `841f717f`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- backend.go
- Network
- IntegrationSuite
- buildOneGuard
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- IntegrationSuite
- guardUnitTest
- sync.Mutex
- Guard
- absPath
- auth_test.go
- CandidateDir
- github.com/charmbracelet/bubbles/textarea.Model
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- navItem
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- controlServer
- openLedger
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- mc_tag.h
- editView
- hashFileShared
- secretJudge
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- FileTarget
- mkdirs
- github.com/charmbracelet/bubbletea.Cmd
- time.Time
- monitorUnitTest
- cursor.go
- TrustGuard
- guardModel
- stdio
- rcUser
- fadeScroll
- NetGuard
- vaultfs.go
- Client
- ValidateTargets
- GuardEvent
- .showSized
- journal
- Finder
- engine
- serve.go
- pathCache
- session
- Ledger
- GuardInodeKey
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- recordFlow
- run
- runView
- Vault
- User
- backend_test.go
- fcntl
- .FilterExistingWhitelist
- codeedit.go
- codecheck/main.go
- listFacultatives
- run.go
- process_vm_readv.c
- .filterEvent
- AdmitSelfInHandover
- Gate
- IntegrationSuite
- RunCmd
- reloadOnce
- inode_dev
- loginServer
- .populateWatchInodes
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
- Vault
- os.File
- Well-known bypass classes
- TrustGlob
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- NetGuardEvent
- Build & sign release assets (reusable workflow)
- planUpdaters
- .judgeProcess
- dialLiveSession
- harnessSuite
- tempGrantSetup
- IntegrationSuite
- runNetworkMonitor
- classify
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- uninstall/uninstall.go
- IntegrationSuite
- WebSocket /ws client
- logGrid
- inet_connect.c
- install.sh
- ConfinedEntry
- pinstate_test.go
- make test-integration (rootful Docker suite)
- LibraryClosure
- NetEventType
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- changelog_test.go
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- os.FileMode
- network-monitor mode
- uninstall subcommand
- bleedLayout
- filevault.go
- downloadFile
- Recorder
- TestMonitorUseCaseLifecycle
- runNetworkGuard
- github.com/spf13/cobra.Command
- update_test.go
- fakeStore
- vaultfs_test.go
- IntegrationSuite
- IntegrationSuite
- newTestTarget
- fileedit_symlink_test.go
- UI
- golang.org/x/sys/unix.Stat_t
- newTestVetter
- graphify-refresh.sh
- IntegrationSuite
- browserPolicy
- gui/session.go
- watchSet
- installPage
- shell
- net_tester/main.go
- TestDuplicateDictKeyRefused
- SanitizeText
- KernelDev
- Installation
- deploy
- githubRelease
- io/fs.FileInfo
- .netIntegrityContainer
- openBunTmp
- plan_test.go
- IntegrationSuite
- IntegrationSuite
- github.com/Virgula0/app-listener
- finishBinary
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- Classify
- WithBottomBar
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- controlManager
- daemon: permanent protection with encryption at rest
- inspector_probe.c
- kernel-prof.sh
- daemonPage
- buildTrustedSet
- runMonitor
- wire.go
- .apply
- decryptStep
- configedit_test.go
- monitor
- IntegrationSuite
- TestMain
- fakeDaemon
- EventType
- batchInodeRows
- maintainerKeeper
- edit-protected
- IntegrationSuite
- parsePasswd
- go_pkg_os
- bootstrapSelfProtectPlaceholders
- launch_probe.c
- GenerateConf
- Config
- Monitor
- daemon/daemon.go
- netinject.c
- supersede_probe.c
- eventUnitTest
- rcTarget
- parseDaemonEvents
- NetEngines
- github.com/Virgula0/app-listener/tools/codecheck
- securewrite_test.go
- parseGuardEvent
- Vault
- .periodicSweep
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- RefreshSection
- VerifyInstalledResourcesLocked
- IntegrationSuite
- IntegrationSuite
- procstats.go
- root.go
- NewEventFanout
- .Layout
- .runEditorHarness
- .TestDaemon_SSHKeyDisclosure
- Prereq
- .eventTypeAllowed
- go_pkg_strings
- TestCleanRel
- loadDaemonConfig
- daemonconfig.go

## God Nodes (most connected - your core abstractions)
1. `Config` - 163 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 116 edges
4. `Load()` - 107 edges
5. `absPath()` - 104 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 70 edges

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

## Communities (258 total, 47 thin omitted)

### Community 1 - "Network"
Cohesion: 0.06
Nodes (22): binaryList, netGuardTab, policyEditor, policyHooks, policyTab, newBinaryList(), newPolicyTab(), verbFor() (+14 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (46): DrainUntilSignal(), multicallAdmissible(), buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor() (+38 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "IntegrationSuite"
Cohesion: 0.16
Nodes (7): netMonitorEvent, IntegrationSuite, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (25): addErrKind, ReplacementCheck, RegisterBusDir(), classifyAddErr(), eventMask(), addRecorder(), copySelf(), guardUnitTest (+17 more)

### Community 9 - "sync.Mutex"
Cohesion: 0.04
Nodes (53): TestForwardFlagSurface(), actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction (+45 more)

### Community 10 - "Guard"
Cohesion: 0.05
Nodes (28): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), deferredBinary, keptEntries, rootHandle, BinaryEntry (+20 more)

### Community 11 - "absPath"
Cohesion: 0.05
Nodes (10): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite, launchCase (+2 more)

### Community 12 - "auth_test.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 13 - "CandidateDir"
Cohesion: 0.07
Nodes (37): systemPatterns(), systemRule(), TestUncoveredCandidates(), uncoveredCandidates(), groupCandidates(), pickDirectories(), pickFromCandidates(), TestGroupCandidates() (+29 more)

### Community 14 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.08
Nodes (26): lineStyles, pos, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle() (+18 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.09
Nodes (37): UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+29 more)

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
Cohesion: 0.23
Nodes (16): BPF_KRETPROBE(), emit_event(), get_netns(), get_socket_proto(), is_watched_binary(), read_inet_addr(), trace_accept(), trace_accept4() (+8 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.13
Nodes (55): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+47 more)

### Community 22 - "Resource"
Cohesion: 0.07
Nodes (12): backingDeviceUnion(), Resource, narrowInLockedVault(), BackingDevices(), GuardRepository, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase (+4 more)

### Community 23 - "controlServer"
Cohesion: 0.11
Nodes (21): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+13 more)

### Community 24 - "openLedger"
Cohesion: 0.33
Nodes (9): ConfirmGiven(), ConfirmPending(), stillHolds(), openLedger(), TestConfirmGivenNeedsTheReviewedContent(), TestConfirmPendingNeverOpensALineTheLedgerDoesNotRefuse(), TestConfirmPendingOnlyWhatWasRefusedAndIsStillThere(), TestPendingRowsSkipChangedContent() (+1 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (92): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args(), chmod_only_drops_write() (+84 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (27): actionGate, backendLink, configView, forwardForm, forwardView, handButton, handCheck, protectedPage (+19 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.07
Nodes (42): TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations (+34 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "mc_tag.h"
Cohesion: 0.24
Nodes (10): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+2 more)

### Community 31 - "editView"
Cohesion: 0.10
Nodes (9): codeEntry, editView, Entry, fileSize(), joinRel(), newCodeEntry(), newEditView(), relOf() (+1 more)

### Community 32 - "hashFileShared"
Cohesion: 0.22
Nodes (9): binaryVerifyState, HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled() (+1 more)

### Community 33 - "secretJudge"
Cohesion: 0.18
Nodes (7): secretJudge, SecretService, LiveGuardAt(), Caller, Role, Scope, Judge

### Community 34 - "picker"
Cohesion: 0.08
Nodes (30): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+22 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.08
Nodes (17): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem (+9 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (180): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestAwaitStartupOrSignalAbortsAndLocksDown(), TestAwaitStartupOrSignalAbortWithFailedStartup() (+172 more)

### Community 39 - "FileTarget"
Cohesion: 0.12
Nodes (10): guardPill(), Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps() (+2 more)

### Community 40 - "mkdirs"
Cohesion: 0.12
Nodes (41): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+33 more)

### Community 41 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (16): recordTickCmd(), recordModel, diffModel, editorModel, Highlighter, lexerFor(), shebangLexer(), clamp() (+8 more)

### Community 42 - "time.Time"
Cohesion: 0.24
Nodes (5): LockedError, newWatchSet(), fakeInotify, sweepID, sweepMemo

### Community 44 - "cursor.go"
Cohesion: 0.09
Nodes (18): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+10 more)

### Community 45 - "TrustGuard"
Cohesion: 0.06
Nodes (20): tempGrant, trustHook, trustRows, ensureBtrfsLayout(), deleteResKeys(), deleteFsDevices(), setSupersedeTrust(), syncU32Map() (+12 more)

### Community 46 - "guardModel"
Cohesion: 0.06
Nodes (31): formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), listenForGuardEvents(), tickGuardStats(), appendCapped(), clipToWidth() (+23 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): put(), wait_then_read(), hold_forever(), main()

### Community 48 - "rcUser"
Cohesion: 0.15
Nodes (35): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), applyRC(), bunTargets(), EnsureAddKeysToAgent(), EnsureBunLauncherEnv(), EnsureSSHAgentEnv() (+27 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (15): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide() (+7 more)

### Community 50 - "NetGuard"
Cohesion: 0.07
Nodes (16): lsmHook, foreignPinnedLink(), FirstOnBtrfs(), OnBtrfs(), PumpRingbuf(), reasonText(), mcNameKey(), statInodeKey() (+8 more)

### Community 51 - "vaultfs.go"
Cohesion: 0.13
Nodes (10): DefaultNewFileMode(), Vault, IsOctalMode(), Open(), ParseMode(), TestDefaultNewFileMode(), TestIsOctalMode(), TestOpenVaultRefusesSymlink() (+2 more)

### Community 52 - "Client"
Cohesion: 0.10
Nodes (13): Client, childEnv(), launch(), Start(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines(), Reader (+5 more)

### Community 53 - "ValidateTargets"
Cohesion: 0.10
Nodes (21): SystemTrusted(), systemTool(), classifyLibs(), innermostResource(), libCovered(), worldWritableDir(), existingSection(), guardedMatch() (+13 more)

### Community 54 - "GuardEvent"
Cohesion: 0.04
Nodes (26): holdHeadless(), HeadlessLine(), snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary(), GuardEvent (+18 more)

### Community 55 - ".showSized"
Cohesion: 0.15
Nodes (10): installUI, multiAnswer, scrollable(), selectable(), newRadioGroup(), newFadeScroll(), ask(), diffText() (+2 more)

### Community 56 - "journal"
Cohesion: 0.15
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 57 - "Finder"
Cohesion: 0.13
Nodes (19): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+11 more)

### Community 58 - "engine"
Cohesion: 0.04
Nodes (29): engine, portOwner, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), nextLabel(), TestDeliverLabelsCrossResourceProcessGates() (+21 more)

### Community 59 - "serve.go"
Cohesion: 0.09
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.14
Nodes (5): placeableAttributes(), TestPlaceableAttributes(), queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.07
Nodes (20): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+12 more)

### Community 63 - "GuardInodeKey"
Cohesion: 0.05
Nodes (42): BusClient, exeRow, refusedReplacements, supersededBinary, tempMaskOp, tempRow, AttestBusClient(), busClientKey() (+34 more)

### Community 64 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 65 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 66 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 67 - "recordFlow"
Cohesion: 0.11
Nodes (23): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+15 more)

### Community 68 - "run"
Cohesion: 0.18
Nodes (14): channelOf(), fetchRelease(), InstalledGUIVersion(), InstalledVersion(), Latest(), readInstalledVersion(), run(), runUpdate() (+6 more)

### Community 69 - "runView"
Cohesion: 0.14
Nodes (3): runHost, runView, captureLogs()

### Community 70 - "Vault"
Cohesion: 0.14
Nodes (18): deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr() (+10 more)

### Community 71 - "User"
Cohesion: 0.05
Nodes (60): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors() (+52 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "fcntl"
Cohesion: 0.10
Nodes (9): main(), report(), denied(), main(), dump_via_debugfs(), main(), probe_open(), denied() (+1 more)

### Community 74 - ".FilterExistingWhitelist"
Cohesion: 0.09
Nodes (23): IsScript(), TestIsScript(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelist(), TestFilterExistingWhitelistGlob(), TestFilterExistingWhitelistMixed() (+15 more)

### Community 75 - "codeedit.go"
Cohesion: 0.10
Nodes (43): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+35 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "listFacultatives"
Cohesion: 0.07
Nodes (47): browserPolicyLabel(), browserPolicyOffer(), installBrowserPolicy(), claudePolicyLabel(), installClaudePolicy(), offerClaudePolicy(), installFacultatives(), installSSHAgentFacultative() (+39 more)

### Community 78 - "run.go"
Cohesion: 0.06
Nodes (33): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), clearExcept(), createTemp(), holds(), readlinkat(), removeDir() (+25 more)

### Community 79 - "process_vm_readv.c"
Cohesion: 0.15
Nodes (7): dump(), dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 81 - "AdmitSelfInHandover"
Cohesion: 0.16
Nodes (20): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+12 more)

### Community 82 - "Gate"
Cohesion: 0.12
Nodes (7): userGate, connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 83 - "IntegrationSuite"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "RunCmd"
Cohesion: 0.10
Nodes (31): offerDaemonStart(), buildBinaryIfNeeded(), certifyInstall(), ensureInstalledBinary(), installBinaryOnly(), markInstallComplete(), TestEnsureInstalledBinary(), mustCwd() (+23 more)

### Community 85 - "reloadOnce"
Cohesion: 0.07
Nodes (38): CheckBPFLSM(), CheckEBPF(), buildGuards(), catchLifecycleSignals(), confirmMasterKeyOverwrite(), newPinGeneration(), prepareDaemonStart(), reloadOnce() (+30 more)

### Community 86 - "inode_dev"
Cohesion: 0.10
Nodes (33): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+25 more)

### Community 87 - "loginServer"
Cohesion: 0.08
Nodes (23): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+15 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.05
Nodes (61): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+53 more)

### Community 92 - "mutedText"
Cohesion: 0.08
Nodes (38): checkGrid, filesPage, recordForm, newBinaryRow(), newCheck(), newCheckGroup(), newSelect(), TestChoiceWidgetsPointingHand() (+30 more)

### Community 93 - "prctl_exe_swap.c"
Cohesion: 0.16
Nodes (11): main(), read_full(), serve(), do_connect(), errname(), main(), do_connect(), do_read() (+3 more)

### Community 94 - "README.md"
Cohesion: 0.22
Nodes (8): Daemon configuration, Events, Flags, monitor: see what touches a path, Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 95 - "SelectOrphans"
Cohesion: 0.16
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
Nodes (15): procStats, statsSample, duration(), formatAgo(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 100 - "Vault"
Cohesion: 0.22
Nodes (7): migrationTarget, Vault, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata(), OpenRegularNoFollow()

### Community 101 - "os.File"
Cohesion: 0.04
Nodes (76): checkFreshDir(), openDirNoFollow(), renewDir(), placedKey(), heldRole, statFunc, VettedInode, Multicall (+68 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "TrustGlob"
Cohesion: 0.09
Nodes (20): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, GlobChild, compileGlobNames() (+12 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "NetGuardEvent"
Cohesion: 0.16
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 110 - ".judgeProcess"
Cohesion: 0.22
Nodes (10): codeVouched(), isTraced(), loaderEnv(), readMountDevs(), roFor(), TestCodeVouched(), TestLoaderEnv(), TestReadMountDevs() (+2 more)

### Community 111 - "dialLiveSession"
Cohesion: 0.07
Nodes (34): auditAfterEdit(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), applyEdit(), checkAndApply(), editAgain() (+26 more)

### Community 112 - "harnessSuite"
Cohesion: 0.33
Nodes (4): encryptDirectories(), harnessSuite, EnsureSystemSetup(), isKernelAtLeast54()

### Community 113 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 115 - "runNetworkMonitor"
Cohesion: 0.14
Nodes (9): runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString(), NetworkMonitorRepository, NewNetModel(), NetworkMonitorUseCase, NewNetworkMonitorUseCase() (+1 more)

### Community 116 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "uninstall/uninstall.go"
Cohesion: 0.07
Nodes (47): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), needsBinary(), RunWith(), TestNeedsBinary() (+39 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "logGrid"
Cohesion: 0.09
Nodes (12): logGrid, logHook, logLine, journalLine(), TestJournalLine(), logRow(), logStyle(), newLogGrid() (+4 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "ConfinedEntry"
Cohesion: 0.29
Nodes (18): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+10 more)

### Community 127 - "pinstate_test.go"
Cohesion: 0.13
Nodes (26): configureDaemonLogging(), lockOneRoot(), lockRootRecovering(), recordPinState(), relockStaleVaults(), resolveConfigPath(), runLockdown(), pinOwnerLikelyAlive() (+18 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 130 - "NetEventType"
Cohesion: 0.07
Nodes (19): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+11 more)

### Community 131 - "liveSession"
Cohesion: 0.22
Nodes (10): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries(), forwardCheck(), normalizedEvents() (+2 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "os.FileMode"
Cohesion: 0.14
Nodes (16): setupBunTmpdir(), invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned(), EnsureBunTmpDir(), removeCheckedFile() (+8 more)

### Community 143 - "filevault.go"
Cohesion: 0.10
Nodes (45): decryptDirectories(), TestDecryptDirectoriesEmpty(), classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord() (+37 more)

### Community 144 - "downloadFile"
Cohesion: 0.32
Nodes (5): downloadFile(), downloadReleaseFiles(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), progressReader

### Community 145 - "Recorder"
Cohesion: 0.16
Nodes (15): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+7 more)

### Community 146 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.16
Nodes (14): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError() (+6 more)

### Community 147 - "runNetworkGuard"
Cohesion: 0.16
Nodes (14): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode() (+6 more)

### Community 148 - "github.com/spf13/cobra.Command"
Cohesion: 0.10
Nodes (32): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+24 more)

### Community 149 - "update_test.go"
Cohesion: 0.10
Nodes (20): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchReleases(), TestFetchReleasesHTTPError(), TestFilterChannel() (+12 more)

### Community 152 - "vaultfs_test.go"
Cohesion: 0.18
Nodes (16): entryOf(), FileModeToUnixMode(), IsBinaryContent(), inodeOf(), mustRead(), mustWrite(), openRootT(), TestFileModeToUnixModeRoundTrip() (+8 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.21
Nodes (6): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 155 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 156 - "fileedit_symlink_test.go"
Cohesion: 0.23
Nodes (10): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+2 more)

### Community 157 - "UI"
Cohesion: 0.09
Nodes (19): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), confirmUI, EditText() (+11 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (21): placedWalk, treeJudge, confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir(), placedEntry() (+13 more)

### Community 159 - "newTestVetter"
Cohesion: 0.08
Nodes (32): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+24 more)

### Community 162 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 163 - "gui/session.go"
Cohesion: 0.20
Nodes (15): ancestorEnv(), invokingHome(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField(), TestDisplayValue() (+7 more)

### Community 164 - "watchSet"
Cohesion: 0.19
Nodes (7): isSymlink(), watchDir, watchPos, watchSet, `[inspectors]`, `[secret <name>]`, Sections at a glance

### Community 165 - "installPage"
Cohesion: 0.06
Nodes (31): anyDaemonRunning(), binSource, installAction, installedBinary, InstallMode, installPage, InstallRequest, latestRelease (+23 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (56): fakeLink, homePage, pageDef, pageID, reel, resizeWatch, shell, sizedDialog (+48 more)

### Community 167 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 168 - "TestDuplicateDictKeyRefused"
Cohesion: 0.20
Nodes (10): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header() (+2 more)

### Community 169 - "SanitizeText"
Cohesion: 0.06
Nodes (24): newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), formatElapsed() (+16 more)

### Community 170 - "KernelDev"
Cohesion: 0.08
Nodes (40): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), openRoot(), physicalParent(), slotOf() (+32 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "deploy"
Cohesion: 0.14
Nodes (26): installHooks(), staged(), archAssets(), assetsFor(), checkUpdatePreconditions(), deploy(), deployGUI(), downloadAndVerify() (+18 more)

### Community 173 - "githubRelease"
Cohesion: 0.25
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+9 more)

### Community 174 - "io/fs.FileInfo"
Cohesion: 0.15
Nodes (18): clearImmutableFlags(), openFlagged(), RemoveLeftover(), stripFlagsAt(), stripImmutableFlags(), TestStripImmutableFlagsDoesNotHangOnFIFO(), TestStripImmutableFlagsSkipsDanglingSymlink(), vanishedMidWalk() (+10 more)

### Community 176 - "openBunTmp"
Cohesion: 0.39
Nodes (8): fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched(), bunTmp, inodeID

### Community 177 - "plan_test.go"
Cohesion: 0.21
Nodes (17): isWhiteout(), opaque(), pathByte(), pathRecord(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent() (+9 more)

### Community 182 - "finishBinary"
Cohesion: 0.28
Nodes (8): beyondEvents(), finishBinary(), isShellHelper(), noteWhitelisted(), TestFileReadersStartDeselected(), TestNoteWhitelisted(), TestShellHelpersStartDeselected(), exeVerdict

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
Cohesion: 0.14
Nodes (11): MountInfo, mountinfoUnitTest, MountByID(), parseMountDev(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo() (+3 more)

### Community 190 - "Classify"
Cohesion: 0.22
Nodes (7): Classify(), fixtureExe(), privateTempRoots(), record(), TestClassifyRefusesWorldWritableLocations(), TestClassifyVerifiesTheInodeThatRan(), TestObserveKeysByKernelExeAndSkipsSelf()

### Community 191 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.16
Nodes (7): drain(), readEvents(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), catalogRefresher, debouncer

### Community 194 - "daemon.conf reference"
Cohesion: 0.10
Nodes (21): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+13 more)

### Community 195 - "controlManager"
Cohesion: 0.19
Nodes (6): swapFile(), newControlManager(), startControlManager(), startControlServer(), configEditor, controlManager

### Community 196 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.13
Nodes (15): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint, Quiet metadata denials (+7 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 199 - "daemonPage"
Cohesion: 0.24
Nodes (5): daemonPage, daemonState, readDaemonState(), orDefault(), DaemonUnitState()

### Community 200 - "buildTrustedSet"
Cohesion: 0.21
Nodes (13): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+5 more)

### Community 201 - "runMonitor"
Cohesion: 0.19
Nodes (14): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+6 more)

### Community 202 - "wire.go"
Cohesion: 0.20
Nodes (11): TestClientAuth(), TestSASL(), clientAuth(), sameDict(), sameEntries(), sameList(), serverAuth(), signatureField() (+3 more)

### Community 203 - ".apply"
Cohesion: 0.15
Nodes (8): Apply(), Outcome, ProgressFunc, applier, ledgerOps, PlannedBinary, Store, vaultOps

### Community 204 - "decryptStep"
Cohesion: 0.18
Nodes (10): askDecrypt(), cleanOrphanedMetadata(), decryptStep(), pickDirsToDecrypt(), TestExistingEncryptedDirsNilPaths(), TestExistingEncryptedDirsSkipsPlain(), VerifyEncryptedKeys(), ExistingEncryptedDirs() (+2 more)

### Community 205 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 206 - "monitor"
Cohesion: 0.06
Nodes (39): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+31 more)

### Community 209 - "TestMain"
Cohesion: 0.50
Nodes (3): TestMain(), helperChild(), TestMain()

### Community 211 - "EventType"
Cohesion: 0.08
Nodes (18): snapMonitor, EventType, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), specFromForm(), specSummary(), EventTypes() (+10 more)

### Community 212 - "batchInodeRows"
Cohesion: 0.31
Nodes (9): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+1 more)

### Community 213 - "maintainerKeeper"
Cohesion: 0.16
Nodes (13): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), grantNewBinaries(), maintainedApp (+5 more)

### Community 214 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 216 - "parsePasswd"
Cohesion: 0.50
Nodes (4): parsePasswd(), shell(), TestParsePasswd(), TestParsePasswdMalformed()

### Community 217 - "go_pkg_os"
Cohesion: 0.06
Nodes (64): auditEntry(), auditFindings(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths() (+56 more)

### Community 218 - "bootstrapSelfProtectPlaceholders"
Cohesion: 1.00
Nodes (3): ensurePinStateFilePlaceholder(), ensurePlaceholder(), bootstrapSelfProtectPlaceholders()

### Community 219 - "launch_probe.c"
Cohesion: 0.46
Nodes (6): anchor(), copy(), is_verb(), main(), read_once(), usage()

### Community 220 - "GenerateConf"
Cohesion: 0.06
Nodes (45): logRefreshChange(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange(), discordCatalogEntry() (+37 more)

### Community 221 - "Config"
Cohesion: 0.05
Nodes (77): newCatalogRefresher(), sameConfig(), makeReloadHandler(), noteReloadedSettings(), startCatalogRefresh(), resolveInspectors(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv() (+69 more)

### Community 222 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 223 - "daemon/daemon.go"
Cohesion: 0.17
Nodes (46): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+38 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "eventUnitTest"
Cohesion: 0.27
Nodes (4): BpfEvent, eventUnitTest, Cstr(), DecodeBpfEvent()

### Community 227 - "rcTarget"
Cohesion: 0.38
Nodes (10): rcTarget, appendRCBlock(), ensureLastRCBlock(), ensureRCBlock(), lastRCText(), openOwnedRegular(), removeRCBlock(), replaceRCBlock() (+2 more)

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 229 - "NetEngines"
Cohesion: 0.27
Nodes (6): WithSuspectsFrom(), RealNetEngines(), NetEngines, netguardHarness, Option, NetGuardConfig

### Community 231 - "securewrite_test.go"
Cohesion: 0.31
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 232 - "parseGuardEvent"
Cohesion: 0.29
Nodes (8): bpfGuardEvent, decodeGuardEvent(), fsGateLabel(), parseGuardEvent(), processGateLabel(), TestDecodeGuardEventMatchesBinaryRead(), TestParseGuardEventFsGateLabels(), TestParseGuardEventSuspectLabels()

### Community 235 - "IntegrationSuite"
Cohesion: 0.24
Nodes (7): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests, IntegrationSuite

### Community 236 - "Troubleshooting"
Cohesion: 0.22
Nodes (9): A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing?, Snapshots or disk backups stopped working (+1 more)

### Community 238 - "RefreshSection"
Cohesion: 0.05
Nodes (68): appendSectionsAndEdit(), TestDiffMergePreservesExistingAndParses(), editConfig(), libraryBlocksFromCandidates(), runConfigEditor(), sectionsFromCandidates(), sharedSection(), LibraryBlock (+60 more)

### Community 239 - "VerifyInstalledResourcesLocked"
Cohesion: 0.67
Nodes (3): TestVerifyResourcesLocked(), VerifyInstalledResourcesLocked(), VerifyResourcesLocked()

### Community 242 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 245 - "root.go"
Cohesion: 0.09
Nodes (13): releaseBuild(), Run(), closeDumpFile(), Execute(), initLogger(), postRun(), stageItem, stageState (+5 more)

### Community 251 - "NewEventFanout"
Cohesion: 0.24
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 254 - ".Layout"
Cohesion: 0.44
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 257 - "Prereq"
Cohesion: 0.29
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 260 - "go_pkg_strings"
Cohesion: 0.06
Nodes (9): Progress, User, newSources(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar(), fileID, i3Result (+1 more)

### Community 265 - "loadDaemonConfig"
Cohesion: 0.12
Nodes (19): loadDaemonConfig(), setConfinedHomes(), ensureAnchor(), ensurePortAnchors(), ensureRootDir(), ephemeralRange(), parseReservedPorts(), readReservedPorts() (+11 more)

### Community 267 - "daemonconfig.go"
Cohesion: 0.06
Nodes (79): SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine() (+71 more)

## Knowledge Gaps
- **35 isolated node(s):** `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `github.com/Virgula0/app-listener` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 706 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **47 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `.TestDaemon_SSHKeyDisclosure`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `TestMain`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.064) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Network` be split into smaller, more focused modules?**
  _Cohesion score 0.05839727195225917 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `hashFileShared`, `secretJudge`, `buildOneGuard`, `time.Duration`, `os.File`, `guardUnitTest`, `sync.Mutex`, `time.Time`, `KernelDev`, `TrustGuard`, `DaemonEvent`, `fakeDaemon`, `reloadOnce`, `GuardEvent`, `engine`, `GuardInodeKey`, `daemon/daemon.go`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._
- **Why does `shell` connect `shell` to `Network`, `picker`, `time.Duration`, `runView`, `installPage`, `daemonPage`, `FileTarget`, `sync.Mutex`, `wm.go`, `run.go`, `navItem`, `root.go`, `.showSized`, `protectedPage`, `mutedText`?**
  _High betweenness centrality (0.021) - this node is a cross-community bridge._
- **Should `buildOneGuard` be split into smaller, more focused modules?**
  _Cohesion score 0.06328320802005012 - nodes in this community are weakly interconnected._