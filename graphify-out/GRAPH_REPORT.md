# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 614 files · ~1,886,492 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8027 nodes · 38408 edges · 257 communities (209 shown, 48 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3354 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `05b9edbf`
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
- User
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth_test.go
- Candidate
- github.com/charmbracelet/bubbles/textarea.Model
- DaemonEvent
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- DaemonUseCase
- recordFlow
- guard.bpf.c
- trustPage
- .TestRecord_GuardParity
- wm.go
- github.com/cilium/ebpf.CollectionSpec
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
- RunCmd
- SampleContent
- monitorUnitTest
- cursor.go
- os.File
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- ListUsers
- fadeScroll
- NetGuard
- Vault
- Client
- LibraryClosure
- fakeGuardRepo
- Network
- newTestTarget
- steps.go
- GuardInodeKey
- Serve
- pathCache
- session
- Ledger
- IntegrationSuite
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- highlight_test.go
- NetEventType
- KernelDev
- Vault
- policyEditor
- backend_test.go
- string
- TrustGuard
- changelog.go
- codecheck/main.go
- migrate_test.go
- op
- wait
- .filterEvent
- LockdownStatus
- .showSized
- IntegrationSuite
- listFacultatives
- AdmitSelfInHandover
- exe_supersede.h
- loginServer
- Gate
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
- runNetworkMonitor
- Well-known bypass classes
- askSSHAgentUsers
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- runNetworkGuard
- Build & sign release assets (reusable workflow)
- Config
- TestMonitorUseCaseLifecycle
- dialLiveSession
- Monitor
- BrowserPolicy
- IntegrationSuite
- go_pkg_strings
- New
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- time.Time
- inet_connect.c
- install.sh
- updatePage
- planUpdaters
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- installPage
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- uninstallAll
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- compileGlobNames
- network-monitor mode
- uninstall subcommand
- classify
- Recorder
- .run
- currentSession
- NetGuardEvent
- fetchReleases
- Active
- testKeyPair
- daemon: permanent protection with encryption at rest
- fakeStore
- BinaryEntry
- IntegrationSuite
- IntegrationSuite
- .populateWatchInodes
- downloadAndVerify
- github.com/stretchr/testify/suite.Suite
- golang.org/x/sys/unix.Stat_t
- Prereq
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- batchInodeRows
- selection_test.go
- RunWith
- shell
- newTestVetter
- wire.go
- SanitizeText
- run
- Installation
- deploy
- githubRelease
- fileedit_symlink_test.go
- dialog_test.go
- ValidateTargets
- plan_test.go
- Run
- IntegrationSuite
- github.com/Virgula0/app-listener
- linkView
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountTable
- NewEventFanout
- WithBottomBar
- Self-updating apps and the catalog
- catalogRefresher
- daemon.conf reference
- verdict
- debouncer
- inspector_probe.c
- kernel-prof.sh
- .netIntegrityContainer
- sources
- runMonitor
- sshConfigScan
- .apply
- watchPattern
- IntegrationSuite
- monitor
- UnifiedDiff
- IntegrationSuite
- findUpdate
- writeWithin
- EventType
- decodeFrame
- maintainerKeeper
- .dialControl
- IntegrationSuite
- process_vm_readv.c
- ReadInstallCert
- Development
- IntegrationSuite
- Parse
- rcUser
- app-listener documentation
- go_pkg_os
- netinject.c
- supersede_probe.c
- daemon/daemon.go
- tempGrantSetup
- parseDaemonEvents
- .ExpandLibDirWriters
- github.com/Virgula0/app-listener/tools/codecheck
- .exeKeys
- bleedLayout
- .runEditorHarness
- RootPlacedName
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- GenerateConf
- TestCleanRel
- IntegrationSuite
- IntegrationSuite
- inode_dev.h
- placeableAttributes
- Vault
- reloadOnce
- network monitor: see what a program talks to
- TestMain
- removeKeyAndEmptyDir
- monitor: see what touches a path
- isDaemonCmdline
- layout.go
- .eventTypeAllowed
- watchGroup

## God Nodes (most connected - your core abstractions)
1. `Config` - 165 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 108 edges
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

## Communities (257 total, 48 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 1 - "CandidateDir"
Cohesion: 0.06
Nodes (29): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource() (+21 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "buildOneGuard"
Cohesion: 0.06
Nodes (46): DrainUntilSignal(), buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), systemPatterns(), systemRule(), withResourceKind(), TestEventFilterOptions() (+38 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (94): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+86 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "User"
Cohesion: 0.06
Nodes (58): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), browserPolicyOffer(), entryConfigured(), entryPresent() (+50 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (31): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), addErrKind, ReplacementCheck, TestWithChmodDropWriteNeedsReadOnly(), canonicalPaths() (+23 more)

### Community 9 - "feed.go"
Cohesion: 0.06
Nodes (43): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+35 more)

### Community 10 - "Guard"
Cohesion: 0.05
Nodes (22): deferredBinary, exeRow, rootHandle, supersededBinary, openRoot(), TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), SharedPinDegraded(), TestNoteRootMountFollowsMountID() (+14 more)

### Community 12 - "auth_test.go"
Cohesion: 0.11
Nodes (42): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+34 more)

### Community 13 - "Candidate"
Cohesion: 0.10
Nodes (32): appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), cleanOrphanedFscrypt(), addManualDirectories(), editConfig() (+24 more)

### Community 14 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.09
Nodes (26): class, pos, classOf(), column(), dedent(), Edit(), leadingIndent(), lines() (+18 more)

### Community 15 - "DaemonEvent"
Cohesion: 0.12
Nodes (31): UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+23 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (6): eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.03
Nodes (24): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+16 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (59): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+51 more)

### Community 22 - "Resource"
Cohesion: 0.05
Nodes (17): ownerPaths(), fakeDaemon, Resource, materializeNarrowGroup(), narrowInLockedVault(), narrowParent(), narrowSubsetErr(), NestedLabel() (+9 more)

### Community 23 - "DaemonUseCase"
Cohesion: 0.05
Nodes (33): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), newControlManager(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest() (+25 more)

### Community 24 - "recordFlow"
Cohesion: 0.08
Nodes (31): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+23 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): inode_dev(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "trustPage"
Cohesion: 0.05
Nodes (25): anyDaemonRunning(), backendLink, configView, daemonState, forwardForm, forwardView, recordView, trustPage (+17 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "github.com/cilium/ebpf.CollectionSpec"
Cohesion: 0.13
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.11
Nodes (8): codeEntry, editView, handButton, Entry, fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 32 - "pinstate_test.go"
Cohesion: 0.16
Nodes (22): ensurePinStateFilePlaceholder(), ensurePlaceholder(), pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID() (+14 more)

### Community 33 - "FileTarget"
Cohesion: 0.10
Nodes (13): filesPage, guardPill(), newFilesPage(), Files, FileSpec, FileTarget, Policy, newFileTarget() (+5 more)

### Community 34 - "picker"
Cohesion: 0.09
Nodes (19): keyEntry, listOpts, pickEntry, picker, treeSearch, errText(), isFindShortcut(), newKeyEntry() (+11 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.08
Nodes (18): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem (+10 more)

### Community 38 - "testing.T"
Cohesion: 0.01
Nodes (224): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+216 more)

### Community 39 - "GuardEvent"
Cohesion: 0.05
Nodes (26): holdHeadless(), HeadlessLine(), bpfGuardEvent, BusClient, snapGuard, AttestBusClient(), busClientKey(), execStamp() (+18 more)

### Community 40 - "mkdirs"
Cohesion: 0.11
Nodes (41): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+33 more)

### Community 41 - "RunCmd"
Cohesion: 0.06
Nodes (45): offerDaemonStart(), runDiffCatalog(), installGUI(), buildBinaryIfNeeded(), installBinaryOnly(), preflightDeployedBinary(), mustCwd(), removeSessionHooks() (+37 more)

### Community 42 - "SampleContent"
Cohesion: 0.23
Nodes (12): installConfig(), installFileAs(), installUnit(), upsertFile(), isInstallerSSHAgentUnit(), TestIsInstallerSSHAgentUnit(), TestDaemonUnitCmdPrintsBundledUnit(), SampleContent() (+4 more)

### Community 44 - "cursor.go"
Cohesion: 0.09
Nodes (18): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+10 more)

### Community 45 - "os.File"
Cohesion: 0.03
Nodes (94): fdPath(), notFUSE(), openAnchoredRoot(), openOrMakeDir(), pinAnchored(), checkFreshDir(), fileID(), openBunTmp() (+86 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (49): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText() (+41 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "ListUsers"
Cohesion: 0.12
Nodes (25): browserPolicyLabel(), runFacultatives(), installedFacultatives(), removeFacultative(), removeFacultatives(), TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), detectSSHAgentUnits(), removeBunLauncherEnv() (+17 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (15): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide() (+7 more)

### Community 50 - "NetGuard"
Cohesion: 0.07
Nodes (23): lsmHook, trustHook, foreignPinnedLink(), FirstOnBtrfs(), OnBtrfs(), TestSuperblockDevMatchesStatOffBtrfs(), reasonText(), codeVouched() (+15 more)

### Community 51 - "Vault"
Cohesion: 0.07
Nodes (27): entryOf(), writeTempWithMetadata(), readClassifiedFile(), stampCopyMetadata(), createOwned(), removeCheckedFile(), CreateExclNoFollow(), descend() (+19 more)

### Community 52 - "Client"
Cohesion: 0.07
Nodes (21): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive(), Client, childEnv() (+13 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 54 - "fakeGuardRepo"
Cohesion: 0.05
Nodes (23): binaryStatOf(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock(), ResolveTempBinary(), stripPinnedAllow() (+15 more)

### Community 55 - "Network"
Cohesion: 0.08
Nodes (12): binaryList, netGuardPill(), NetworkGuardRepository, newExeResolver(), guardRow(), clonePolicy(), NetEngines, NetExtra (+4 more)

### Community 56 - "newTestTarget"
Cohesion: 0.08
Nodes (25): Target, FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps() (+17 more)

### Community 57 - "steps.go"
Cohesion: 0.38
Nodes (3): recordTick, claudeSettings, hint

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (61): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), confineConnect() (+53 more)

### Community 59 - "Serve"
Cohesion: 0.09
Nodes (28): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+20 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.20
Nodes (3): queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.06
Nodes (30): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+22 more)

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

### Community 67 - "highlight_test.go"
Cohesion: 0.13
Nodes (29): newChangelogModel(), rel(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog(), TestNewChangelogModelViewContainsTitleAndNotes() (+21 more)

### Community 68 - "NetEventType"
Cohesion: 0.07
Nodes (18): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+10 more)

### Community 69 - "KernelDev"
Cohesion: 0.10
Nodes (34): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), physicalParent(), slotOf(), statAt() (+26 more)

### Community 70 - "Vault"
Cohesion: 0.08
Nodes (33): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), encryptDirectories(), secureResources(), verifyEncryptionState(), resolveFilesystemPrereqs(), askEncryption() (+25 more)

### Community 71 - "policyEditor"
Cohesion: 0.12
Nodes (13): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+5 more)

### Community 72 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.07
Nodes (15): tempGrant, tempMaskOp, tempRow, trustRows, deleteInoKeys(), setSupersedeTrust(), syncU32Map(), liveTrust() (+7 more)

### Community 75 - "changelog.go"
Cohesion: 0.06
Nodes (29): findButton, lineStyles, span, viewportState, findAll(), lowerRunes(), newFindInput(), overlay() (+21 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "migrate_test.go"
Cohesion: 0.10
Nodes (28): offerLeftoverCleanup(), clearImmutableFlags(), openFlagged(), RemoveLeftover(), stripFlagsAt(), stripImmutableFlags(), swapInPlaintext(), TestCopyXattrsPreservesUserAttributes() (+20 more)

### Community 78 - "op"
Cohesion: 0.14
Nodes (17): clearExcept(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir(), removeAll() (+9 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "LockdownStatus"
Cohesion: 0.11
Nodes (20): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+12 more)

### Community 82 - ".showSized"
Cohesion: 0.10
Nodes (15): installUI, multiAnswer, resizeWatch, sizedDialog, TrustDone, scrollable(), selectable(), newFadeScroll() (+7 more)

### Community 83 - "IntegrationSuite"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "listFacultatives"
Cohesion: 0.18
Nodes (22): claudePolicyLabel(), installClaudePolicy(), offerClaudePolicy(), listFacultatives(), facultativeUser(), TestListFacultativesIgnoresDaemonConf(), TestListFacultativesMarksGuardedSSH(), TestListFacultativesOffersBrowserPolicy() (+14 more)

### Community 85 - "AdmitSelfInHandover"
Cohesion: 0.13
Nodes (23): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+15 more)

### Community 86 - "exe_supersede.h"
Cohesion: 0.16
Nodes (19): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+11 more)

### Community 87 - "loginServer"
Cohesion: 0.06
Nodes (30): markReady(), markReadyWithLogin(), notifySystemdReady(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir() (+22 more)

### Community 88 - "Gate"
Cohesion: 0.15
Nodes (8): placedKey(), userGate, Caller, Gate, Role, Listen(), Bus, Judge

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "LaunchRule"
Cohesion: 0.07
Nodes (48): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+40 more)

### Community 92 - "mutedText"
Cohesion: 0.06
Nodes (50): checkGrid, handCheck, homePage, protectedPage, recordForm, recordReview, newLogo(), newBinaryList() (+42 more)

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

### Community 99 - "time.Duration"
Cohesion: 0.14
Nodes (14): procStats, statsSample, duration(), cpuTime(), humanBytes(), rssBytes(), New(), recv() (+6 more)

### Community 100 - "ConfinedEntry"
Cohesion: 0.29
Nodes (19): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+11 more)

### Community 101 - "runNetworkMonitor"
Cohesion: 0.14
Nodes (9): runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString(), NetworkMonitorRepository, NewNetModel(), NetworkMonitorUseCase, NewNetworkMonitorUseCase() (+1 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "askSSHAgentUsers"
Cohesion: 0.15
Nodes (15): addedResources(), TestAddedResourcesSkipsAlreadyGuardedSSH(), agentSocketNote(), askSSHAgentUsers(), isInsidePath(), CoveredPaths(), PathCovered(), SSHAgentSocketGuarded() (+7 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "runNetworkGuard"
Cohesion: 0.16
Nodes (17): confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), DiscoverInfraBinaries(), eventsetSummary() (+9 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "Config"
Cohesion: 0.06
Nodes (55): inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), binaryLaunchRules() (+47 more)

### Community 110 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.13
Nodes (14): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+6 more)

### Community 111 - "dialLiveSession"
Cohesion: 0.07
Nodes (30): auditAfterEdit(), auditFindings(), dialLiveSession(), applyEdit(), checkAndApply(), editAgain(), fetchConfig(), putConfig() (+22 more)

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 115 - "go_pkg_strings"
Cohesion: 0.04
Nodes (21): Progress, User, attrOpCase, guardExploitTest, connFD(), tcpClient(), tcpServer(), tcpServerDelayed() (+13 more)

### Community 116 - "New"
Cohesion: 0.05
Nodes (58): askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), harnessSuite, migrationTarget, classifyRegularFileTarget() (+50 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.21
Nodes (6): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "time.Time"
Cohesion: 0.05
Nodes (20): LockedError, sweepID, sweepMemo, logGrid, logHook, logLine, runView, journalLine() (+12 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "updatePage"
Cohesion: 0.23
Nodes (7): installedBinary, latestRelease, updatePage, readInstalled(), newUpdatePage(), boolIndex(), isPreRelease()

### Community 127 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.09
Nodes (36): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+28 more)

### Community 130 - "installPage"
Cohesion: 0.06
Nodes (19): actionGate, binSource, installAction, InstallMode, installPage, InstallRequest, uninstallCard, UninstallHooks (+11 more)

### Community 131 - "liveSession"
Cohesion: 0.22
Nodes (10): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), confirmUserPlaced(), eventsLabel(), forwardBinaries(), forwardCheck(), normalizedEvents() (+2 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "uninstallAll"
Cohesion: 0.05
Nodes (53): releaseBuild(), Run(), deletePostBackups(), listBackups(), restoreBackups(), confirmKeyDeletion(), findCleanup(), offerBackupCleanup() (+45 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "compileGlobNames"
Cohesion: 0.17
Nodes (9): GlobChild, statFunc, compileGlobNames(), globText(), resolveBits(), resolveChildren(), statKey(), TestCompileGlobNames_RepeatedPatternOrsBits() (+1 more)

### Community 142 - "classify"
Cohesion: 0.19
Nodes (12): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+4 more)

### Community 143 - "Recorder"
Cohesion: 0.09
Nodes (25): Classify(), newBinary(), drain(), Recorder, Target, monitorTargets(), newRecorder(), opNames() (+17 more)

### Community 144 - ".run"
Cohesion: 0.18
Nodes (6): peerCred(), TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 145 - "currentSession"
Cohesion: 0.13
Nodes (18): readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), CopyToClipboard(), credential(), currentSession() (+10 more)

### Community 146 - "NetGuardEvent"
Cohesion: 0.16
Nodes (7): computeGuardBinaries(), snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 147 - "fetchReleases"
Cohesion: 0.28
Nodes (7): downloadFile(), downloadReleaseFiles(), fetchReleases(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleases(), TestFetchReleasesHTTPError()

### Community 148 - "Active"
Cohesion: 0.24
Nodes (9): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), EditText(), Active() (+1 more)

### Community 149 - "testKeyPair"
Cohesion: 0.23
Nodes (10): parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), testKeyPair(), TestParseChecksum(), TestParsePublicKey(), TestVerifyRelease() (+2 more)

### Community 150 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (16): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+8 more)

### Community 152 - "BinaryEntry"
Cohesion: 0.11
Nodes (18): binaryVerifyState, HashStore, keptEntries, sharedHashEntry, BinaryEntry, checkBtrfsKeys(), canonicalBinaryPath(), claimHash() (+10 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.21
Nodes (6): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 156 - "downloadAndVerify"
Cohesion: 0.33
Nodes (10): installHooks(), staged(), downloadAndVerify(), FetchLatest(), fetchPair(), FetchVerified(), Release, sanityCheckBinary() (+2 more)

### Community 157 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.19
Nodes (5): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option, editorHarness

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.11
Nodes (23): placedWalk, treeJudge, SuperblockDev(), confineBelow(), inUserHome(), hostVouchedDevs(), isFuseType(), VouchedDevs() (+15 more)

### Community 159 - "Prereq"
Cohesion: 0.18
Nodes (7): confirmRunPrereq(), classifySetupError(), TestClassifySetupErrorGeneric(), TestClassifySetupErrorNotSetup(), TestClassifySetupErrorNotSupported(), Prereq, fakeVault

### Community 162 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 163 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 164 - "selection_test.go"
Cohesion: 0.17
Nodes (21): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+13 more)

### Community 165 - "RunWith"
Cohesion: 0.18
Nodes (14): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+6 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (59): daemonPage, fakeLink, Options, pageDef, pageID, reel, runHost, shell (+51 more)

### Community 167 - "newTestVetter"
Cohesion: 0.33
Nodes (11): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+3 more)

### Community 168 - "wire.go"
Cohesion: 0.29
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 169 - "SanitizeText"
Cohesion: 0.05
Nodes (27): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), scriptIdentity(), newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), homeEnv() (+19 more)

### Community 170 - "run"
Cohesion: 0.21
Nodes (12): fetchRelease(), InstalledGUIVersion(), InstalledVersion(), readInstalledVersion(), run(), runUpdate(), RunWith(), syncGUI() (+4 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "deploy"
Cohesion: 0.18
Nodes (16): archAssets(), assetsFor(), checkUpdatePreconditions(), deploy(), deployGUI(), fetchGUI(), guiAssetsFor(), hasAsset() (+8 more)

### Community 173 - "githubRelease"
Cohesion: 0.20
Nodes (18): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), tags(), TestReleasesSince(), compareStableVersions(), filterChannel() (+10 more)

### Community 174 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 175 - "dialog_test.go"
Cohesion: 0.36
Nodes (12): pickMode, openPicker(), pickerTree(), shownNames(), TestPickerArrowHighlightsFolderEnterOpensIt(), TestPickerCtrlFFocusesSearch(), TestPickerFolderModeChoosesShownFolder(), TestPickerSearchFiltersFolder() (+4 more)

### Community 176 - "ValidateTargets"
Cohesion: 0.14
Nodes (18): ParseSectionWhitelist(), TestParseSectionWhitelist(), overlaps(), ValidateTargets(), mustParse(), TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything() (+10 more)

### Community 177 - "plan_test.go"
Cohesion: 0.21
Nodes (19): isWhiteout(), opaque(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent() (+11 more)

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

### Community 189 - "mountTable"
Cohesion: 0.16
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), parseMountDev(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo() (+2 more)

### Community 190 - "NewEventFanout"
Cohesion: 0.28
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 191 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.18
Nodes (7): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), swapFile(), TestConfiguredUnder(), catalogRefresher

### Community 194 - "daemon.conf reference"
Cohesion: 0.08
Nodes (24): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+16 more)

### Community 195 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 196 - "debouncer"
Cohesion: 0.33
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 200 - "sources"
Cohesion: 0.11
Nodes (13): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), systemTool(), pathByte(), pathRecord(), TestPathRecord(), archiveMembers() (+5 more)

### Community 201 - "runMonitor"
Cohesion: 0.13
Nodes (18): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), pathWithinDir() (+10 more)

### Community 202 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 203 - ".apply"
Cohesion: 0.14
Nodes (10): Apply(), DeleteBackup(), Outcome, ProgressFunc, TestDeleteBackupOnlyItsOwn(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 204 - "watchPattern"
Cohesion: 0.36
Nodes (7): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), watchPattern, `[inspectors]`

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 207 - "UnifiedDiff"
Cohesion: 0.10
Nodes (22): applyLiveRefresh(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), TestDaemonUnitWithMetadataOutput(), refreshCatalogConfig(), TestApplyLiveRefreshDeliversReload(), TestSoftenAutomatedRefreshErr(), confirmUnit() (+14 more)

### Community 209 - "findUpdate"
Cohesion: 0.22
Nodes (9): channelOf(), findUpdate(), Latest(), newerThanInstalled(), pickLatestRelease(), TestNewerThanInstalled(), TestNewerThanInstalledAcrossTagFormats(), TestPickLatestRelease() (+1 more)

### Community 210 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 211 - "EventType"
Cohesion: 0.07
Nodes (19): snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), specFromForm() (+11 more)

### Community 212 - "decodeFrame"
Cohesion: 0.32
Nodes (3): TestReadFrame(), decodeFrame(), readFrame()

### Community 213 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 217 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 218 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 220 - "Parse"
Cohesion: 0.07
Nodes (46): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+38 more)

### Community 221 - "rcUser"
Cohesion: 0.11
Nodes (48): rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), bunTargets(), EnsureAddKeysToAgent() (+40 more)

### Community 222 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 223 - "go_pkg_os"
Cohesion: 0.07
Nodes (22): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), markInstallComplete(), runningExe(), runningInstalledBinary(), sameContent() (+14 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "daemon/daemon.go"
Cohesion: 0.19
Nodes (31): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+23 more)

### Community 227 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 229 - ".ExpandLibDirWriters"
Cohesion: 0.15
Nodes (14): confSafeMatch(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelistSymlinkEscape(), TestSteamLibDirsExcludeScoutRuntime(), TestSteamLibDirsLeaveProtonOut(), TestSteamLibDirWritersCoverItsOwnBinaries() (+6 more)

### Community 234 - "RootPlacedName"
Cohesion: 0.40
Nodes (5): RootPlacedName(), rootOnlyTree(), TestRootPlacedName(), userAssignable(), userMountable()

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "GenerateConf"
Cohesion: 0.03
Nodes (115): TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic() (+107 more)

### Community 242 - "inode_dev.h"
Cohesion: 0.60
Nodes (3): ctx_ptr(), sb_dev(), guard_inode_free()

### Community 245 - "reloadOnce"
Cohesion: 0.05
Nodes (58): CheckBPFLSM(), CheckEBPF(), backingDeviceUnion(), buildGuards(), catchLifecycleSignals(), configureDaemonLogging(), confirmMasterKeyOverwrite(), loadDaemonConfig() (+50 more)

### Community 246 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 248 - "TestMain"
Cohesion: 0.50
Nodes (3): TestMain(), helperChild(), TestMain()

### Community 249 - "removeKeyAndEmptyDir"
Cohesion: 0.67
Nodes (3): removeKeyAndEmptyDir(), removeMasterKey(), TestRemoveKeyAndEmptyDir()

### Community 250 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 254 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "watchGroup"
Cohesion: 0.05
Nodes (74): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+66 more)

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 725 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **48 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `TestMain`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.044409613375130615 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`, `app-listener documentation`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `CandidateDir` be split into smaller, more focused modules?**
  _Cohesion score 0.06101190476190476 - nodes in this community are weakly interconnected._
- **Why does `guardUnitTest` connect `guardUnitTest` to `daemon/daemon.go`, `GuardEvent`, `Guard`, `TrustGuard`, `EventType`, `BinaryEntry`, `github.com/stretchr/testify/suite.Suite`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._