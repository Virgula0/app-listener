# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 614 files · ~1,885,992 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8023 nodes · 38392 edges · 255 communities (205 shown, 50 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3352 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `bfe18be4`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- absPath
- install/catalog_test.go
- IntegrationSuite
- GuardOption
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- User
- guardUnitTest
- feed.go
- Guard
- IntegrationSuite
- auth_test.go
- TrustGlob
- github.com/charmbracelet/bubbles/textarea.Model
- Config
- IntegrationSuite
- guard_trust.bpf.c
- fyne.io/fyne/v2/widget.Label
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- DaemonUseCase
- controlServer
- OpenConfined
- guard.bpf.c
- protectedPage
- .TestRecord_GuardParity
- wm.go
- bpfstats/main.go
- fileedit_model_test.go
- editView
- pinstate_test.go
- sync.Mutex
- picker
- secret_probe/main.go
- IntegrationSuite
- Message
- testing.T
- GuardEvent
- mkdirs
- runWizard
- SampleContent
- monitorUnitTest
- cursor.go
- GuardInodeKey
- github.com/charmbracelet/bubbletea.Cmd
- stdio
- uninstallAll
- fadeScroll
- NetGuard
- vaultfs.go
- Client
- LibraryClosure
- fakeGuardRepo
- ClassifyMulticall
- newTestTarget
- Finder
- engine
- Serve
- pathCache
- session
- Ledger
- LockdownStatus
- btrfsLayoutFrom
- unix_connect.c
- IntegrationSuite
- recordFlow
- BinaryEntry
- KernelDev
- wipe
- policyEditor
- backend_test.go
- string
- TrustGuard
- codeedit.go
- codecheck/main.go
- listFacultatives
- op
- wait
- .filterEvent
- installSSHAgent
- .showSized
- daemon_multicall_test.go
- serveWebSocket
- reloadOnce
- inode_dev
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
- os.FileInfo
- os.File
- Well-known bypass classes
- hashCache
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- runNetworkGuard
- Build & sign release assets (reusable workflow)
- buildTrustedSet
- dialLiveSession
- Monitor
- BrowserPolicy
- IntegrationSuite
- net_tester/main.go
- openFileVaultWithMasterKey
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- watchSet
- IntegrationSuite
- WebSocket /ws client
- runView
- inet_connect.c
- install.sh
- installedFacultatives
- Resource
- make test-integration (rootful Docker suite)
- github.com/spf13/cobra.Command
- installPage
- liveSession
- trace-app-libs.sh
- IntegrationSuite
- Limitations
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- safeio.go
- network-monitor mode
- uninstall subcommand
- secretJudge
- Recorder
- Vault
- currentSession
- .run
- downloadFile
- changelog_test.go
- update_test.go
- CheckBPFLSM
- fakeStore
- ConfinedEntry
- IntegrationSuite
- IntegrationSuite
- .populateWatchInodes
- recoverFileInPlace
- .judgeProcess
- golang.org/x/sys/unix.Stat_t
- time.Time
- graphify-refresh.sh
- IntegrationSuite
- procstats.go
- batchInodeRows
- selection_test.go
- headless/headless.go
- shell
- openLedger
- wire.go
- SanitizeText
- io/fs.FileInfo
- Installation
- update/update.go
- changelog.go
- fileedit_symlink_test.go
- debouncer
- sources_test.go
- maintainer/plan.go
- run.go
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
- classify
- inspector_probe.c
- kernel-prof.sh
- watchPattern
- DumpHook
- runMonitor
- sshConfigScan
- .apply
- filevault_test.go
- testLimiter
- monitor
- RunWith
- IntegrationSuite
- `[watch <path>]`
- decodeFrame
- EventType
- .dialControl
- maintainerKeeper
- edit-protected
- IntegrationSuite
- process_vm_readv.c
- github.com/stretchr/testify/suite.Suite
- .exeKeys
- IntegrationSuite
- Parse
- rcUser
- harnessSuite
- go_pkg_strings
- netinject.c
- supersede_probe.c
- DiscoverInfraBinaries
- `[launch_rules]`
- parseDaemonEvents
- network monitor: see what a program talks to
- github.com/Virgula0/app-listener/tools/codecheck
- FindDaemonProcesses
- parseKernelRelease
- .runEditorHarness
- Development
- IntegrationSuite
- Troubleshooting
- mountsUnitTest
- GenerateConf
- TestCleanRel
- IntegrationSuite
- IntegrationSuite
- golang.org/x/sys/unix.Timespec
- placeableAttributes
- DeployInstalledBinary
- fileID
- MulticallError
- layout.go
- .eventTypeAllowed
- watchGroup

## God Nodes (most connected - your core abstractions)
1. `Config` - 165 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 107 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `engine` - 71 edges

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

## Communities (255 total, 50 thin omitted)

### Community 0 - "absPath"
Cohesion: 0.04
Nodes (15): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+7 more)

### Community 1 - "install/catalog_test.go"
Cohesion: 0.03
Nodes (89): collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), groupCandidates(), pickDirectories(), pickFromCandidates() (+81 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "GuardOption"
Cohesion: 0.07
Nodes (35): eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), newSelfGuards(), startSelfGuard(), startSelfGuards(), displayEntries(), resolveGuardConfig() (+27 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (97): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+89 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "User"
Cohesion: 0.08
Nodes (42): browserPolicyLabel(), browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies(), askBunTmpdirUsers(), bunEntryConfigured() (+34 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+14 more)

### Community 9 - "feed.go"
Cohesion: 0.05
Nodes (45): TestForwardFlagSurface(), actionBar, bleedLayout, cell, column, counterStrip, dataTable, eventFeed (+37 more)

### Community 10 - "Guard"
Cohesion: 0.04
Nodes (30): backingDeviceUnion(), lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), deferredBinary, exeRow, rootHandle, supersededBinary (+22 more)

### Community 12 - "auth_test.go"
Cohesion: 0.11
Nodes (44): ensurePinStateFilePlaceholder(), ensurePlaceholder(), bootstrapSelfProtectPlaceholders(), CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash() (+36 more)

### Community 13 - "TrustGlob"
Cohesion: 0.14
Nodes (13): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), globBuilder, ParseGlobName(), TestParseGlobName() (+5 more)

### Community 14 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.09
Nodes (22): lineStyles, pos, viewportState, lines(), repeatKey(), reposition(), baseStyle(), gutterLabel() (+14 more)

### Community 15 - "Config"
Cohesion: 0.05
Nodes (62): ServeConfig, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), hintUnguardedAgent(), newDaemonModel(), runDaemon(), runDaemonUI() (+54 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.03
Nodes (22): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+14 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.09
Nodes (67): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+59 more)

### Community 22 - "DaemonUseCase"
Cohesion: 0.05
Nodes (15): GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, TestRepeatLogOncePerErrorAndOnRecovery(), uniqueEncryptionRoots(), unlockRoots() (+7 more)

### Community 23 - "controlServer"
Cohesion: 0.07
Nodes (30): readConfigPut(), TestReadGrantRequestConfig(), TestRunConfigEditRefusedDuringALiveSession(), authSelfPeer(), newControlManager(), readAuthRequest(), readBareRequest(), readClientLines() (+22 more)

### Community 24 - "OpenConfined"
Cohesion: 0.10
Nodes (30): loaderName(), LoaderRefusal(), soNames(), hostLoader(), TestLoaderRefusal(), MulticallRefusal(), RefuseIdentityLines(), TestRefuseIdentityLines() (+22 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "protectedPage"
Cohesion: 0.05
Nodes (20): backendLink, checkGrid, configView, forwardForm, forwardView, protectedPage, recordForm, recordReview (+12 more)

### Community 27 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 28 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 29 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 30 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 31 - "editView"
Cohesion: 0.12
Nodes (8): codeEntry, editView, Entry, selectable(), fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 32 - "pinstate_test.go"
Cohesion: 0.30
Nodes (13): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+5 more)

### Community 33 - "sync.Mutex"
Cohesion: 0.07
Nodes (24): fyneLogFilter, Target, guardPill(), newActivity(), RealFileEngines(), FileEngines, Files, FileSpec (+16 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (33): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+25 more)

### Community 35 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (14): checkSecret(), checkTrustLine(), trustRows(), pingInterval(), File, TrustItem, backend, backendOp (+6 more)

### Community 38 - "testing.T"
Cohesion: 0.02
Nodes (213): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), writeBusyboxMarked() (+205 more)

### Community 39 - "GuardEvent"
Cohesion: 0.07
Nodes (19): holdHeadless(), HeadlessLine(), bpfGuardEvent, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestLocalizePaths(), commMatchesGuardedBinary() (+11 more)

### Community 40 - "mkdirs"
Cohesion: 0.11
Nodes (43): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+35 more)

### Community 41 - "runWizard"
Cohesion: 0.09
Nodes (32): offerDaemonStart(), runDiffCatalog(), applyLiveRefresh(), certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), deploy(), fileSHA256() (+24 more)

### Community 42 - "SampleContent"
Cohesion: 0.08
Nodes (31): TestDaemonUnitWithMetadataOutput(), refreshCatalogConfig(), installConfig(), installFileAs(), installUnit(), upsertFile(), isInstallerSSHAgentUnit(), TestIsInstallerSSHAgentUnit() (+23 more)

### Community 44 - "cursor.go"
Cohesion: 0.06
Nodes (18): binaryList, buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn() (+10 more)

### Community 45 - "GuardInodeKey"
Cohesion: 0.04
Nodes (52): BusClient, refusedReplacements, TestNearestRootClaims(), TestTieRank(), AttestBusClient(), busClientKey(), execStamp(), imageOf() (+44 more)

### Community 46 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (50): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText() (+42 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "uninstallAll"
Cohesion: 0.10
Nodes (27): removeFacultative(), removeFacultatives(), TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), detectSSHAgentUnits() (+19 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (31): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+23 more)

### Community 50 - "NetGuard"
Cohesion: 0.10
Nodes (12): lsmHook, PumpRingbuf(), reasonText(), eventTypeKey(), judgePasses(), parseProcs(), TestJudgePasses(), TestParseProcs() (+4 more)

### Community 51 - "vaultfs.go"
Cohesion: 0.09
Nodes (27): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent(), IsOctalMode(), Open(), ParseMode() (+19 more)

### Community 52 - "Client"
Cohesion: 0.09
Nodes (14): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+6 more)

### Community 53 - "LibraryClosure"
Cohesion: 0.08
Nodes (25): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+17 more)

### Community 54 - "fakeGuardRepo"
Cohesion: 0.05
Nodes (25): confirmUserPlaced(), forwardCheck(), binaryStatOf(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), planTempBlock() (+17 more)

### Community 55 - "ClassifyMulticall"
Cohesion: 0.12
Nodes (17): GlobChild, statFunc, Multicall, MulticallKind, multicallFamily(), singleBinaryPaths(), compileGlobNames(), globText() (+9 more)

### Community 56 - "newTestTarget"
Cohesion: 0.10
Nodes (22): NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded(), TestApplyFromWhitelistStopsFirst() (+14 more)

### Community 57 - "Finder"
Cohesion: 0.15
Nodes (10): findButton, span, findAll(), Finder, lowerRunes(), newFindInput(), overlay(), runesEqual() (+2 more)

### Community 58 - "engine"
Cohesion: 0.04
Nodes (31): engine, portOwner, resInfo, taintOwner, dropAgentRole(), releasedRootOf(), ReleaseUnixRolesWithin(), TestReleaseUnixRolesWithin() (+23 more)

### Community 59 - "Serve"
Cohesion: 0.16
Nodes (17): basicAuth(), isInteractiveTerminal(), newServeListener(), newServeServer(), relayServeSignals(), runServe(), securityHeaders(), Serve() (+9 more)

### Community 60 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 61 - "session"
Cohesion: 0.20
Nodes (3): queued, senderQueue, session

### Community 62 - "Ledger"
Cohesion: 0.09
Nodes (14): candidates(), confirmAll(), describe(), record(), run(), applySchema(), Ledger, Pending (+6 more)

### Community 63 - "LockdownStatus"
Cohesion: 0.11
Nodes (20): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+12 more)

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
Cohesion: 0.10
Nodes (25): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+17 more)

### Community 68 - "BinaryEntry"
Cohesion: 0.03
Nodes (63): runHeadless(), runNetworkMonitor(), runTUI(), keptEntries, snapNet, snapNetGuard, snapNetMonitor, BinaryEntry (+55 more)

### Community 69 - "KernelDev"
Cohesion: 0.08
Nodes (38): fdStat, rootSlot, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot(), physicalParent() (+30 more)

### Community 70 - "wipe"
Cohesion: 0.12
Nodes (18): deprovisionKind, isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr(), isLockedRegularFileErr(), isNotEncryptedErr(), newBoundedKeyFn(), readKey() (+10 more)

### Community 71 - "policyEditor"
Cohesion: 0.13
Nodes (13): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+5 more)

### Community 72 - "backend_test.go"
Cohesion: 0.13
Nodes (33): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+25 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "TrustGuard"
Cohesion: 0.06
Nodes (24): tempGrant, tempMaskOp, tempRow, trustHook, trustRows, ensureBtrfsLayout(), deleteResKeys(), droppableFreed() (+16 more)

### Community 75 - "codeedit.go"
Cohesion: 0.09
Nodes (41): class, classOf(), column(), dedent(), Edit(), leadingIndent(), moveTo(), Navigate() (+33 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "listFacultatives"
Cohesion: 0.18
Nodes (22): claudePolicyLabel(), installClaudePolicy(), offerClaudePolicy(), listFacultatives(), facultativeUser(), TestListFacultativesIgnoresDaemonConf(), TestListFacultativesMarksGuardedSSH(), TestListFacultativesOffersBrowserPolicy() (+14 more)

### Community 78 - "op"
Cohesion: 0.13
Nodes (20): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+12 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 81 - "installSSHAgent"
Cohesion: 0.11
Nodes (22): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), dupFD(), installSSHAgent(), installSSHAgentEnv() (+14 more)

### Community 82 - ".showSized"
Cohesion: 0.08
Nodes (20): installUI, multiAnswer, sizedDialog, confirmUI, newFadeScroll(), ask(), diffText(), promptBody() (+12 more)

### Community 83 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 84 - "serveWebSocket"
Cohesion: 0.17
Nodes (11): configureWebSocket(), parseResize(), readResizeLoop(), sameOrigin(), serveWebSocket(), TestParseResize(), TestSameOrigin(), TestSnapshotHubSingleViewerAndCoalescing() (+3 more)

### Community 85 - "reloadOnce"
Cohesion: 0.04
Nodes (80): CheckEBPF(), buildGuards(), configureDaemonLogging(), drainEphemeral(), loadDaemonConfig(), lockOneRoot(), lockRootRecovering(), makeReloadHandler() (+72 more)

### Community 86 - "inode_dev"
Cohesion: 0.09
Nodes (35): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+27 more)

### Community 87 - "loginServer"
Cohesion: 0.08
Nodes (25): markReady(), markReadyWithLogin(), notifySystemdReady(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir() (+17 more)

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
Cohesion: 0.06
Nodes (54): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, ParseAllowEnv(), parseLaunchRule(), EncodeLaunchRules() (+46 more)

### Community 92 - "mutedText"
Cohesion: 0.07
Nodes (43): filesPage, newLogo(), newBinaryList(), newBinaryRow(), newCheck(), newCheckGroup(), newRadioGroup(), newSelect() (+35 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 94 - "README.md"
Cohesion: 0.30
Nodes (4): Daemon configuration, Events, Flags, monitor: see what touches a path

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

### Community 100 - "os.FileInfo"
Cohesion: 0.19
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 101 - "os.File"
Cohesion: 0.08
Nodes (36): fdPath(), notFUSE(), openAnchoredRoot(), openOrMakeDir(), pinAnchored(), checkFreshDir(), fileID(), openBunTmp() (+28 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "hashCache"
Cohesion: 0.13
Nodes (17): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, BinaryStat, DurableStat, HashCache (+9 more)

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
Cohesion: 0.15
Nodes (16): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), WithSuspectsFrom() (+8 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "buildTrustedSet"
Cohesion: 0.14
Nodes (17): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+9 more)

### Community 111 - "dialLiveSession"
Cohesion: 0.06
Nodes (38): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), applyEdit(), checkAndApply() (+30 more)

### Community 112 - "Monitor"
Cohesion: 0.18
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 113 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 115 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 116 - "openFileVaultWithMasterKey"
Cohesion: 0.17
Nodes (15): deriveFileVaultSubkey(), newFileVaultAEAD(), openFileVault(), openFileVaultWithMasterKey(), sealFileVault(), sealFileVaultWithMasterKey(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated() (+7 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "watchSet"
Cohesion: 0.19
Nodes (8): isSymlink(), newWatchSet(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 123 - "runView"
Cohesion: 0.08
Nodes (11): logGrid, logLine, runView, stageItem, stageState, asset(), coloredIcon(), logRow() (+3 more)

### Community 124 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "installedFacultatives"
Cohesion: 0.20
Nodes (13): addedResources(), TestAddedResourcesSkipsAlreadyGuardedSSH(), installedFacultatives(), isInsidePath(), CoveredPaths(), PathCovered(), TestPathCovered(), gitCredentialHelpers() (+5 more)

### Community 127 - "Resource"
Cohesion: 0.04
Nodes (46): ownerPaths(), refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), buildOneGuard(), ensureRecoverySidecar(), systemPatterns(), systemRule() (+38 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "github.com/spf13/cobra.Command"
Cohesion: 0.07
Nodes (40): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+32 more)

### Community 130 - "installPage"
Cohesion: 0.07
Nodes (23): actionGate, binSource, handCheck, installAction, installedBinary, InstallMode, installPage, InstallRequest (+15 more)

### Community 131 - "liveSession"
Cohesion: 0.21
Nodes (10): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), eventsLabel(), forwardBinaries(), holdForward(), normalizedEvents() (+2 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Limitations"
Cohesion: 0.09
Nodes (32): deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), Already-running processes, Binaries you can write, Commands that stop working (+24 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 139 - "safeio.go"
Cohesion: 0.16
Nodes (23): rcTarget, TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), appendRCBlock(), createOwned(), ensureLastRCBlock(), ensureRCBlock() (+15 more)

### Community 142 - "secretJudge"
Cohesion: 0.16
Nodes (9): secretJudge, SecretScope, SecretMatch, SecretService, parseSecretMatch(), SecretAnchor(), TestSecretMatch(), LiveGuardAt() (+1 more)

### Community 143 - "Recorder"
Cohesion: 0.10
Nodes (20): Classify(), drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+12 more)

### Community 144 - "Vault"
Cohesion: 0.18
Nodes (13): encryptDirectories(), secureResources(), verifyEncryptionState(), confirmRunPrereq(), resolveFilesystemPrereqs(), askEncryption(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestVerifyEncryptionStateSkipsPortAnchors() (+5 more)

### Community 145 - "currentSession"
Cohesion: 0.12
Nodes (20): invokingIDs(), readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), CopyToClipboard(), credential() (+12 more)

### Community 146 - ".run"
Cohesion: 0.18
Nodes (6): peerCred(), TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 147 - "downloadFile"
Cohesion: 0.24
Nodes (7): downloadFile(), downloadReleaseFiles(), fetchRelease(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleaseByTag(), progressReader

### Community 148 - "changelog_test.go"
Cohesion: 0.17
Nodes (15): newChangelogModel(), showChangelog(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText() (+7 more)

### Community 149 - "update_test.go"
Cohesion: 0.08
Nodes (22): fetchReleases(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor(), TestFetchReleases(), TestFetchReleasesHTTPError() (+14 more)

### Community 150 - "CheckBPFLSM"
Cohesion: 0.17
Nodes (13): CheckBPFLSM(), confirmMasterKeyOverwrite(), runBPFCheck(), runGenKey(), runOneShotMode(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation() (+5 more)

### Community 152 - "ConfinedEntry"
Cohesion: 0.13
Nodes (29): binaryVerifyState, HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared(), hashPathShared(), HashStats() (+21 more)

### Community 154 - "IntegrationSuite"
Cohesion: 0.08
Nodes (15): guardBinaryFlag(), infraContainerPaths(), netMonitorEvent, IntegrationSuite, IntegrationSuite, IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount() (+7 more)

### Community 156 - "recoverFileInPlace"
Cohesion: 0.35
Nodes (11): classifyRegularFileTarget(), clearRecovery(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), recoverFileInPlace(), rejectSidecarSymlink(), stageRecovery(), TestEnsureRecoverySidecarPlaceholder() (+3 more)

### Community 157 - ".judgeProcess"
Cohesion: 0.24
Nodes (9): codeVouched(), isTraced(), loaderEnv(), readMountDevs(), roFor(), TestCodeVouched(), TestLoaderEnv(), fileFacts (+1 more)

### Community 158 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.11
Nodes (25): placedWalk, treeJudge, FirstOnBtrfs(), OnBtrfs(), SuperblockDev(), TestSuperblockDevMatchesStatOffBtrfs(), confineBelow(), inUserHome() (+17 more)

### Community 159 - "time.Time"
Cohesion: 0.24
Nodes (6): LockedError, sweepID, sweepMemo, Progress, Seen, dirEntry

### Community 162 - "procstats.go"
Cohesion: 0.30
Nodes (9): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+1 more)

### Community 163 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 164 - "selection_test.go"
Cohesion: 0.16
Nodes (21): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+13 more)

### Community 165 - "headless/headless.go"
Cohesion: 0.23
Nodes (10): stagedBinary, hashFile(), hashReader(), stageRelease(), Check(), CheckGUI(), inspect(), buildTiny() (+2 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (56): daemonPage, fakeLink, homePage, pageDef, pageID, reel, resizeWatch, runHost (+48 more)

### Community 167 - "openLedger"
Cohesion: 0.24
Nodes (12): ConfirmGiven(), ConfirmPending(), Inspect(), Pending(), stillHolds(), openLedger(), TestConfirmGivenNeedsTheReviewedContent(), TestConfirmPendingNeverOpensALineTheLedgerDoesNotRefuse() (+4 more)

### Community 168 - "wire.go"
Cohesion: 0.26
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 169 - "SanitizeText"
Cohesion: 0.08
Nodes (19): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), scriptIdentity(), homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs(), formatElapsed(), orNone() (+11 more)

### Community 170 - "io/fs.FileInfo"
Cohesion: 0.20
Nodes (14): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+6 more)

### Community 171 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 172 - "update/update.go"
Cohesion: 0.11
Nodes (39): installHooks(), releaseBuild(), Run(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf() (+31 more)

### Community 173 - "changelog.go"
Cohesion: 0.23
Nodes (18): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+10 more)

### Community 174 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 175 - "debouncer"
Cohesion: 0.29
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 176 - "sources_test.go"
Cohesion: 0.38
Nodes (4): newSources(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar()

### Community 177 - "maintainer/plan.go"
Cohesion: 0.23
Nodes (18): isWhiteout(), opaque(), pathByte(), pathRecord(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent() (+10 more)

### Community 178 - "run.go"
Cohesion: 0.11
Nodes (19): TestGeneratedLibraryBlockRoundTrips(), rootOwnedInode(), rootOwnedSafe(), SystemTrusted(), systemTool(), planFrom(), newStage(), Run() (+11 more)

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
Cohesion: 0.18
Nodes (9): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+1 more)

### Community 190 - "NewEventFanout"
Cohesion: 0.22
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 191 - "WithBottomBar"
Cohesion: 0.13
Nodes (14): askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), TestProgressReader(), TestExistingEncryptedDirsNilPaths(), TestExistingEncryptedDirsSkipsPlain() (+6 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "catalogRefresher"
Cohesion: 0.28
Nodes (4): drain(), newCatalogRefresher(), readEvents(), catalogRefresher

### Community 194 - "daemon.conf reference"
Cohesion: 0.14
Nodes (14): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `lib_binary`, `lib_dir` (+6 more)

### Community 195 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 196 - "classify"
Cohesion: 0.19
Nodes (12): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+4 more)

### Community 197 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 199 - "watchPattern"
Cohesion: 0.33
Nodes (7): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), watchPattern, `[inspectors]`

### Community 200 - "DumpHook"
Cohesion: 0.24
Nodes (5): logHook, formatEntry(), sortedKeys(), sortStrings(), DumpHook

### Community 201 - "runMonitor"
Cohesion: 0.12
Nodes (19): DrainUntilSignal(), BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag() (+11 more)

### Community 202 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 203 - ".apply"
Cohesion: 0.12
Nodes (9): Prereq, Apply(), ProgressFunc, applier, fakeVault, ledgerOps, PlannedBinary, Store (+1 more)

### Community 204 - "filevault_test.go"
Cohesion: 0.32
Nodes (16): looksLikeFileVaultRecord(), inode(), TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestUnlockFileInPlaceRecoversFromInterruptedTransform(), TestUnlockFileInPlaceWrongKeyFails(), TestUnlockLockFileInPlacePreservesInode() (+8 more)

### Community 205 - "testLimiter"
Cohesion: 0.43
Nodes (8): gateEvent(), TestGateLogLimiterFlushesOnShutdown(), TestGateLogLimiterFoldsAcrossThreadsAndPids(), TestGateLogLimiterFoldsReadRepeats(), TestGateLogLimiterKeysOnTarget(), TestGateLogLimiterNeverFoldsWhatMatters(), testLimiter(), TestNoLogMetadataBlocks()

### Community 206 - "monitor"
Cohesion: 0.06
Nodes (39): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+31 more)

### Community 207 - "RunWith"
Cohesion: 0.36
Nodes (7): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), Mode, Request

### Community 209 - "`[watch <path>]`"
Cohesion: 0.25
Nodes (8): Installer placeholder, `[narrow <path>]`, `need_encryption`, `[readable <path>]`, `runtime:`, `scoped_binary`, `watch:`, `[watch <path>]`

### Community 210 - "decodeFrame"
Cohesion: 0.32
Nodes (3): TestReadFrame(), decodeFrame(), readFrame()

### Community 211 - "EventType"
Cohesion: 0.07
Nodes (19): selfEventsFor(), snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+11 more)

### Community 213 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 214 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 216 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 220 - "Parse"
Cohesion: 0.06
Nodes (46): logRefreshChange(), sameConfig(), swapFile(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad() (+38 more)

### Community 221 - "rcUser"
Cohesion: 0.14
Nodes (37): BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), applyRC(), bunTargets(), EnsureAddKeysToAgent(), EnsureBunLauncherEnv(), EnsureBunTmpDir() (+29 more)

### Community 223 - "go_pkg_strings"
Cohesion: 0.09
Nodes (23): tempJournalRow, Progress, User, invalidPassword, recordTick, linkedFile, argvMatch, launchRule (+15 more)

### Community 224 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "DiscoverInfraBinaries"
Cohesion: 0.33
Nodes (6): DiscoverInfraBinaries(), infraFromRunning(), runningExecutables(), pathIsRunning(), TestDiscoverInfraBinaries(), TestInfraFromRunning()

### Community 227 - "`[launch_rules]`"
Cohesion: 0.40
Nodes (5): `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[launch_rules]`, refuses()

### Community 228 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 229 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 231 - "FindDaemonProcesses"
Cohesion: 0.11
Nodes (19): anyDaemonRunning(), probeSystem(), Check(), collectDiagnostics(), readSysctl(), requireKernel51(), bpfLsmListed(), CheckBPFLSM() (+11 more)

### Community 232 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 234 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "GenerateConf"
Cohesion: 0.03
Nodes (121): appendSectionsAndEdit(), TestDiffMergePreservesExistingAndParses(), collectFilesystemPrereqs(), editConfig(), libraryBlocksFromCandidates(), runConfigEditor(), sectionsFromCandidates(), sharedSection() (+113 more)

### Community 245 - "DeployInstalledBinary"
Cohesion: 0.08
Nodes (34): installGUI(), buildBinaryIfNeeded(), installBinaryOnly(), installServices(), mustCwd(), removeSessionHooks(), revertSystemFiles(), RemoveLoginDropIn() (+26 more)

### Community 254 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 259 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 267 - "watchGroup"
Cohesion: 0.06
Nodes (70): scopedRule, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine() (+62 more)

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 725 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **50 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `go_pkg_strings`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `absPath` be split into smaller, more focused modules?**
  _Cohesion score 0.04114071996259935 - nodes in this community are weakly interconnected._
- **Why does `fileEditModel` connect `fileEditModel` to `fileedit_symlink_test.go`, `github.com/charmbracelet/bubbles/textarea.Model`, `github.com/charmbracelet/bubbletea.Cmd`, `vaultfs.go`, `Finder`, `fileedit_model_test.go`, `go_pkg_strings`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._
- **Should `install/catalog_test.go` be split into smaller, more focused modules?**
  _Cohesion score 0.03291414376649589 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `time.Duration`, `secret_probe/main.go`, `Installation`?**
  _High betweenness centrality (0.018) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._