# Graph Report - app-listener  (2026-12-18)

## Corpus Check
- 620 files · ~1,892,538 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8110 nodes · 39102 edges · 254 communities (211 shown, 43 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3395 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `a9d0b846`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Guard
- os.File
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
- runView
- openBunTmp
- github.com/charmbracelet/bubbles/textarea.Model
- IntegrationSuite
- guard_trust.bpf.c
- navItem
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- auth.go
- LaunchRule
- guard.bpf.c
- sync.Mutex
- collectDeletePlan
- loginServer
- golang.org/x/sys/unix.Stat_t
- .showSized
- NetGuardEvent
- CheckBPFLSM
- GuardInodeKey
- picker
- SelectOrphans
- Pulse
- Message
- controlServer
- CandidateDir
- secret_probe/main.go
- IntegrationSuite
- absPath
- monitorUnitTest
- find.go
- fileedit_model_test.go
- IntegrationSuite
- stdio
- editView
- fadeScroll
- guardModel
- daemon/daemon.go
- Client
- watchGroup
- Config
- .apply
- FileTarget
- protectedPage
- engine
- BrowserPolicy
- journal
- Run
- inode_dev
- wm_test.go
- Network
- codeedit.go
- ConfinedEntry
- auditGroupCoverage
- rcUser
- liveSession
- watchSet
- update_test.go
- GenerateConf
- string
- bpfstats/main.go
- Open
- codecheck/main.go
- githubRelease
- dialLiveSession
- wait
- Recorder
- op
- Parse
- os.FileMode
- NetworkMonitorRepository
- recordFlow
- feed.go
- .filterEvent
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- policyEditor
- EventType
- launch_probe.c
- README.md
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- FileEvent
- updatePage
- buildOneGuard
- Well-known bypass classes
- LockdownStatus
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- vaultfs_test.go
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- bufio.Reader
- IntegrationSuite
- render.go
- daemon.conf reference
- IntegrationSuite
- UI
- compileGlobNames
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- .TestRecord_GuardParity
- RefreshSection
- WebSocket /ws client
- time.Duration
- install.sh
- SanitizeText
- time.Time
- make test-integration (rootful Docker suite)
- IntegrationSuite
- sources
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- Existing
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- catalogRefresher
- serve.go
- highlight_test.go
- IntegrationSuite
- Ledger
- pinstate_test.go
- io.Writer
- classify
- Active
- fakeStore
- Monitor
- IntegrationSuite
- RunCmd
- Gate
- maintainerKeeper
- AdmitSelfInHandover
- Installation
- backend_test.go
- graphify-refresh.sh
- layout.go
- installPage
- IntegrationSuite
- buildTrustedSet
- github.com/spf13/cobra.Command
- shell
- Limitations
- releaseAssets
- newTestTarget
- New
- session
- deploy
- NetEventType
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- planUpdaters
- gatelog.go
- go_pkg_strings
- parseDaemonEvents
- KernelDev
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- tempGrantSetup
- runNetworkGuard
- Self-updating apps and the catalog
- net_tester/main.go
- wire.go
- os.FileInfo
- guardLSMHooks
- runMode
- kernel-prof.sh
- eventUnitTest
- pathCache
- .populateWatchInodes
- DaemonEvent
- IntegrationSuite
- hashCache
- mountTable
- monitor
- IntegrationSuite
- BinaryEntry
- inodeChain
- .eventTypeAllowed
- WithSuspectsFrom
- changelog_test.go
- unix_connect.c
- IntegrationSuite
- bleedLayout
- dialog_test.go
- runMonitor
- lockAndDeprovision
- IntegrationSuite
- .runEditorHarness
- TestCleanRel
- sshConfigScan
- edit-protected
- supersede_probe.c
- plan_test.go
- inspector_probe.c
- NewEventFanout
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- browserPolicy
- RootPlacedName
- bpfLsmListed
- VouchedDevs
- github.com/google/fscrypt/actions.Context
- Troubleshooting
- newTestSession
- RunWith
- fileedit_symlink_test.go
- IntegrationSuite
- IntegrationSuite
- PlanDaemonUnitUpdate
- uninstallAll
- app-listener documentation
- Development
- RunWith
- network monitor: see what a program talks to
- monitor: see what touches a path
- downloadAndVerify
- fakeDeleteVault
- .admitGated

## God Nodes (most connected - your core abstractions)
1. `Config` - 172 edges
2. `Guard` - 126 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 111 edges
5. `Load()` - 109 edges
6. `shell` - 97 edges
7. `IntegrationSuite` - 83 edges
8. `writeConfig()` - 83 edges
9. `fileEditModel` - 77 edges
10. `Resource` - 71 edges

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

## Communities (254 total, 43 thin omitted)

### Community 0 - "Guard"
Cohesion: 0.05
Nodes (25): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), exeRow, rootHandle, supersededBinary, tempMaskOp (+17 more)

### Community 1 - "os.File"
Cohesion: 0.04
Nodes (72): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), heldRole, VettedInode, Multicall, MulticallKind (+64 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "Vault"
Cohesion: 0.15
Nodes (16): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), isFileVaultCiphertext(), isRegularFileTarget(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr() (+8 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (94): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+86 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.07
Nodes (20): recordTickCmd(), recordModel, listenForDaemonEvents(), tickDaemonStats(), listenForGuardEvents(), tickGuardStats(), syncViewport(), listenForNetEvents() (+12 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (23): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+15 more)

### Community 9 - "mkdirs"
Cohesion: 0.11
Nodes (42): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+34 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.12
Nodes (9): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, IntegrationSuite, IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent() (+1 more)

### Community 11 - "GuardEvent"
Cohesion: 0.04
Nodes (35): ensurePinStateFilePlaceholder(), ensurePlaceholder(), writeInPlace(), bootstrapSelfProtectPlaceholders(), readTempJournal(), stripTempJournal(), TestTempJournalRoundTripInPlace(), writeTempJournal() (+27 more)

### Community 12 - "mutedText"
Cohesion: 0.08
Nodes (40): filesPage, multiAnswer, panel, recordForm, newLogo(), newBinaryList(), newBinaryRow(), newCheck() (+32 more)

### Community 13 - "runView"
Cohesion: 0.05
Nodes (19): daemonPage, daemonState, logGrid, logHook, logLine, runHost, runView, journalLine() (+11 more)

### Community 14 - "openBunTmp"
Cohesion: 0.20
Nodes (12): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), TestOpenBunTmp_ReplacesUnvettedDir(), TestOpenBunTmp_SymlinkReplacedTargetUntouched() (+4 more)

### Community 15 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.12
Nodes (12): pos, span, diffModel, editorModel, Finder, Highlighter, cursorPos(), Selection (+4 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.09
Nodes (7): IntegrationSuite, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "navItem"
Cohesion: 0.03
Nodes (18): appTheme, clickPanel, iconTileRenderer, navItem, navItemRenderer, panelRenderer, pillRenderer, tabButton (+10 more)

### Community 19 - "fileEditModel"
Cohesion: 0.07
Nodes (14): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), IsOctalMode(), ParseMode() (+6 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (59): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+51 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (29): newControlManager(), startControlManager(), makeReloadHandler(), controlManager, fakeDaemon, Resource, materializeNarrowGroup(), narrowInLockedVault() (+21 more)

### Community 23 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 24 - "LaunchRule"
Cohesion: 0.09
Nodes (39): ShortOpts, argvEntry, LaunchRule, EncodeLaunchRules(), KeywordRefused(), asciiLower(), canonLaunchRules(), TestShortWithRuleSharesNoSet() (+31 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "sync.Mutex"
Cohesion: 0.05
Nodes (23): argvMatches, refusedReplacements, tempGrant, trustRows, deleteResKeys(), setSupersedeTrust(), liveTrust(), loadPinnedExeMaps() (+15 more)

### Community 27 - "collectDeletePlan"
Cohesion: 0.07
Nodes (44): applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptTargets(), decryptWithBar(), dropNestedRoots(), isStrictlyInside(), libraryBlockName() (+36 more)

### Community 28 - "loginServer"
Cohesion: 0.08
Nodes (24): markReadyWithLogin(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir(), plantSentinel() (+16 more)

### Community 29 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.16
Nodes (16): placedWalk, treeJudge, confineBelow(), inUserHome(), GlobSystemPlaced(), placedDir(), placedEntry(), placedFileStat() (+8 more)

### Community 30 - ".showSized"
Cohesion: 0.08
Nodes (16): binaryList, installUI, sizedDialog, TrustDone, scrollable(), selectable(), showErrorDialog(), fadeScrollOf() (+8 more)

### Community 31 - "NetGuardEvent"
Cohesion: 0.11
Nodes (18): snapNetGuard, NetGuardEvent, NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), NewNetworkMonitorUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo() (+10 more)

### Community 32 - "CheckBPFLSM"
Cohesion: 0.22
Nodes (10): CheckBPFLSM(), confirmMasterKeyOverwrite(), runBPFCheck(), runGenKey(), runOneShotMode(), ensureMasterKey(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 33 - "GuardInodeKey"
Cohesion: 0.05
Nodes (52): fdStat, inodeBatchFn, rootSlot, physicalParent(), slotOf(), statAt(), statFD(), slotFixture() (+44 more)

### Community 34 - "picker"
Cohesion: 0.09
Nodes (21): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, TestSearchTreeFollowsNoSymlink(), errText() (+13 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.30
Nodes (13): appProtectorSet(), isAppProtector(), orphanedPolicies(), orphanedProtectors(), SelectOrphans(), appProtector(), foreignProtector(), policy() (+5 more)

### Community 36 - "Pulse"
Cohesion: 0.25
Nodes (7): New(), recv(), TestSubDeliversMissedTickLate(), TestSubFiresEveryPeriod(), TestSubscribeDoesNotFireImmediately(), Pulse, Sub

### Community 37 - "Message"
Cohesion: 0.09
Nodes (16): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), fetchConfig(), holdForward(), pingInterval(), File (+8 more)

### Community 38 - "controlServer"
Cohesion: 0.16
Nodes (10): authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor, controlServer (+2 more)

### Community 39 - "CandidateDir"
Cohesion: 0.04
Nodes (64): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), inHome(), entryWriters(), reserveChain(), symlinkTargetGlob(), underResource(), TestUncoveredCandidates() (+56 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.05
Nodes (14): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+6 more)

### Community 44 - "find.go"
Cohesion: 0.11
Nodes (28): findButton, findAll(), lowerRunes(), NewFinder(), newFindInput(), overlay(), runesEqual(), findEditor() (+20 more)

### Community 45 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 46 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "editView"
Cohesion: 0.08
Nodes (16): codeEntry, editView, handButton, Entry, handCursorsOn(), showConfirm(), showCustomConfirm(), showDialog() (+8 more)

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (30): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+22 more)

### Community 50 - "guardModel"
Cohesion: 0.06
Nodes (33): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+25 more)

### Community 51 - "daemon/daemon.go"
Cohesion: 0.18
Nodes (29): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+21 more)

### Community 52 - "Client"
Cohesion: 0.10
Nodes (14): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+6 more)

### Community 53 - "watchGroup"
Cohesion: 0.05
Nodes (76): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+68 more)

### Community 54 - "Config"
Cohesion: 0.03
Nodes (131): startCatalogRefresh(), resolveInspectors(), TestResolveInspectorsKeepsOnlyAdmitted(), allowedEnv(), homeEnv(), TestAllowedEnvKeepsOnlyRootPlaced(), TestHomeEnvAllowsEachUsersOwnDirs(), startMaintainers() (+123 more)

### Community 55 - ".apply"
Cohesion: 0.11
Nodes (10): confirmRunPrereq(), Prereq, Apply(), ProgressFunc, applier, fakeVault, ledgerOps, PlannedBinary (+2 more)

### Community 56 - "FileTarget"
Cohesion: 0.12
Nodes (13): guardPill(), newActivity(), Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec() (+5 more)

### Community 57 - "protectedPage"
Cohesion: 0.05
Nodes (24): backendLink, checkGrid, configView, forwardForm, forwardView, handCheck, protectedPage, recordReview (+16 more)

### Community 58 - "engine"
Cohesion: 0.04
Nodes (33): engine, portOwner, resInfo, taintOwner, TestTieRank(), dropAgentRole(), releasedRootOf(), ReleaseUnixRolesWithin() (+25 more)

### Community 59 - "BrowserPolicy"
Cohesion: 0.24
Nodes (13): browserPolicyLabel(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies() (+5 more)

### Community 60 - "journal"
Cohesion: 0.15
Nodes (7): fakeEngines, fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 61 - "Run"
Cohesion: 0.33
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 62 - "inode_dev"
Cohesion: 0.09
Nodes (35): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+27 more)

### Community 63 - "wm_test.go"
Cohesion: 0.06
Nodes (41): invokingIDs(), restoreSessionEnv(), detectWM(), CopyToClipboard(), credential(), currentSession(), sessionEnv(), AncestorEnv() (+33 more)

### Community 64 - "Network"
Cohesion: 0.09
Nodes (14): netGuardPill(), NetworkGuardRepository, newExeResolver(), guardRow(), clonePolicy(), NetEngines, NetExtra, NetPolicy (+6 more)

### Community 65 - "codeedit.go"
Cohesion: 0.18
Nodes (28): class, classOf(), column(), dedent(), Edit(), leadingIndent(), lines(), moveTo() (+20 more)

### Community 66 - "ConfinedEntry"
Cohesion: 0.15
Nodes (28): markReady(), notifySystemdReady(), confirmUserPlaced(), forwardCheck(), ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes() (+20 more)

### Community 67 - "auditGroupCoverage"
Cohesion: 0.22
Nodes (11): auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths(), relOrPath() (+3 more)

### Community 68 - "rcUser"
Cohesion: 0.11
Nodes (47): TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), bunTargets(), EnsureAddKeysToAgent() (+39 more)

### Community 69 - "liveSession"
Cohesion: 0.26
Nodes (8): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), eventsLabel(), forwardBinaries(), normalizedEvents(), runForward(), liveSession

### Community 70 - "watchSet"
Cohesion: 0.14
Nodes (13): addSystemBinary(), catalogPatterns(), catalogWatchPlan(), isSymlink(), newWatchSet(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors(), fakeInotify (+5 more)

### Community 71 - "update_test.go"
Cohesion: 0.11
Nodes (17): parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFilterChannel(), testKeyPair(), TestNewerThanInstalled(), TestNewerThanInstalledAcrossTagFormats() (+9 more)

### Community 72 - "GenerateConf"
Cohesion: 0.06
Nodes (56): TestDiffMergePreservesExistingAndParses(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic() (+48 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "Open"
Cohesion: 0.12
Nodes (23): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+15 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "githubRelease"
Cohesion: 0.25
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+9 more)

### Community 78 - "dialLiveSession"
Cohesion: 0.06
Nodes (33): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), putConfig(), requireRoot() (+25 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 80 - "Recorder"
Cohesion: 0.11
Nodes (21): Target, newBinary(), drain(), Recorder, Target, monitorTargets(), newRecorder(), opNames() (+13 more)

### Community 81 - "op"
Cohesion: 0.14
Nodes (18): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+10 more)

### Community 82 - "Parse"
Cohesion: 0.04
Nodes (67): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+59 more)

### Community 83 - "os.FileMode"
Cohesion: 0.06
Nodes (48): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), TestDaemonUnitWithMetadataOutput(), dupFD(), installFileAs() (+40 more)

### Community 84 - "NetworkMonitorRepository"
Cohesion: 0.15
Nodes (5): runHeadless(), ProtocolString(), NetworkMonitorRepository, NetworkMonitorUseCase, StreamUseCase

### Community 85 - "recordFlow"
Cohesion: 0.06
Nodes (42): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+34 more)

### Community 87 - "feed.go"
Cohesion: 0.06
Nodes (43): TestForwardFlagSurface(), actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction (+35 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "policyEditor"
Cohesion: 0.08
Nodes (21): handCheckGroup, handRadioGroup, handSelect, netGuardTab, policyEditor, policyHooks, policyTab, handCursor() (+13 more)

### Community 92 - "EventType"
Cohesion: 0.07
Nodes (27): selfEventsFor(), bpfGuardEvent, BusClient, EventType, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), AttestBusClient(), busClientKey() (+19 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "NetGuard"
Cohesion: 0.09
Nodes (13): PumpRingbuf(), reasonText(), eventTypeKey(), mcNameKey(), statInodeKey(), judgePasses(), parseProcs(), TestJudgePasses() (+5 more)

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

### Community 100 - "updatePage"
Cohesion: 0.15
Nodes (13): anyDaemonRunning(), installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), boolIndex() (+5 more)

### Community 101 - "buildOneGuard"
Cohesion: 0.07
Nodes (40): DrainUntilSignal(), buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), newSelfGuards(), startSelfGuard() (+32 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "vaultfs_test.go"
Cohesion: 0.09
Nodes (26): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent(), Open(), sameOwner(), inodeOf() (+18 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.17
Nodes (9): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), btrfsTypes(), TestBtrfsLayoutFromNestedMembers() (+1 more)

### Community 110 - "bufio.Reader"
Cohesion: 0.12
Nodes (17): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+9 more)

### Community 112 - "render.go"
Cohesion: 0.12
Nodes (15): lineStyles, viewportState, fg(), baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces() (+7 more)

### Community 113 - "daemon.conf reference"
Cohesion: 0.08
Nodes (24): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+16 more)

### Community 115 - "UI"
Cohesion: 0.11
Nodes (8): cancelUI, confirmUI, deleteUI, TestEditTextMapsUICancel(), Confirm(), Question, UI, recordUI

### Community 116 - "compileGlobNames"
Cohesion: 0.17
Nodes (9): GlobChild, statFunc, compileGlobNames(), globText(), resolveBits(), resolveChildren(), statKey(), TestCompileGlobNames_RepeatedPatternOrsBits() (+1 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 121 - "RefreshSection"
Cohesion: 0.05
Nodes (62): NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, SplitScopedBinary(), IsScript(), TestIsScript() (+54 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "time.Duration"
Cohesion: 0.14
Nodes (11): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer, procStats, statsSample, duration(), cpuTime() (+3 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "SanitizeText"
Cohesion: 0.04
Nodes (54): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), backingDeviceUnion(), buildGuards(), drainEphemeral() (+46 more)

### Community 127 - "time.Time"
Cohesion: 0.18
Nodes (9): LockedError, sweepID, sweepMemo, InstallCert, ReadInstallCert(), Progress, OpenRegularNoFollow(), Seen (+1 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 130 - "sources"
Cohesion: 0.13
Nodes (11): lstatOf(), outsideHardlinks(), pathByte(), pathRecord(), TestPathRecord(), archiveMembers(), decompressed(), libDirDev() (+3 more)

### Community 131 - "testing.T"
Cohesion: 0.01
Nodes (205): plantBun(), TestOpenBunTmp_KeepsVettedDir(), newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload() (+197 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Existing"
Cohesion: 0.22
Nodes (6): existingSection(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.21
Nodes (5): drain(), newCatalogRefresher(), readEvents(), swapFile(), catalogRefresher

### Community 143 - "serve.go"
Cohesion: 0.09
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 144 - "highlight_test.go"
Cohesion: 0.17
Nodes (15): lexerFor(), NewHighlighter(), shebangLexer(), editSession(), sampleGo(), TestDaemonConfTokens(), TestGutterKeepsTextColumnAligned(), TestHighlighterColorsTokens() (+7 more)

### Community 145 - "IntegrationSuite"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.06
Nodes (29): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+21 more)

### Community 147 - "pinstate_test.go"
Cohesion: 0.08
Nodes (36): configureDaemonLogging(), loadDaemonConfig(), noteReloadedSettings(), resolveConfigPath(), runLockdown(), setConfinedHomes(), pinOwnerLikelyAlive(), readPinState() (+28 more)

### Community 148 - "io.Writer"
Cohesion: 0.12
Nodes (11): formatElapsed(), orNone(), printBinary(), printRecording(), TestProgressReader(), fyneLogFilter, bottomBar, newBottomBar() (+3 more)

### Community 149 - "classify"
Cohesion: 0.19
Nodes (14): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+6 more)

### Community 150 - "Active"
Cohesion: 0.18
Nodes (12): nextConfig(), runEditConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), EditText() (+4 more)

### Community 152 - "Monitor"
Cohesion: 0.17
Nodes (5): NewMonitor(), putBtrfsLayout(), RealFileEngines(), Monitor, watchedInode

### Community 154 - "RunCmd"
Cohesion: 0.06
Nodes (50): offerDaemonStart(), installGUI(), buildBinaryIfNeeded(), certifyInstall(), ensureInstalledBinary(), installBinaryOnly(), markInstallComplete(), prepareInstallation() (+42 more)

### Community 155 - "Gate"
Cohesion: 0.13
Nodes (8): userGate, connectionGone(), Gate, Scope, Listen(), TestConnectionGoneOnlyFromTheBus(), Bus, Judge

### Community 156 - "maintainerKeeper"
Cohesion: 0.20
Nodes (10): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp, maintainerKeeper (+2 more)

### Community 157 - "AdmitSelfInHandover"
Cohesion: 0.19
Nodes (18): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+10 more)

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
Nodes (26): actionGate, binaryRow, binSource, buttonCursor, iconTile, installAction, InstallMode, installPage (+18 more)

### Community 164 - "buildTrustedSet"
Cohesion: 0.21
Nodes (13): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+5 more)

### Community 165 - "github.com/spf13/cobra.Command"
Cohesion: 0.09
Nodes (35): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+27 more)

### Community 166 - "shell"
Cohesion: 0.05
Nodes (54): fakeLink, homePage, pageDef, pageID, reel, resizeWatch, shell, snapNet (+46 more)

### Community 167 - "Limitations"
Cohesion: 0.11
Nodes (20): TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations (+12 more)

### Community 168 - "releaseAssets"
Cohesion: 0.21
Nodes (13): archAssets(), assetsFor(), checkUpdatePreconditions(), guiAssetsFor(), resolveAssets(), sanityCheckBinary(), TestAssetsFor(), TestGUIAssetsFor() (+5 more)

### Community 169 - "newTestTarget"
Cohesion: 0.23
Nodes (16): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+8 more)

### Community 170 - "New"
Cohesion: 0.06
Nodes (56): askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), harnessSuite, classifyRegularFileTarget(), clearRecovery() (+48 more)

### Community 171 - "session"
Cohesion: 0.14
Nodes (7): peerCred(), TestReadFrame(), decodeFrame(), readFrame(), queued, senderQueue, session

### Community 172 - "deploy"
Cohesion: 0.22
Nodes (13): deploy(), deployGUI(), fetchGUI(), hasAsset(), InstalledGUIVersion(), InstalledVersion(), readInstalledVersion(), run() (+5 more)

### Community 173 - "NetEventType"
Cohesion: 0.08
Nodes (18): snapNetMonitor, NetEvent, NetEventType, eventsOrAll(), newNetEventChecks(), BinariesSummary(), TestBinariesSummary(), NetEventTypes() (+10 more)

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 178 - "planUpdaters"
Cohesion: 0.04
Nodes (49): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+41 more)

### Community 179 - "gatelog.go"
Cohesion: 0.24
Nodes (14): admitEvent(), foldable(), newGateLogLimiter(), targetProgram(), gateEvent(), TestGateLogLimiterFlushesOnShutdown(), TestGateLogLimiterFoldsAcrossThreadsAndPids(), TestGateLogLimiterFoldsReadRepeats() (+6 more)

### Community 180 - "go_pkg_strings"
Cohesion: 0.06
Nodes (69): atomicWriteAt(), writeAndSync(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent() (+61 more)

### Community 181 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 182 - "KernelDev"
Cohesion: 0.11
Nodes (26): BinaryStat, syncBusBrokers(), TagRelayBus(), binaryStatOf(), KernelDev(), StatBinary(), StatBinaryFile(), BtrfsDevices() (+18 more)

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

### Community 191 - "runNetworkGuard"
Cohesion: 0.23
Nodes (10): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), Mode (+2 more)

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 194 - "wire.go"
Cohesion: 0.19
Nodes (13): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), distinctDictKeys(), encodeWithSerial(), header(), sameDict(), sameEntries() (+5 more)

### Community 195 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 196 - "guardLSMHooks"
Cohesion: 0.22
Nodes (6): lsmHook, trustHook, guardLSMHooks(), TestCoredumpGateRequired(), TestGuardLSMHooksIoctlCompatOnlyWhenPresent(), TestSocketHooksAreRequired()

### Community 197 - "runMode"
Cohesion: 0.25
Nodes (15): runMode(), deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), Delete(), Find() (+7 more)

### Community 199 - "eventUnitTest"
Cohesion: 0.18
Nodes (7): BpfEvent, eventUnitTest, NetRecord, Cstr(), DecodeBpfEvent(), FormatAddr(), Ntohs()

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 202 - "DaemonEvent"
Cohesion: 0.11
Nodes (30): ServeConfig, UIDResolver, NewUIDResolver(), awaitStartupOrSignal(), catchLifecycleSignals(), hintUnguardedAgent(), newDaemonModel(), runDaemon() (+22 more)

### Community 204 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 205 - "mountTable"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - "BinaryEntry"
Cohesion: 0.08
Nodes (21): binaryVerifyState, deferredBinary, HashStore, keptEntries, sharedHashEntry, snapEngines, BinaryEntry, checkBtrfsKeys() (+13 more)

### Community 210 - "inodeChain"
Cohesion: 0.29
Nodes (12): inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), keyOf(), mkTree(), TestInodeChainDirIncludesItself(), TestInodeChainFollow() (+4 more)

### Community 211 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 212 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 213 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 217 - "dialog_test.go"
Cohesion: 0.45
Nodes (10): openPicker(), pickerTree(), shownNames(), TestPickerArrowHighlightsFolderEnterOpensIt(), TestPickerCtrlFFocusesSearch(), TestPickerFolderModeChoosesShownFolder(), TestPickerSearchFiltersFolder(), TestPickerSubfolderSearchPicksFile() (+2 more)

### Community 218 - "runMonitor"
Cohesion: 0.09
Nodes (28): BuildEBPFTargets(), CheckEBPF(), RawTarget, isSubDir(), MakeDisplayPaths(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag() (+20 more)

### Community 219 - "lockAndDeprovision"
Cohesion: 0.27
Nodes (7): deprovisionKind, classifyDeprovision(), classifyDeprovisionErr(), applyRawKeyPolicy(), isDeprovisionBusy(), isDeprovisionMissing(), lockAndDeprovision()

### Community 223 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 224 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "plan_test.go"
Cohesion: 0.21
Nodes (19): isWhiteout(), opaque(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent() (+11 more)

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "NewEventFanout"
Cohesion: 0.24
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 231 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 232 - "RootPlacedName"
Cohesion: 0.16
Nodes (14): RootPlacedName(), rootOnlyTree(), TestRootPlacedName(), userAssignable(), linkTarget(), newLinkView(), checkLink(), linkFixture() (+6 more)

### Community 233 - "bpfLsmListed"
Cohesion: 0.33
Nodes (7): bpfLsmListed(), CheckBPFLSM(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 234 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 235 - "github.com/google/fscrypt/actions.Context"
Cohesion: 0.40
Nodes (4): modifiedContextWithSource(), CleanOrphans(), listPolicies(), listProtectors()

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 237 - "newTestSession"
Cohesion: 0.50
Nodes (3): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity()

### Community 238 - "RunWith"
Cohesion: 0.50
Nodes (4): channelOf(), Latest(), RunWith(), TestRunWithRefusesConcurrentRun()

### Community 243 - "fileedit_symlink_test.go"
Cohesion: 0.36
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 247 - "PlanDaemonUnitUpdate"
Cohesion: 0.27
Nodes (10): confirmUnit(), ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits() (+2 more)

### Community 249 - "uninstallAll"
Cohesion: 0.18
Nodes (14): releaseBuild(), Run(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), TestRunWithRefusesConcurrentRun(), uninstallAll() (+6 more)

### Community 255 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 256 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 257 - "RunWith"
Cohesion: 0.21
Nodes (12): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+4 more)

### Community 261 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 262 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 269 - "downloadAndVerify"
Cohesion: 0.15
Nodes (18): installHooks(), staged(), downloadAndVerify(), downloadFile(), downloadReleaseFiles(), FetchLatest(), fetchPair(), fetchRelease() (+10 more)

### Community 274 - ".admitGated"
Cohesion: 0.14
Nodes (6): placedKey(), Caller, Role, placeableAttributes(), TestPlaceableAttributes(), withSchema()

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 733 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **43 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.029) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Guard` be split into smaller, more focused modules?**
  _Cohesion score 0.050505050505050504 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `os.File`, `GuardInodeKey`, `sync.Mutex`, `Pulse`, `buildOneGuard`, `guardUnitTest`, `GuardEvent`, `BinaryEntry`, `daemon/daemon.go`, `Resource`, `engine`, `loginServer`, `SanitizeText`, `time.Time`?**
  _High betweenness centrality (0.021) - this node is a cross-community bridge._
- **Should `os.File` be split into smaller, more focused modules?**
  _Cohesion score 0.03912448700410397 - nodes in this community are weakly interconnected._
- **Why does `shell` connect `shell` to `Network`, `picker`, `installPage`, `updatePage`, `dialog_test.go`, `mutedText`, `runView`, `op`, `navItem`, `go_pkg_strings`, `feed.go`, `FileTarget`, `protectedPage`, `policyEditor`, `time.Duration`, `.showSized`, `wm_test.go`?**
  _High betweenness centrality (0.013) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._