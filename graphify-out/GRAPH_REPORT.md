# Graph Report - app-listener  (2026-12-17)

## Corpus Check
- 604 files · ~1,875,826 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 7964 nodes · 37684 edges · 263 communities (206 shown, 57 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3297 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `d96bb444`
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
- procstats.go
- guardUnitTest
- mkdirs
- IntegrationSuite
- GenerateConf
- mutedText
- cursor.go
- globBuilder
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
- TrustGuard
- selection_test.go
- loginServer
- KernelDev
- FileTarget
- TestMonitorUseCaseLifecycle
- runGuard
- inodeChain
- picker
- SelectOrphans
- time.Duration
- Message
- controlServer
- CandidateDir
- secret_probe/main.go
- IntegrationSuite
- absPath
- monitorUnitTest
- github.com/charmbracelet/bubbles/textarea.Model
- fileedit_model_test.go
- IntegrationSuite
- stdio
- editView
- fadeScroll
- github.com/charmbracelet/bubbletea.Cmd
- daemon/daemon.go
- Client
- watchGroup
- Config
- .apply
- runView
- protectedPage
- GuardInodeKey
- User
- journal
- run.go
- exe_supersede.h
- parseGuardEvent
- BinaryEntry
- UI
- go_pkg_context
- os.FileInfo
- rcUser
- liveSession
- Finder
- update_test.go
- New
- string
- bpfstats/main.go
- go_pkg_time
- codecheck/main.go
- githubRelease
- editprotected.go
- wait
- time.Time
- maintainer/apply.go
- Parse
- PlanDaemonUnitUpdate
- NetEventType
- Monitor
- ReadInstallCert
- feed.go
- .filterEvent
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- policyEditor
- .objs
- launch_probe.c
- README.md
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- EventType
- updatePage
- buildOneGuard
- Well-known bypass classes
- ConfinedEntry
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- vaultfs_test.go
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- NetGuardEvent
- IntegrationSuite
- .posAt
- Vault
- IntegrationSuite
- daemon.conf reference
- reloadOnce
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- .TestRecord_GuardParity
- SetSectionWhitelist
- WebSocket /ws client
- net_tester/main.go
- install.sh
- binaryVetter
- buildTrustedSet
- make test-integration (rootful Docker suite)
- IntegrationSuite
- sources_test.go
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
- update/update.go
- IntegrationSuite
- Ledger
- secretJudge
- WithBottomBar
- classify
- New
- fakeStore
- fakeGuardRepo
- IntegrationSuite
- RunCmd
- controlManager
- maintainerKeeper
- uninstallAll
- Installation
- backend_test.go
- graphify-refresh.sh
- layout.go
- installPage
- IntegrationSuite
- fakeDaemon
- github.com/spf13/cobra.Command
- shell
- Limitations
- watchSet
- NewEventFanout
- watchPattern
- sync.Mutex
- planUpdaters
- newTestTarget
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- LibraryClosure
- pinstate_test.go
- go_pkg_strings
- parseDaemonEvents
- options.go
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- tempGrantSetup
- WithSuspectsFrom
- Self-updating apps and the catalog
- markReadyWithLogin
- wire.go
- IntegrationSuite
- .netIntegrityContainer
- find
- kernel-prof.sh
- browserPolicy
- pathCache
- OpenRegularNoFollow
- DaemonEvent
- downloadFile
- `[watch <path>]`
- mountTable
- monitor
- IntegrationSuite
- sshConfigScan
- gui/session.go
- .eventTypeAllowed
- guardLSMHooks
- unix_connect.c
- IntegrationSuite
- IntegrationSuite
- app-listener documentation
- github.com/stretchr/testify/suite.Suite
- newWatchSet
- IntegrationSuite
- os.FileMode
- fileedit_symlink_test.go
- monitor: see what touches a path
- edit-protected
- supersede_probe.c
- maintainer/plan.go
- inspector_probe.c
- hashFileShared
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- linkView
- changelog_test.go
- Troubleshooting
- loadDaemonConfig
- debouncer
- .runEditorHarness
- selfGuards
- inode_dev
- TestMain
- IntegrationSuite
- IntegrationSuite
- runNetworkMonitor
- Prereq
- bleedLayout
- RunWith
- Development
- network monitor: see what a program talks to

## God Nodes (most connected - your core abstractions)
1. `Config` - 164 edges
2. `Guard` - 126 edges
3. `Load()` - 107 edges
4. `absPath()` - 107 edges
5. `GuardInodeKey` - 98 edges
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

## Communities (263 total, 57 thin omitted)

### Community 0 - "Guard"
Cohesion: 0.05
Nodes (31): lockVaultFully(), unlockUnderGuard(), vaultOpUnderGuard(), vaultScan(), deferredBinary, GuardEvent, Mode, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted() (+23 more)

### Community 1 - "os.File"
Cohesion: 0.05
Nodes (58): heldRole, VettedInode, Multicall, MulticallKind, bunAutoloadsBunfig(), bunGraphFlags(), bunSection(), TestBunGraphFlags() (+50 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "Vault"
Cohesion: 0.11
Nodes (23): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr() (+15 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 8 - "guardUnitTest"
Cohesion: 0.06
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), addRecorder(), copySelf(), guardUnitTest, runTool(), walkEntries() (+14 more)

### Community 9 - "mkdirs"
Cohesion: 0.13
Nodes (39): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+31 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.21
Nodes (6): guardBinaryFlag(), infraContainerPaths(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 11 - "GenerateConf"
Cohesion: 0.07
Nodes (39): TestDiffMergePreservesExistingAndParses(), sectionsFromCandidates(), sharedSection(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic() (+31 more)

### Community 12 - "mutedText"
Cohesion: 0.07
Nodes (40): binaryList, filesPage, panel, newLogo(), newBinaryList(), newBinaryRow(), selectable(), newCheck() (+32 more)

### Community 13 - "cursor.go"
Cohesion: 0.08
Nodes (22): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+14 more)

### Community 14 - "globBuilder"
Cohesion: 0.07
Nodes (32): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+24 more)

### Community 15 - "recordFlow"
Cohesion: 0.09
Nodes (30): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), lines(), offerBackupDeletion(), pickBinaries() (+22 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.04
Nodes (15): appTheme, clickPanel, iconTileRenderer, navItem, navItemRenderer, panelRenderer, pillRenderer, tabBar (+7 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (12): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, dirEntry (+4 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (25): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), BPF_KRETPROBE() (+17 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.13
Nodes (55): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), startDaemon(), TestDaemonUseCaseConstructorMismatch(), TestDaemonUseCaseEventsMerged(), TestDaemonUseCaseGrantEditAccess() (+47 more)

### Community 22 - "Resource"
Cohesion: 0.06
Nodes (15): Resource, narrowInLockedVault(), ScriptsOf(), TestScriptsOf_NamesTheConfiguredLine(), GuardRepository, Vault, ConcurrencyLimit(), encryptionRootOf() (+7 more)

### Community 23 - "auth.go"
Cohesion: 0.11
Nodes (46): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+38 more)

### Community 24 - "LaunchRule"
Cohesion: 0.05
Nodes (67): binaryLaunchRules(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules(), ShortOpts, argvEntry (+59 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.06
Nodes (104): exe_refused(), add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), check_and_emit_args() (+96 more)

### Community 26 - "TrustGuard"
Cohesion: 0.05
Nodes (30): argvMatches, statFunc, trustHook, trustRows, checkBtrfsKeys(), ensureBtrfsLayout(), deleteFsDevices(), droppableFreed() (+22 more)

### Community 27 - "selection_test.go"
Cohesion: 0.25
Nodes (10): clipboardText(), setClipboard(), cellOf(), repeat(), selKey(), TestSelectionEditing(), TestSelectionLargeDelete(), TestSelectionMouseDrag() (+2 more)

### Community 28 - "loginServer"
Cohesion: 0.09
Nodes (20): hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount(), openUserRuntimeDir(), plantSentinel(), runtimePathsFor() (+12 more)

### Community 29 - "KernelDev"
Cohesion: 0.05
Nodes (53): BinaryStat, placedWalk, treeJudge, syncBusBrokers(), TagRelayBus(), binaryStatOf(), launchKey(), TestLaunchRulesFitTheKey() (+45 more)

### Community 30 - "FileTarget"
Cohesion: 0.14
Nodes (9): Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec(), overlaps(), stopPumped() (+1 more)

### Community 31 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.18
Nodes (12): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle(), TestMonitorUseCaseStartError() (+4 more)

### Community 32 - "runGuard"
Cohesion: 0.05
Nodes (47): DrainUntilSignal(), BuildEBPFTargets(), CheckBPFLSM(), CheckEBPF(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir() (+39 more)

### Community 33 - "inodeChain"
Cohesion: 0.09
Nodes (23): fdStat, rootHandle, rootSlot, inodeChain(), isProcFD(), openRoot(), physicalParent(), slotOf() (+15 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

### Community 36 - "time.Duration"
Cohesion: 0.13
Nodes (15): procStats, statsSample, duration(), formatClock(), cpuTime(), humanBytes(), rssBytes(), New() (+7 more)

### Community 37 - "Message"
Cohesion: 0.08
Nodes (16): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem (+8 more)

### Community 38 - "controlServer"
Cohesion: 0.10
Nodes (23): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+15 more)

### Community 39 - "CandidateDir"
Cohesion: 0.04
Nodes (74): symlinkTargetGlob(), TestUncoveredCandidates(), uncoveredCandidates(), addManualDirectories(), groupCandidates(), pickDirectories(), pickFromCandidates(), TestGroupCandidates() (+66 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.05
Nodes (11): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace(), IntegrationSuite, IntegrationSuite (+3 more)

### Community 43 - "monitorUnitTest"
Cohesion: 0.15
Nodes (4): sameInode(), dirTarget(), newMountTable(), monitorUnitTest

### Community 44 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.13
Nodes (23): class, pos, classOf(), column(), dedent(), Edit(), leadingIndent(), lines() (+15 more)

### Community 45 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (25): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChownFlow(), TestFileCreateAndDeleteFlow() (+17 more)

### Community 46 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "editView"
Cohesion: 0.13
Nodes (5): codeEntry, editView, handButton, Entry, fileSize()

### Community 49 - "fadeScroll"
Cohesion: 0.05
Nodes (30): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+22 more)

### Community 50 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.05
Nodes (38): recordTickCmd(), recordModel, formatGuardEventLine(), sanitizeTerminalText(), sanitizeTerminalTexts(), formatDecision(), listenForGuardEvents(), tickGuardStats() (+30 more)

### Community 51 - "daemon/daemon.go"
Cohesion: 0.17
Nodes (39): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+31 more)

### Community 52 - "Client"
Cohesion: 0.08
Nodes (16): formatElapsed(), orNone(), printBinary(), printRecording(), Client, fyneLogFilter, launch(), Start() (+8 more)

### Community 53 - "watchGroup"
Cohesion: 0.05
Nodes (70): scopedRule, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine(), applyConfigLine() (+62 more)

### Community 54 - "Config"
Cohesion: 0.04
Nodes (93): resolveInspectors(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), TestAllowedEnvKeepsOnlyRootPlaced() (+85 more)

### Community 55 - ".apply"
Cohesion: 0.14
Nodes (10): Apply(), DeleteBackup(), Outcome, ProgressFunc, TestDeleteBackupOnlyItsOwn(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 56 - "runView"
Cohesion: 0.07
Nodes (13): logGrid, logHook, logLine, runView, stageItem, stageState, journalLine(), TestJournalLine() (+5 more)

### Community 57 - "protectedPage"
Cohesion: 0.04
Nodes (23): backendLink, checkGrid, configView, forwardForm, forwardView, installUI, protectedPage, recordForm (+15 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (41): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), nextLabel() (+33 more)

### Community 59 - "User"
Cohesion: 0.06
Nodes (59): homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs(), browserPolicyLabel(), installBrowserPolicy(), bunEntryConfigured(), bunLaunchers(), bunLaunchersFor(), setupBunTmpdir() (+51 more)

### Community 60 - "journal"
Cohesion: 0.15
Nodes (6): fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal

### Community 61 - "run.go"
Cohesion: 0.38
Nodes (7): newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 62 - "exe_supersede.h"
Cohesion: 0.17
Nodes (18): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork(), exe_stamp_free() (+10 more)

### Community 63 - "parseGuardEvent"
Cohesion: 0.25
Nodes (9): bpfGuardEvent, decodeGuardEvent(), fsGateLabel(), parseGuardEvent(), processGateLabel(), TestDecodeGuardEventMatchesBinaryRead(), TestParseGuardEventCoredumpLabel(), TestParseGuardEventFsGateLabels() (+1 more)

### Community 64 - "BinaryEntry"
Cohesion: 0.07
Nodes (20): snapGuard, BinaryEntry, diffBinaries(), TestDiffBinaries(), netGuardPill(), entryOf(), EntryWithHash(), NetworkGuardRepository (+12 more)

### Community 65 - "UI"
Cohesion: 0.09
Nodes (19): nextConfig(), showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), confirmUI, EditText() (+11 more)

### Community 66 - "go_pkg_context"
Cohesion: 0.10
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 67 - "os.FileInfo"
Cohesion: 0.15
Nodes (12): auditEntry(), auditTree(), coveredByWatch(), relOrPath(), TestAuditTree(), TestWithin(), within(), entryOf() (+4 more)

### Community 68 - "rcUser"
Cohesion: 0.11
Nodes (47): rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), bunTargets(), EnsureAddKeysToAgent() (+39 more)

### Community 69 - "liveSession"
Cohesion: 0.26
Nodes (8): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), eventsLabel(), forwardBinaries(), normalizedEvents(), runForward(), liveSession

### Community 70 - "Finder"
Cohesion: 0.17
Nodes (18): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), overlay(), runesEqual() (+10 more)

### Community 71 - "update_test.go"
Cohesion: 0.08
Nodes (24): fetchReleases(), newerThanInstalled(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFetchReleaseByTag(), TestFetchReleases() (+16 more)

### Community 72 - "New"
Cohesion: 0.08
Nodes (31): diffModel, editorModel, New(), SetText(), TestBackspaceAndDeleteRemoveAnIndentStep(), TestCursorDoesNotBlink(), TestEditKeys(), TestEnterKeepsIndentation() (+23 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "go_pkg_time"
Cohesion: 0.04
Nodes (47): TestEveryInstallModeMapped(), Progress, User, fakeLink, multiAnswer, pageDef, textAnswer, TestIntegrationSuite() (+39 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "githubRelease"
Cohesion: 0.28
Nodes (14): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), latestTime(), newerThanStable() (+6 more)

### Community 78 - "editprotected.go"
Cohesion: 0.06
Nodes (33): auditAfterEdit(), auditFindings(), auditFindingsWithConfig(), reserveStdout(), runBackend(), dialLiveSession(), LiveModeAvailable(), applyEdit() (+25 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 80 - "time.Time"
Cohesion: 0.10
Nodes (23): LockedError, sweepID, sweepMemo, Target, newBinary(), drain(), Progress, Recorder (+15 more)

### Community 81 - "maintainer/apply.go"
Cohesion: 0.14
Nodes (16): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+8 more)

### Community 82 - "Parse"
Cohesion: 0.05
Nodes (45): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+37 more)

### Community 83 - "PlanDaemonUnitUpdate"
Cohesion: 0.24
Nodes (11): ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits(), TestShippedDaemonUnit() (+3 more)

### Community 84 - "NetEventType"
Cohesion: 0.07
Nodes (21): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), BinariesSummary(), TestBinariesSummary(), FormatAddr() (+13 more)

### Community 85 - "Monitor"
Cohesion: 0.16
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 86 - "ReadInstallCert"
Cohesion: 0.43
Nodes (7): InstallCert, ReadInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 87 - "feed.go"
Cohesion: 0.05
Nodes (46): actionBar, cell, column, dataTable, eventFeed, feedAction, feedSpec, networkPage (+38 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "policyEditor"
Cohesion: 0.13
Nodes (13): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+5 more)

### Community 92 - ".objs"
Cohesion: 0.06
Nodes (23): BusClient, exeRow, supersededBinary, tempGrant, tempMaskOp, tempRow, AttestBusClient(), busClientKey() (+15 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.12
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "NetGuard"
Cohesion: 0.07
Nodes (21): foreignPinnedLink(), NewMountVouch(), reasonText(), eventTypeKey(), codeVouched(), isTraced(), judgePasses(), loaderEnv() (+13 more)

### Community 96 - "check-compatibility.sh"
Cohesion: 0.38
Nodes (11): fail(), load_config(), lsm_bpf_instructions(), note(), pass(), read_config(), require_config(), section() (+3 more)

### Community 97 - "BPF verifier 1M-insn complexity budget"
Cohesion: 0.20
Nodes (8): PR vs base verifier cost comparison, Verifier gate workflow, bpf_loop() helper, tools/bpfstats verifier cost tool, static __noinline BPF-to-BPF helpers with args struct, rename-over-guarded-file bypass, xres_move cross-resource move POC, Kernel floor (5.8 / 5.10 / 5.17)

### Community 98 - "Inode-based (dev:ino) executable identity"
Cohesion: 0.18
Nodes (7): CheckBPFLSM preflight, internal/infrastructure shared eBPF kernel, Ports & adapters layering (cmd -> usecase -> repository -> engines), jit_provenance ledger (guard_jit_origin), daemon --check / --verifier-only preflight, guard mode (LSM whitelist/blacklist), network-guard mode

### Community 99 - "EventType"
Cohesion: 0.06
Nodes (21): snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, parseEvents(), TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+13 more)

### Community 100 - "updatePage"
Cohesion: 0.15
Nodes (13): anyDaemonRunning(), installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), probeSystem() (+5 more)

### Community 101 - "buildOneGuard"
Cohesion: 0.10
Nodes (30): buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor(), startSelfGuard(), AdmissionCheck (+22 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "ConfinedEntry"
Cohesion: 0.13
Nodes (23): binaryVerifyState, keptEntries, canonicalBinaryPath(), ConfinedEntry(), HashStats(), newVerifyState(), hashedReused(), resetSharedHashes() (+15 more)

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
Cohesion: 0.15
Nodes (17): DefaultNewFileMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), inodeOf(), mustRead(), mustWrite(), openRootT() (+9 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 110 - "NetGuardEvent"
Cohesion: 0.10
Nodes (17): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runHeadless(), runNetworkGuard(), runTUI(), snapNetGuard (+9 more)

### Community 112 - ".posAt"
Cohesion: 0.12
Nodes (12): lineStyles, viewportState, fg(), baseStyle(), lineLen(), markStyle(), repeatSpaces(), stylesOf() (+4 more)

### Community 113 - "Vault"
Cohesion: 0.17
Nodes (8): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), Vault, Open(), Unopened(), WriteFileKeepMeta()

### Community 115 - "daemon.conf reference"
Cohesion: 0.12
Nodes (15): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `[inspectors]`, `lib_binary` (+7 more)

### Community 116 - "reloadOnce"
Cohesion: 0.09
Nodes (29): backingDeviceUnion(), buildGuards(), drainEphemeral(), makeReloadHandler(), recordPinState(), reloadOnce(), reloadSlotsNeeded(), runDaemon() (+21 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 121 - "SetSectionWhitelist"
Cohesion: 0.06
Nodes (54): LibraryBlock, NarrowSection, confSafeMatch(), nestedSpecs(), TestCatalogNarrowedNameWhitelistedBinaries(), AppendSectionWhitelist(), ConfSafePath(), findSectionEnd() (+46 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "binaryVetter"
Cohesion: 0.06
Nodes (23): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), systemPatterns(), systemRule(), newHashCache() (+15 more)

### Community 127 - "buildTrustedSet"
Cohesion: 0.15
Nodes (17): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+9 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 130 - "sources_test.go"
Cohesion: 0.10
Nodes (14): lstatOf(), outsideHardlinks(), SystemTrusted(), systemTool(), archiveMembers(), decompressed(), libDirDev(), newSources() (+6 more)

### Community 131 - "testing.T"
Cohesion: 0.02
Nodes (200): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+192 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Existing"
Cohesion: 0.18
Nodes (8): existingSection(), guardedMatch(), overlaps(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.18
Nodes (7): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), swapFile(), TestConfiguredUnder(), catalogRefresher

### Community 143 - "serve.go"
Cohesion: 0.09
Nodes (30): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+22 more)

### Community 144 - "update/update.go"
Cohesion: 0.11
Nodes (41): installHooks(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit() (+33 more)

### Community 145 - "IntegrationSuite"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.06
Nodes (31): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+23 more)

### Community 147 - "secretJudge"
Cohesion: 0.16
Nodes (8): placedKey(), secretJudge, SecretService, LiveGuardAt(), Caller, Role, Scope, Judge

### Community 148 - "WithBottomBar"
Cohesion: 0.29
Nodes (5): TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 149 - "classify"
Cohesion: 0.12
Nodes (23): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestReadFrame() (+15 more)

### Community 150 - "New"
Cohesion: 0.06
Nodes (57): cleanOrphanedMetadata(), decryptDirectories(), decryptStep(), TestDecryptDirectoriesEmpty(), harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey() (+49 more)

### Community 152 - "fakeGuardRepo"
Cohesion: 0.05
Nodes (23): confirmUserPlaced(), forwardCheck(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), ResolveTempBinary(), stripPinnedAllow() (+15 more)

### Community 154 - "RunCmd"
Cohesion: 0.10
Nodes (32): offerDaemonStart(), buildBinaryIfNeeded(), certifyInstall(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary(), mustCwd(), daemonState (+24 more)

### Community 155 - "controlManager"
Cohesion: 0.25
Nodes (3): newControlManager(), startControlManager(), controlManager

### Community 156 - "maintainerKeeper"
Cohesion: 0.14
Nodes (15): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), grantNewBinaries() (+7 more)

### Community 157 - "uninstallAll"
Cohesion: 0.12
Nodes (26): takeHandover(), walkReadable(), releaseBuild(), Run(), confirmKeyDeletion(), run(), runUninstall(), RunWith() (+18 more)

### Community 158 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 159 - "backend_test.go"
Cohesion: 0.13
Nodes (33): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+25 more)

### Community 161 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 162 - "installPage"
Cohesion: 0.06
Nodes (16): actionGate, binaryRow, binSource, counterStrip, handCheck, homePage, iconTile, installAction (+8 more)

### Community 165 - "github.com/spf13/cobra.Command"
Cohesion: 0.09
Nodes (34): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe(), validateServeAddress() (+26 more)

### Community 166 - "shell"
Cohesion: 0.05
Nodes (36): daemonPage, pageID, reel, resizeWatch, runHost, shell, snapEngines, snapNet (+28 more)

### Community 167 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 168 - "watchSet"
Cohesion: 0.22
Nodes (6): isSymlink(), watchDir, watchPos, watchSet, `[secret <name>]`, Sections at a glance

### Community 169 - "NewEventFanout"
Cohesion: 0.22
Nodes (5): NewEventFanout(), TestEventFanoutDropOldestUnderPressure(), TestEventFanoutDuplicatesInOrderAndCloses(), TestEventFanoutStopClosesOutputs(), EventFanout

### Community 170 - "watchPattern"
Cohesion: 0.31
Nodes (9): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors() (+1 more)

### Community 171 - "sync.Mutex"
Cohesion: 0.07
Nodes (13): connectionGone(), Gate, Listen(), peerCred(), placeableAttributes(), TestConnectionGoneOnlyFromTheBus(), TestLearnKeyringFromFirstReply(), TestPlaceableAttributes() (+5 more)

### Community 172 - "planUpdaters"
Cohesion: 0.13
Nodes (20): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+12 more)

### Community 173 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "process_vm_readv.c"
Cohesion: 0.40
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 178 - "LibraryClosure"
Cohesion: 0.08
Nodes (27): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+19 more)

### Community 179 - "pinstate_test.go"
Cohesion: 0.30
Nodes (13): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+5 more)

### Community 180 - "go_pkg_strings"
Cohesion: 0.08
Nodes (82): parseReservedPorts(), readReservedPorts(), TestParseReservedPorts(), atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget() (+74 more)

### Community 181 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 182 - "options.go"
Cohesion: 0.36
Nodes (9): InstallMode, InstallRequest, Options, UninstallHooks, UninstallRequest, UpdateHooks, InstallHooks, StagedRelease (+1 more)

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

### Community 191 - "WithSuspectsFrom"
Cohesion: 0.36
Nodes (4): WithSuspectsFrom(), RealNetEngines(), netguardHarness, Option

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "markReadyWithLogin"
Cohesion: 0.15
Nodes (14): markReady(), markReadyWithLogin(), notifySystemdReady(), inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches() (+6 more)

### Community 194 - "wire.go"
Cohesion: 0.18
Nodes (11): TestClientAuth(), TestSASL(), clientAuth(), sameDict(), sameEntries(), sameList(), serverAuth(), signatureField() (+3 more)

### Community 197 - "find"
Cohesion: 0.14
Nodes (23): deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), TestMovedFlagError(), movedFlagError(), Commands that stop working (+15 more)

### Community 199 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 201 - "OpenRegularNoFollow"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), OpenRegularNoFollow()

### Community 202 - "DaemonEvent"
Cohesion: 0.09
Nodes (38): ServeConfig, UIDResolver, NewUIDResolver(), catchLifecycleSignals(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless() (+30 more)

### Community 203 - "downloadFile"
Cohesion: 0.32
Nodes (5): downloadFile(), downloadReleaseFiles(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), progressReader

### Community 204 - "`[watch <path>]`"
Cohesion: 0.25
Nodes (8): Installer placeholder, `[narrow <path>]`, `need_encryption`, `[readable <path>]`, `runtime:`, `scoped_binary`, `watch:`, `[watch <path>]`

### Community 205 - "mountTable"
Cohesion: 0.15
Nodes (11): MountInfo, mountinfoUnitTest, MountByID(), parseMountDev(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo() (+3 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 209 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 210 - "gui/session.go"
Cohesion: 0.21
Nodes (14): ancestorEnv(), invokingUID(), ownedBy(), readOwnedFile(), restoreSessionEnv(), statusField(), TestDisplayValue(), TestOwnedByChecksTypeAndOwner() (+6 more)

### Community 211 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 212 - "guardLSMHooks"
Cohesion: 0.29
Nodes (5): lsmHook, guardLSMHooks(), TestCoredumpGateRequired(), TestGuardLSMHooksIoctlCompatOnlyWhenPresent(), TestSocketHooksAreRequired()

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 217 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 221 - "os.FileMode"
Cohesion: 0.05
Nodes (48): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), TestDaemonUnitWithMetadataOutput(), installConfig(), installFileAs() (+40 more)

### Community 222 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 223 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 224 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "maintainer/plan.go"
Cohesion: 0.18
Nodes (21): isWhiteout(), opaque(), pathByte(), pathRecord(), planFrom(), scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation() (+13 more)

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "hashFileShared"
Cohesion: 0.29
Nodes (8): HashStore, sharedHashEntry, claimHash(), hashFileShared(), hashPathShared(), publishHash(), settled(), unchangedSince()

### Community 232 - "linkView"
Cohesion: 0.21
Nodes (10): linkTarget(), newLinkView(), checkLink(), linkFixture(), TestCheckLinksAccepts(), TestCheckLinksJudgesEachTarget(), TestCheckLinksRefusesUserFiles(), TestCheckLinksSeesThePlannedTree() (+2 more)

### Community 235 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.20
Nodes (10): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, Backups, Check the guard by hand, Encryption key errors, Is the daemon running and enforcing? (+2 more)

### Community 238 - "loadDaemonConfig"
Cohesion: 0.12
Nodes (19): loadDaemonConfig(), noteReloadedSettings(), setConfinedHomes(), ensureAnchor(), ensurePortAnchors(), ensureRootDir(), ephemeralRange(), ensureSecretAnchors() (+11 more)

### Community 239 - "debouncer"
Cohesion: 0.33
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 241 - "selfGuards"
Cohesion: 0.16
Nodes (13): ensurePinStateFilePlaceholder(), ensurePlaceholder(), writeInPlace(), bootstrapSelfProtectPlaceholders(), newSelfGuards(), selfProtectSpecs(), startSelfGuards(), readTempJournal() (+5 more)

### Community 242 - "inode_dev"
Cohesion: 0.43
Nodes (4): ctx_ptr(), inode_dev(), sb_dev(), guard_inode_free()

### Community 243 - "TestMain"
Cohesion: 0.50
Nodes (3): TestMain(), helperChild(), TestMain()

### Community 247 - "runNetworkMonitor"
Cohesion: 0.10
Nodes (13): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runNetworkMonitor(), runTUI(), ProtocolString() (+5 more)

### Community 249 - "Prereq"
Cohesion: 0.29
Nodes (3): confirmRunPrereq(), Prereq, fakeVault

### Community 252 - "RunWith"
Cohesion: 0.20
Nodes (12): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+4 more)

### Community 256 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 263 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 749 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **57 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `shQuote()` connect `IntegrationSuite` to `absPath`, `IntegrationSuite`, `IntegrationSuite`, `.runEditorHarness`, `IntegrationSuite`, `daemon/daemon.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Guard` be split into smaller, more focused modules?**
  _Cohesion score 0.04969135802469136 - nodes in this community are weakly interconnected._
- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `go_pkg_time`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `TestMain`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._
- **Should `os.File` be split into smaller, more focused modules?**
  _Cohesion score 0.052884615384615384 - nodes in this community are weakly interconnected._
- **Why does `engine` connect `GuardInodeKey` to `runGuard`, `markReadyWithLogin`, `Guard`, `bpfstats/main.go`, `sync.Mutex`, `daemon/daemon.go`, `reloadOnce`, `.objs`, `NetGuard`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._