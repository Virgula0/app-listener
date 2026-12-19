# Graph Report - app-listener  (2026-12-19)

## Corpus Check
- 712 files · ~1,960,076 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 15 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 9171 nodes · 44557 edges · 276 communities (225 shown, 51 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 3765 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `3d39cd50`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Record
- trustPage
- IntegrationSuite
- mutedText
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- User
- guardUnitTest
- mkdirs
- IntegrationSuite
- GuardEvent
- GuardInodeKey
- binaryList
- newTestTarget
- BinaryEntry
- IntegrationSuite
- guard_trust.bpf.c
- navItem
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- DaemonUseCase
- auth.go
- LaunchRule
- guard.bpf.c
- InodeKey
- PlanDaemonUnitUpdate
- loginServer
- OpenSystemPlaced
- NetEventType
- sqlite_test.go
- github.com/charmbracelet/bubbles/textarea.Model
- daemon.conf reference
- picker
- SelectOrphans
- selection_test.go
- Message
- fyne.io/fyne/v2/widget.Label
- os.FileMode
- secret_probe/main.go
- IntegrationSuite
- absPath
- Monitor
- Finder
- integrity/integrity.go
- frame.go
- stdio
- CandidateDir
- fadeScroll
- KernelDev
- LockdownStatus
- Client
- watchGroup
- pinstate_test.go
- .apply
- daemon/daemon.go
- time.Time
- engine
- html.go
- newTestVetter
- liveSession
- inode_dev
- TempBinary
- go_pkg_strings
- update_test.go
- FileTarget
- parseDaemonEvents
- rcUser
- ProcKey
- go_pkg_strconv
- buildOneGuard
- highlight_test.go
- fetchReleases
- bpfstats/main.go
- monitorUnitTest
- codecheck/main.go
- Vault
- dialLiveSession
- supersede_probe.c
- classifyGroup
- op
- New
- runMode
- verdict
- cursor.go
- pathCache
- feed.go
- runView
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- fileedit_model_test.go
- classify
- launch_probe.c
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- runMonitor
- Binary
- eventUnitTest
- Well-known bypass classes
- backend_test.go
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- run
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- uninstallAll
- recoverFileInPlace
- openFileVaultWithMasterKey
- watchSet
- IntegrationSuite
- ReadInstallCert
- .judgeProcess
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- deploy
- GenerateConf
- WebSocket /ws client
- NetworkMonitor
- install.sh
- FileEvent
- fileedit_symlink_test.go
- make test-integration (rootful Docker suite)
- Resource
- TrustGuard
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- daemon: permanent protection with encryption at rest
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- catalogRefresher
- serve.go
- NetGuardEvent
- daemon_multicall_test.go
- Ledger
- context.Context
- hashCache
- github.com/cilium/ebpf/link.Link
- downloadAndVerify
- fakeStore
- recordFlow
- Recorder
- githubRelease
- lockAndDeprovision
- batchInodeRows
- runNetworkGuard
- reloadOnce
- pinAnchored
- graphify-refresh.sh
- BrowserPolicy
- RunCmd
- IntegrationSuite
- .ExpandLibDirWriters
- NewMonitor
- shell
- EventTaps
- run
- os.FileInfo
- RawTarget
- Finding
- mountsUnitTest
- wait
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- ConfinedEntry
- daemonTestPage
- forensics_evasion.c
- certifyInstall
- browserPolicy
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- .handle
- yaml.go
- TestMonitorUseCaseLifecycle
- UI
- IntegrationSuite
- secretgate/wire.go
- IntegrationSuite
- Caller
- time.Duration
- kernel-prof.sh
- updatePage
- changelog_test.go
- Installation
- DaemonEvent
- LibraryClosure
- github.com/spf13/cobra.Command
- github.com/stretchr/testify/suite.Suite
- monitor
- IntegrationSuite
- collectDeletePlan
- UnifiedDiff
- Gate
- SecretStoreNotes
- Development
- unix_connect.c
- IntegrationSuite
- Limitations
- app-listener documentation
- ConfigSection
- controlServer
- shQuote
- planUpdaters
- storeError
- secureResources
- Classify
- WithBottomBar
- plan_test.go
- inspector_probe.c
- runGenKey
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- IntegrationSuite
- Guard
- Forensics
- Parse
- network monitor: see what a program talks to
- Troubleshooting
- os.File
- .eventTypeAllowed
- monitor: see what touches a path
- Config
- newTestCollector
- IntegrationSuite
- layout.go
- procstats.go
- IntegrationSuite
- store/embeds/embeds.go
- sshConfigScan
- serverAuth
- daemon-config.md
- .TestRecord_GuardParity
- Network
- wm.go
- UnmarshalName
- sync.Mutex
- github.com/cilium/ebpf.Map
- session
- Candidate
- edit-protected
- fakeDeleteVault
- github.com/charmbracelet/bubbletea.Cmd
- TestCleanRel
- bleedLayout

## God Nodes (most connected - your core abstractions)
1. `Config` - 163 edges
2. `Guard` - 127 edges
3. `GuardInodeKey` - 117 edges
4. `absPath()` - 114 edges
5. `Load()` - 109 edges
6. `Record` - 107 edges
7. `shell` - 101 edges
8. `IntegrationSuite` - 83 edges
9. `writeConfig()` - 83 edges
10. `fileEditModel` - 77 edges

## Surprising Connections (you probably didn't know these)
- `Forensics collection` --references--> `monitor()`  [INFERRED]
  docs/daemon.md → integrationtests/secret_probe/main.go
- `Modes` --references--> `monitor()`  [INFERRED]
  docs/README.md → integrationtests/secret_probe/main.go
- `Findings` --references--> `model`  [INFERRED]
  docs/forensics.md → internal/tui/model.go
- `Distributions` --references--> `monitor()`  [INFERRED]
  docs/compatibility.md → integrationtests/secret_probe/main.go
- `Files` --references--> `monitor()`  [INFERRED]
  docs/gui.md → integrationtests/secret_probe/main.go

## Import Cycles
- None detected.

## Communities (276 total, 51 thin omitted)

### Community 0 - "Record"
Cohesion: 0.03
Nodes (100): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover, Options, enums, builder (+92 more)

### Community 1 - "trustPage"
Cohesion: 0.07
Nodes (20): installUI, multiAnswer, trustPage, Hello, PwState, TrustRow, scrollable(), selectable() (+12 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (7): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), watchPathsInConfig()

### Community 3 - "mutedText"
Cohesion: 0.05
Nodes (47): actionGate, binSource, checkGrid, filesPage, handCheck, installAction, installPage, uninstallCard (+39 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.05
Nodes (107): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+99 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.07
Nodes (65): current_exe(), dentry_dev(), emit_dentry(), emit_event(), emit_event_kern(), emit_file(), emit_file_write(), emit_kern() (+57 more)

### Community 7 - "User"
Cohesion: 0.06
Nodes (75): browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies(), askBunTmpdirUsers(), bunEntryConfigured(), bunLaunchers() (+67 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (23): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+15 more)

### Community 9 - "mkdirs"
Cohesion: 0.11
Nodes (41): newWatchPattern(), newFakeInotify(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath(), TestWatchSetLibDirAppearanceTriggers(), TestWatchSetMissingRootWatchesDeepestAncestor() (+33 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.08
Nodes (16): guardBinaryFlag(), infraContainerPaths(), netMonitorEvent, IntegrationSuite, IntegrationSuite, IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount() (+8 more)

### Community 11 - "GuardEvent"
Cohesion: 0.04
Nodes (22): holdHeadless(), HeadlessLine(), fakeTapGuard, bpfGuardEvent, snapGuard, TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents(), TestDispatchWithoutOwnAllowedEvents() (+14 more)

### Community 12 - "GuardInodeKey"
Cohesion: 0.05
Nodes (42): BusClient, refusedReplacements, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity() (+34 more)

### Community 13 - "binaryList"
Cohesion: 0.10
Nodes (13): binaryList, netGuardTab, policyEditor, policyHooks, policyTab, newBinaryList(), newPolicyTab(), verbFor() (+5 more)

### Community 14 - "newTestTarget"
Cohesion: 0.09
Nodes (23): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+15 more)

### Community 15 - "BinaryEntry"
Cohesion: 0.08
Nodes (22): binaryVerifyState, HashStore, keptEntries, sharedHashEntry, snapEngines, BinaryEntry, checkBtrfsKeys(), ensureBtrfsLayout() (+14 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.07
Nodes (77): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+69 more)

### Community 18 - "navItem"
Cohesion: 0.03
Nodes (26): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panel (+18 more)

### Community 19 - "fileEditModel"
Cohesion: 0.07
Nodes (15): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), IsOctalMode(), ParseMode() (+7 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (27): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+19 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.08
Nodes (74): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+66 more)

### Community 22 - "DaemonUseCase"
Cohesion: 0.05
Nodes (22): newControlManager(), startControlManager(), startControlServer(), makeReloadHandler(), startCatalogRefresh(), newForensicsService(), configEditor, controlManager (+14 more)

### Community 23 - "auth.go"
Cohesion: 0.13
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 24 - "LaunchRule"
Cohesion: 0.05
Nodes (61): binaryLaunchRules(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules(), ShortOpts, argvEntry (+53 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "InodeKey"
Cohesion: 0.08
Nodes (36): fixture, netWatch, statCache, statEntry, actingExe(), TestAnalyze_FindingSavedOnce(), TestAnalyze_HistoryReachesEpisodeStart(), TestAnalyze_IgnoreExeSuppressesLaterFindings() (+28 more)

### Community 27 - "PlanDaemonUnitUpdate"
Cohesion: 0.27
Nodes (10): ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits(), TestShippedDaemonUnit() (+2 more)

### Community 28 - "loginServer"
Cohesion: 0.07
Nodes (25): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+17 more)

### Community 29 - "OpenSystemPlaced"
Cohesion: 0.07
Nodes (31): setConfinedHomes(), placedWalk, treeJudge, launchKey(), TestLaunchRulesFitTheKey(), SuperblockDev(), confineBelow(), inUserHome() (+23 more)

### Community 30 - "NetEventType"
Cohesion: 0.08
Nodes (12): fakeNet, snapNetMonitor, NetEvent, NetEventType, eventsOrAll(), NetEventTypes(), ParseNetEventType(), eventsetSummary() (+4 more)

### Community 31 - "sqlite_test.go"
Cohesion: 0.16
Nodes (36): openForensicsStore(), testStore(), applySchema(), applyMigration(), checkPrivate(), DB, migrate(), Open() (+28 more)

### Community 32 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.08
Nodes (36): class, lineStyles, pos, viewportState, classOf(), column(), dedent(), Edit() (+28 more)

### Community 33 - "daemon.conf reference"
Cohesion: 0.07
Nodes (27): A complete example, `allow_env`, `allow_lib`, Binary lines and events, daemon.conf reference, `deny_env`, `warn_env`, `[electron_apps]`, File format (+19 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.23
Nodes (16): appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors(), SelectOrphans() (+8 more)

### Community 36 - "selection_test.go"
Cohesion: 0.15
Nodes (23): NewFinder(), findEditor(), keys(), TestFinderLeavesSaveToHost(), TestFinderReadOnlyIgnoresReplace(), TestFinderReplace(), TestFinderReplaceWithSupersetTerminates(), TestFinderSearchAllMarksEveryMatch() (+15 more)

### Community 37 - "Message"
Cohesion: 0.09
Nodes (14): checkSecret(), checkTrustLine(), trustRows(), File, TrustItem, backend, backendOp, backendState (+6 more)

### Community 38 - "fyne.io/fyne/v2/widget.Label"
Cohesion: 0.08
Nodes (17): printLogs(), Commands that stop working, daemonPage, daemonState, logBatch, logsView, logCell(), encodeTable() (+9 more)

### Community 39 - "os.FileMode"
Cohesion: 0.06
Nodes (43): writeReport(), disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), TestDaemonUnitWithMetadataOutput(), installFileAs() (+35 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.16
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.04
Nodes (13): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, launchCase (+5 more)

### Community 43 - "Monitor"
Cohesion: 0.09
Nodes (12): probeID(), rawEvent(), TestDecodeRecord_FileKeyAndHook(), TestFilterEvent_ExeUnlinkOutsideTargets(), decodeEventTail(), decodeRecord(), Monitor, isExeUnlink() (+4 more)

### Community 44 - "Finder"
Cohesion: 0.15
Nodes (10): findButton, span, findAll(), Finder, lowerRunes(), newFindInput(), overlay(), runesEqual() (+2 more)

### Community 45 - "integrity/integrity.go"
Cohesion: 0.15
Nodes (11): Encoder, Key, Load(), NewEncoder(), fakeMaster(), TestEncoder_FramingIsUnambiguous(), TestHMAC_KeyIsHKDFDerivedNotRaw(), TestLoad_RefusesShortKey() (+3 more)

### Community 46 - "frame.go"
Cohesion: 0.06
Nodes (45): Service, bootID(), newForensicsRouter(), TestDataset_ResumeAppendsNeverRewrites(), testForensicsAutostart(), testForensicsAutostart(), NewForensicsSession(), fakeForensicsDaemon() (+37 more)

### Community 47 - "stdio"
Cohesion: 0.05
Nodes (13): main(), report(), denied(), main(), put(), wait_then_read(), dump_via_debugfs(), main() (+5 more)

### Community 48 - "CandidateDir"
Cohesion: 0.07
Nodes (28): entryWriters(), reserveChain(), symlinkTargetGlob(), TestGlobBuilder_LibBitsPerEntry(), underResource(), libraryBlockName(), globBuilder, ParseGlobName() (+20 more)

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (15): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide(), TestFadeBarDragMovesContent() (+7 more)

### Community 50 - "KernelDev"
Cohesion: 0.09
Nodes (35): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), openRoot(), physicalParent(), slotOf() (+27 more)

### Community 51 - "LockdownStatus"
Cohesion: 0.12
Nodes (18): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, ReadLockdownStatus(), fakeProc(), TestFindHolders() (+10 more)

### Community 52 - "Client"
Cohesion: 0.09
Nodes (14): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+6 more)

### Community 53 - "watchGroup"
Cohesion: 0.05
Nodes (71): scopedRule, SecretScope, watchGroup, addResource(), applyAllowLib(), applyAnyGroupDirective(), applyBinaryLine(), applyBlockLine() (+63 more)

### Community 54 - "pinstate_test.go"
Cohesion: 0.30
Nodes (13): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+5 more)

### Community 55 - ".apply"
Cohesion: 0.11
Nodes (14): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), TestPlanAdmitsOnlyWhatWasRecorded(), TestPlanExtendsAnExistingSection(), testRecording() (+6 more)

### Community 56 - "daemon/daemon.go"
Cohesion: 0.18
Nodes (41): tempJournalRow, argvMatch, classCacheKey, launchRule, MulticallError, trustEvent, btrfsIoctlFsInfoArgs, ciliumVersion (+33 more)

### Community 57 - "time.Time"
Cohesion: 0.04
Nodes (29): LockedError, sweepID, sweepMemo, backendLink, codeEntry, configView, editView, forwardForm (+21 more)

### Community 58 - "engine"
Cohesion: 0.03
Nodes (39): engine, lsmHook, portOwner, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), dropAgentRole() (+31 more)

### Community 59 - "html.go"
Cohesion: 0.15
Nodes (29): bytesText(), eventViewOf(), outcomeClass(), outcomeText(), procText(), renderHTML(), scoreText(), shown() (+21 more)

### Community 60 - "newTestVetter"
Cohesion: 0.44
Nodes (10): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+2 more)

### Community 61 - "liveSession"
Cohesion: 0.17
Nodes (13): DialForensics(), startForensics(), parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), eventsLabel(), forwardBinaries() (+5 more)

### Community 62 - "inode_dev"
Cohesion: 0.10
Nodes (32): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+24 more)

### Community 63 - "TempBinary"
Cohesion: 0.09
Nodes (22): confirmUserPlaced(), forwardCheck(), TempBinary, TemporaryGrant, TempRule, loadPinnedExeMaps(), ResolveTempBinary(), stripPinnedAllow() (+14 more)

### Community 64 - "go_pkg_strings"
Cohesion: 0.06
Nodes (70): parseReservedPorts(), readReservedPorts(), TestParseReservedPorts(), atomicWriteAt(), writeAndSync(), offerLeftoverCleanup(), removeKeyAndEmptyDir(), removeMasterKey() (+62 more)

### Community 65 - "update_test.go"
Cohesion: 0.11
Nodes (17): parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestFilterChannel(), testKeyPair(), TestNewerThanInstalled(), TestNewerThanInstalledAcrossTagFormats() (+9 more)

### Community 66 - "FileTarget"
Cohesion: 0.12
Nodes (12): Target, guardPill(), Files, FileSpec, FileTarget, Policy, newFileTarget(), NormalizeSpec() (+4 more)

### Community 67 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 68 - "rcUser"
Cohesion: 0.09
Nodes (56): bunQuestion(), bunRedirectInstalled(), installedFacultatives(), rcTarget, BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock() (+48 more)

### Community 69 - "ProcKey"
Cohesion: 0.11
Nodes (23): marks, pivotQuery, builder, tree, instance, resolver, parseInode(), parseNode() (+15 more)

### Community 70 - "go_pkg_strconv"
Cohesion: 0.26
Nodes (4): requestError, bootPID, FileClass, DefaultClassify()

### Community 71 - "buildOneGuard"
Cohesion: 0.05
Nodes (52): DrainUntilSignal(), buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), systemPatterns(), systemRule(), withResourceKind(), TestEventFilterOptions() (+44 more)

### Community 72 - "highlight_test.go"
Cohesion: 0.14
Nodes (25): New(), SetText(), TestBackspaceAndDeleteRemoveAnIndentStep(), TestCursorDoesNotBlink(), TestEditKeys(), TestEnterKeepsIndentation(), TestEnterPastNinetyNineLines(), TestSetTextStartsAtFirstLine() (+17 more)

### Community 73 - "fetchReleases"
Cohesion: 0.18
Nodes (10): downloadFile(), downloadReleaseFiles(), fetchRelease(), fetchReleases(), TestDownloadFileHTTPError(), TestDownloadFileMode0700(), TestFetchReleaseByTag(), TestFetchReleases() (+2 more)

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "monitorUnitTest"
Cohesion: 0.13
Nodes (4): sameInode(), dirTarget(), newMountTable(), monitorUnitTest

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "Vault"
Cohesion: 0.15
Nodes (16): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), isFileVaultCiphertext(), isRegularFileTarget(), Vault, hasEncryptionPolicy(), isLockedRegularFileErr() (+8 more)

### Community 78 - "dialLiveSession"
Cohesion: 0.05
Nodes (40): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), dialLiveSession(), PromptForensicsPassword(), LiveModeAvailable(), applyEdit() (+32 more)

### Community 79 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 80 - "classifyGroup"
Cohesion: 0.15
Nodes (19): appletLine(), beyondEvents(), classifyGroup(), classifyLibs(), finishBinary(), isShellHelper(), newBinary(), noteWhitelisted() (+11 more)

### Community 81 - "op"
Cohesion: 0.08
Nodes (31): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+23 more)

### Community 82 - "New"
Cohesion: 0.19
Nodes (16): harnessSuite, looksLikeFileVaultRecord(), TestIsEncryptedDispatchesToFileVaultForRegularFiles(), TestIsProvisionedForFile(), TestLockUnlockFileInPlaceIdempotent(), TestUnlockFileInPlaceWrongKeyFails(), TestUnlockLockFileInPlacePreservesInode(), TestUnlockLockFileInPlaceRoundTrip() (+8 more)

### Community 83 - "runMode"
Cohesion: 0.09
Nodes (32): offerDaemonStart(), runDiffCatalog(), needsBinary(), runMode(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary() (+24 more)

### Community 84 - "verdict"
Cohesion: 0.33
Nodes (8): arg(), attributesOf(), classifyCollection(), classifyProps(), classifyService(), withSchema(), verdict, verdictKind

### Community 85 - "cursor.go"
Cohesion: 0.08
Nodes (19): buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn(), newButtonCursor() (+11 more)

### Community 86 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 87 - "feed.go"
Cohesion: 0.07
Nodes (42): TestForwardFlagSurface(), actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction (+34 more)

### Community 88 - "runView"
Cohesion: 0.06
Nodes (17): logGrid, logHook, logLine, runHost, runView, logRow(), newLogGrid(), captureLogs() (+9 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 92 - "classify"
Cohesion: 0.19
Nodes (12): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+4 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.18
Nodes (11): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+3 more)

### Community 95 - "NetGuard"
Cohesion: 0.07
Nodes (17): NewMountVouch(), WithSuspectsFrom(), reasonText(), eventTypeKey(), mcNameKey(), NewNetGuard(), statInodeKey(), judgePasses() (+9 more)

### Community 96 - "check-compatibility.sh"
Cohesion: 0.38
Nodes (11): fail(), load_config(), lsm_bpf_instructions(), note(), pass(), read_config(), require_config(), section() (+3 more)

### Community 97 - "BPF verifier 1M-insn complexity budget"
Cohesion: 0.20
Nodes (8): PR vs base verifier cost comparison, Verifier gate workflow, bpf_loop() helper, tools/bpfstats verifier cost tool, static __noinline BPF-to-BPF helpers with args struct, rename-over-guarded-file bypass, xres_move cross-resource move POC, Kernel floor (5.8 / 5.10 / 5.17)

### Community 98 - "Inode-based (dev:ino) executable identity"
Cohesion: 0.18
Nodes (7): CheckBPFLSM preflight, internal/infrastructure shared eBPF kernel, Ports & adapters layering (cmd -> usecase -> repository -> engines), jit_provenance ledger (guard_jit_origin), daemon --check / --verifier-only preflight, guard mode (LSM whitelist/blacklist), network-guard mode

### Community 99 - "runMonitor"
Cohesion: 0.13
Nodes (12): CheckEBPF(), MakeDisplayPaths(), runHeadless(), runMonitor(), runTUI(), PrintLogo(), NewModel(), NewEventFanout() (+4 more)

### Community 100 - "Binary"
Cohesion: 0.17
Nodes (14): formatElapsed(), lines(), orNone(), pickBinaries(), pickLibs(), printBinary(), printRecording(), reviewRecording() (+6 more)

### Community 101 - "eventUnitTest"
Cohesion: 0.14
Nodes (10): BpfEvent, eventUnitTest, NetRecord, Cstr(), DecodeBpfEvent(), rawWords(), TestFormatAddr_NetworkOrderBytes(), FormatAddr() (+2 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "backend_test.go"
Cohesion: 0.07
Nodes (48): entryOf(), call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds() (+40 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "run"
Cohesion: 0.07
Nodes (21): TestLogsPrintsFilteredEntries(), Engines, Env, run, noEngines, FromFileEvent(), FromGuardEvent(), FromLineage() (+13 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 110 - "uninstallAll"
Cohesion: 0.11
Nodes (26): TestInstallSSHAgentFacultative(), removeFacultative(), removeFacultatives(), TestRemoveSSHAgentFacultativeKeepsGuardedSSHConfig(), confirmKeyDeletion(), run(), runUninstall(), RunWith() (+18 more)

### Community 111 - "recoverFileInPlace"
Cohesion: 0.26
Nodes (15): classifyRegularFileTarget(), clearRecovery(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), recoverFileInPlace(), rejectSidecarSymlink(), sealFileVaultWithMasterKey(), stageRecovery() (+7 more)

### Community 112 - "openFileVaultWithMasterKey"
Cohesion: 0.19
Nodes (13): deriveFileVaultSubkey(), newFileVaultAEAD(), openFileVault(), openFileVaultWithMasterKey(), sealFileVault(), mustSubkey(), TestDeriveFileVaultSubkeyDeterministicAndSeparated(), TestIsFileVaultRecordShape() (+5 more)

### Community 113 - "watchSet"
Cohesion: 0.11
Nodes (17): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), isSymlink(), newWatchSet() (+9 more)

### Community 115 - "ReadInstallCert"
Cohesion: 0.43
Nodes (7): InstallCert, ReadInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 116 - ".judgeProcess"
Cohesion: 0.22
Nodes (10): codeVouched(), isTraced(), loaderEnv(), readMountDevs(), roFor(), TestCodeVouched(), TestLoaderEnv(), TestReadMountDevs() (+2 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "deploy"
Cohesion: 0.17
Nodes (17): applyUpdate(), archAssets(), assetsFor(), checkUpdatePreconditions(), confirmUnit(), deploy(), fetchGUI(), guiAssetsFor() (+9 more)

### Community 121 - "GenerateConf"
Cohesion: 0.03
Nodes (127): nextConfig(), appendSectionsAndEdit(), TestDiffMergePreservesExistingAndParses(), askEncryption(), editConfig(), libraryBlocksFromCandidates(), runConfigEditor(), sectionsFromCandidates() (+119 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "NetworkMonitor"
Cohesion: 0.11
Nodes (10): netSource, BinariesSummary(), TestBinariesSummary(), PumpRingbuf(), NetworkMonitor, NewNetworkMonitor(), putBtrfsLayout(), statInodeKey() (+2 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "FileEvent"
Cohesion: 0.08
Nodes (10): fakeEngines, fakeFiles, monitorSource, snapMonitor, FileEvent, LineageEvent, LineageType, MonitorRepository (+2 more)

### Community 127 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 129 - "Resource"
Cohesion: 0.05
Nodes (23): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), backingDeviceUnion(), buildGuards(), homeEnv(), TestHomeEnvAllowsEachUsersOwnDirs() (+15 more)

### Community 130 - "TrustGuard"
Cohesion: 0.06
Nodes (22): selfEventsFor(), tempGrant, tempMaskOp, tempRow, trustRows, EventType, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction() (+14 more)

### Community 131 - "testing.T"
Cohesion: 0.01
Nodes (248): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+240 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (17): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Forensics collection, Lifecycle (+9 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.12
Nodes (11): configuredUnder(), drain(), newCatalogRefresher(), readEvents(), swapFile(), TestConfiguredUnder(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap() (+3 more)

### Community 143 - "serve.go"
Cohesion: 0.06
Nodes (37): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker(), basicAuth() (+29 more)

### Community 144 - "NetGuardEvent"
Cohesion: 0.16
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 145 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.07
Nodes (25): candidates(), confirmAll(), describe(), record(), run(), `deny_args`, `warn_args`, Ledger, Pending (+17 more)

### Community 147 - "context.Context"
Cohesion: 0.05
Nodes (39): analyzer, epRule, histKey, histState, idRule, saved, AnalyzeFunc, Collector (+31 more)

### Community 148 - "hashCache"
Cohesion: 0.21
Nodes (7): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), hashCache, fakeHashStore, DurableStat, HashCache

### Community 149 - "github.com/cilium/ebpf/link.Link"
Cohesion: 0.18
Nodes (11): trustHook, foreignPinnedLink(), attachments(), attachTwin(), fexit(), kernelHasUniqueFunc(), loadObjects(), putBtrfsLayout() (+3 more)

### Community 150 - "downloadAndVerify"
Cohesion: 0.26
Nodes (12): installHooks(), releaseBuild(), Run(), staged(), downloadAndVerify(), FetchLatest(), fetchPair(), FetchVerified() (+4 more)

### Community 152 - "recordFlow"
Cohesion: 0.15
Nodes (16): encryptBlocker(), newRecordFlow(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord() (+8 more)

### Community 153 - "Recorder"
Cohesion: 0.21
Nodes (12): Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start(), TestMonitorTargetsNameFilesByAbsolutePath(), TestProgressNamesMulticallApplets() (+4 more)

### Community 154 - "githubRelease"
Cohesion: 0.25
Nodes (17): changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), compareStableVersions(), filterChannel(), findUpdate(), latestTime() (+9 more)

### Community 155 - "lockAndDeprovision"
Cohesion: 0.21
Nodes (8): deprovisionKind, classifyDeprovision(), classifyDeprovisionErr(), applyRawKeyPolicy(), isDeprovisionBusy(), isDeprovisionMissing(), lockAndDeprovision(), modifiedContextWithSource()

### Community 156 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 157 - "runNetworkGuard"
Cohesion: 0.12
Nodes (19): ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode() (+11 more)

### Community 158 - "reloadOnce"
Cohesion: 0.04
Nodes (76): CheckBPFLSM(), configureDaemonLogging(), drainEphemeral(), loadDaemonConfig(), newPinGeneration(), noteReloadedSettings(), prepareDaemonStart(), recordPinState() (+68 more)

### Community 159 - "pinAnchored"
Cohesion: 0.25
Nodes (8): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), TestPinAnchored(), anchoredRoot, pinnedAnchor, pinnedRoots

### Community 161 - "BrowserPolicy"
Cohesion: 0.24
Nodes (13): browserPolicyLabel(), BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies() (+5 more)

### Community 162 - "RunCmd"
Cohesion: 0.05
Nodes (61): installGUI(), applyLiveRefresh(), buildBinaryIfNeeded(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary(), requireDaemonExe(), runRefreshCatalogOnly() (+53 more)

### Community 164 - ".ExpandLibDirWriters"
Cohesion: 0.15
Nodes (14): confSafeMatch(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelistSymlinkEscape(), TestSteamLibDirsExcludeScoutRuntime(), TestSteamLibDirsLeaveProtonOut(), TestSteamLibDirWritersCoverItsOwnBinaries() (+6 more)

### Community 165 - "NewMonitor"
Cohesion: 0.14
Nodes (8): daemonEngines, bootNow(), NewMonitor(), WithExeUnlinks(), WithLineage(), RealFileEngines(), monitorHarness, Option

### Community 166 - "shell"
Cohesion: 0.04
Nodes (57): fakeLink, homePage, pageDef, pageID, procStats, reel, resizeWatch, shell (+49 more)

### Community 167 - "EventTaps"
Cohesion: 0.15
Nodes (10): secretJudge, SecretService, SecretAnchor(), LiveGuardAt(), Scope, EventTaps, TapSubscription, Tappable (+2 more)

### Community 168 - "run"
Cohesion: 0.19
Nodes (13): channelOf(), deployGUI(), InstalledGUIVersion(), InstalledVersion(), Latest(), readInstalledVersion(), run(), runUpdate() (+5 more)

### Community 169 - "os.FileInfo"
Cohesion: 0.19
Nodes (6): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata(), OpenRegularNoFollow()

### Community 170 - "RawTarget"
Cohesion: 0.31
Nodes (9): BuildEBPFTargets(), RawTarget, isSubDir(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets(), WarnIgnoredFlags() (+1 more)

### Community 171 - "Finding"
Cohesion: 0.08
Nodes (52): findingLine(), logFinding(), parseSeverity(), episodeHit, detectors(), Finding, Reason, Severity (+44 more)

### Community 173 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "process_vm_readv.c"
Cohesion: 0.24
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 178 - "ConfinedEntry"
Cohesion: 0.29
Nodes (19): ConfinedEntry(), HashStats(), hashedReused(), resetSharedHashes(), TestConcurrentCallersHashOnce(), TestConfinedEntryHashesOncePerFingerprint(), TestNewVerifyStateSeededOnlyByMatchingHash(), TestPersistentStoreFilledAfterSyncAndHit() (+11 more)

### Community 179 - "daemonTestPage"
Cohesion: 0.36
Nodes (8): daemonTestPage(), logEntries(), newTestWindow(), TestDaemonLogsClear(), TestDaemonLogsClearNeedsRoot(), TestDaemonLogsFilter(), TestDaemonLogsKeepNewest(), TestDaemonPageGates()

### Community 180 - "forensics_evasion.c"
Cohesion: 0.19
Nodes (13): child(), main(), memfd_exec(), print_exe(), touch(), do_connect(), errname(), main() (+5 more)

### Community 181 - "certifyInstall"
Cohesion: 0.25
Nodes (9): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled() (+1 more)

### Community 182 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 189 - ".handle"
Cohesion: 0.19
Nodes (5): TestReadFrame(), decodeFrame(), readFrame(), queued, senderQueue

### Community 190 - "yaml.go"
Cohesion: 0.37
Nodes (8): decodeYAMLContainer(), decodeYAMLNode(), emitYAMLMap(), emitYAMLSeq(), emitYAMLValue(), renderYAML(), yamlKey(), yamlNode

### Community 191 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.15
Nodes (15): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), NewNetworkMonitorUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle() (+7 more)

### Community 192 - "UI"
Cohesion: 0.08
Nodes (17): showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), cancelUI, confirmUI, deleteUI (+9 more)

### Community 194 - "secretgate/wire.go"
Cohesion: 0.29
Nodes (8): distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue(), unwrap()

### Community 196 - "Caller"
Cohesion: 0.36
Nodes (4): placedKey(), Caller, Role, Judge

### Community 197 - "time.Duration"
Cohesion: 0.13
Nodes (10): IntegrationSuite, pooledContainer, duration(), New(), recv(), TestSubDeliversMissedTickLate(), TestSubFiresEveryPeriod(), TestSubscribeDoesNotFireImmediately() (+2 more)

### Community 199 - "updatePage"
Cohesion: 0.11
Nodes (22): anyDaemonRunning(), installedBinary, InstallMode, InstallRequest, latestRelease, Options, stagedBinary, UninstallHooks (+14 more)

### Community 200 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 201 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 202 - "DaemonEvent"
Cohesion: 0.08
Nodes (40): UIDResolver, NewUIDResolver(), awaitStartupOrSignal(), catchLifecycleSignals(), hintUnguardedAgent(), newDaemonModel(), runDaemon(), runDaemonUI() (+32 more)

### Community 203 - "LibraryClosure"
Cohesion: 0.07
Nodes (29): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+21 more)

### Community 204 - "github.com/spf13/cobra.Command"
Cohesion: 0.05
Nodes (73): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+65 more)

### Community 205 - "github.com/stretchr/testify/suite.Suite"
Cohesion: 0.13
Nodes (10): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+2 more)

### Community 206 - "monitor"
Cohesion: 0.06
Nodes (34): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+26 more)

### Community 209 - "collectDeletePlan"
Cohesion: 0.24
Nodes (13): applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptWithBar(), logDeleteLeftovers(), runDeleteCatalog(), deleteFixture(), TestDeleteCatalogRefusesChangedConfig() (+5 more)

### Community 210 - "UnifiedDiff"
Cohesion: 0.29
Nodes (8): refreshCatalogConfig(), changedLines(), TestUnifiedDiffInsertedSectionStartsAtItsHeader(), TestUnifiedDiffMatchesDifflibWithoutHeaders(), TestUnifiedDiffRemovedSectionStartsAtItsHeader(), TestUnifiedDiff(), TestUnifiedDiffIdentical(), UnifiedDiff()

### Community 211 - "Gate"
Cohesion: 0.12
Nodes (6): connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), Bus

### Community 212 - "SecretStoreNotes"
Cohesion: 0.43
Nodes (6): gitCredentialHelpers(), readOwnedRegular(), SecretStoreNotes(), TestReadOwnedRegular_RefusesSymlinkAndOtherOwner(), TestSecretStoreNotes(), WarnSecretStores()

### Community 213 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 216 - "Limitations"
Cohesion: 0.18
Nodes (11): Already-running processes, Binaries you can write, Event masks are not confinement, Interpreters and JITs, Limitations, Project status, Root, Secrets served over IPC (+3 more)

### Community 217 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 218 - "ConfigSection"
Cohesion: 0.09
Nodes (32): decryptTargets(), dropNestedRoots(), isStrictlyInside(), overlappingResource(), pathWithin(), pickSectionsToDelete(), renderWithout(), sectionLabel() (+24 more)

### Community 219 - "controlServer"
Cohesion: 0.08
Nodes (27): readConfigPut(), TestReadGrantRequestConfig(), authSelfPeer(), readAuthRequest(), readBareRequest(), readClientLines(), readForwardRequest(), readGrantRequest() (+19 more)

### Community 220 - "shQuote"
Cohesion: 0.14
Nodes (7): IntegrationSuite, IntegrationSuite, IntegrationSuite, overlayPlanter(), shQuote(), inNosuidNamespace(), IntegrationSuite

### Community 221 - "planUpdaters"
Cohesion: 0.17
Nodes (16): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+8 more)

### Community 223 - "secureResources"
Cohesion: 0.16
Nodes (11): encryptDirectories(), secureResources(), collectFilesystemPrereqs(), confirmRunPrereq(), resolveFilesystemPrereqs(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles(), EnsureSystemSetup() (+3 more)

### Community 224 - "Classify"
Cohesion: 0.40
Nodes (4): Classify(), drain(), TestClassifyVerifiesTheInodeThatRan(), harnessSuite

### Community 225 - "WithBottomBar"
Cohesion: 0.23
Nodes (7): decryptDirectories(), TestDecryptDirectoriesEmpty(), TestProgressReader(), bottomBar, newBottomBar(), renderBar(), WithBottomBar()

### Community 226 - "plan_test.go"
Cohesion: 0.07
Nodes (37): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), refuseOutsideHardlinks(), TestRefuseOutsideHardlinks_FileRoot(), TestRefuseOutsideHardlinks_InTreeLinksAccepted(), TestRefuseOutsideHardlinks_MissingRootFails(), TestRefuseOutsideHardlinks_OutsideLinkRefused() (+29 more)

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "runGenKey"
Cohesion: 0.22
Nodes (10): confirmMasterKeyOverwrite(), runGenKey(), ensureInstalledBinary(), ensureMasterKey(), prepareInstallation(), TestEnsureInstalledBinary(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 232 - "Guard"
Cohesion: 0.06
Nodes (16): deferredBinary, exeRow, rootHandle, supersededBinary, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), SharedPinDegraded(), confinedEntry(), eventMask() (+8 more)

### Community 233 - "Forensics"
Cohesion: 0.25
Nodes (8): Command tree, Datasets, Defaults, Findings, Forensics, Reports, Requirements, Verdicts

### Community 234 - "Parse"
Cohesion: 0.06
Nodes (41): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+33 more)

### Community 235 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 237 - "os.File"
Cohesion: 0.06
Nodes (54): openOrMakeDir(), scriptIdentity(), checkFreshDir(), fileID(), openBunTmp(), openDirNoFollow(), renewDir(), plantBun() (+46 more)

### Community 238 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 239 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

### Community 240 - "Config"
Cohesion: 0.04
Nodes (67): inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted(), agentSocketEnv(), agentSocketPaths(), allowedEnv(), sectionRoots() (+59 more)

### Community 241 - "newTestCollector"
Cohesion: 0.29
Nodes (8): tapGuard, newTestCollector(), TestCollector_AnalyzesAtStopAndReportsOnce(), TestCollector_EngineFailureDegradesSegment(), TestCollector_StoresMonitorAndSealsInterrupted(), TestCollector_TapOverflowCountsDrops(), TestNetWatch_TouchAndTaintedExecByKernelKey(), TestNetWatch_UnwatchableDegrades()

### Community 243 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 244 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 247 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 248 - "serverAuth"
Cohesion: 0.32
Nodes (5): TestClientAuth(), TestSASL(), clientAuth(), serverAuth(), saslServer

### Community 258 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 261 - "Network"
Cohesion: 0.09
Nodes (14): netGuardPill(), NetworkGuardRepository, RealNetEngines(), newExeResolver(), guardRow(), clonePolicy(), NetEngines, NetExtra (+6 more)

### Community 262 - "wm.go"
Cohesion: 0.06
Nodes (41): invokingIDs(), restoreSessionEnv(), detectWM(), CopyToClipboard(), credential(), currentSession(), sessionEnv(), AncestorEnv() (+33 more)

### Community 265 - "sync.Mutex"
Cohesion: 0.14
Nodes (7): fyneLogFilter, newActivity(), TestRingKeepsNewest(), Counts, newRing(), activity, ring

### Community 266 - "github.com/cilium/ebpf.Map"
Cohesion: 0.07
Nodes (25): GlobChild, statFunc, Multicall, MulticallKind, deleteInoKeys(), deleteResKeys(), multicallFamily(), singleBinaryPaths() (+17 more)

### Community 268 - "session"
Cohesion: 0.21
Nodes (3): placeableAttributes(), TestPlaceableAttributes(), session

### Community 271 - "Candidate"
Cohesion: 0.10
Nodes (29): collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), selectAndEditConfig(), addManualDirectories(), groupCandidates(), pickDirectories(), pickFromCandidates() (+21 more)

### Community 272 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 275 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (48): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText() (+40 more)

## Knowledge Gaps
- **36 isolated node(s):** `IntegrationSuite`, `fakeGuardRepo`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+31 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 809 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **51 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `go_pkg_strings`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.TestRecord_GuardParity`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `daemon_multicall_test.go`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `shQuote`?**
  _High betweenness centrality (0.037) - this node is a cross-community bridge._
- **What connects `IntegrationSuite`, `fakeGuardRepo`, `IntegrationSuite` to the rest of the system?**
  _36 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Record` be split into smaller, more focused modules?**
  _Cohesion score 0.034518113465481885 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `Resource`, `TrustGuard`, `time.Duration`, `buildOneGuard`, `guardUnitTest`, `EventTaps`, `sync.Mutex`, `GuardEvent`, `GuardInodeKey`, `os.File`, `BinaryEntry`, `KernelDev`, `daemon/daemon.go`, `time.Time`, `engine`, `reloadOnce`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Should `trustPage` be split into smaller, more focused modules?**
  _Cohesion score 0.06628621597892889 - nodes in this community are weakly interconnected._
- **Why does `launchKey()` connect `OpenSystemPlaced` to `daemon/daemon.go`?**
  _High betweenness centrality (0.013) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.09441441441441441 - nodes in this community are weakly interconnected._