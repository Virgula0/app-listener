# Graph Report - app-listener  (2026-12-18)

## Corpus Check
- 621 files · ~1,893,943 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8128 nodes · 39201 edges · 252 communities (206 shown, 46 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3408 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ca1437c4`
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
- GuardEvent
- guardUnitTest
- mkdirs
- IntegrationSuite
- fakeGuardRepo
- mutedText
- runView
- openBunTmp
- github.com/charmbracelet/bubbletea.Model
- IntegrationSuite
- guard_trust.bpf.c
- tabs.go
- fileEditModel
- networkmonitor.bpf.c
- usecase/daemon_test.go
- Resource
- auth_test.go
- LaunchRule
- guard.bpf.c
- TrustGuard
- collectDeletePlan
- loginServer
- golang.org/x/sys/unix.Stat_t
- cursor.go
- TestMonitorUseCaseLifecycle
- CheckBPFLSM
- UnifiedDiff
- picker
- SelectOrphans
- Finder
- Message
- controlServer
- pinstate_test.go
- secret_probe/main.go
- IntegrationSuite
- absPath
- monitorUnitTest
- changelog.go
- options.go
- fileedit_model_test.go
- stdio
- editView
- fadeScroll
- NetGuardEvent
- RunCmd
- Client
- Config
- User
- .apply
- bpfstats/main.go
- SanitizeText
- GuardInodeKey
- BrowserPolicy
- configedit_test.go
- runMode
- inode_dev
- wm.go
- FileTarget
- github.com/charmbracelet/bubbles/textarea.Model
- ConfinedEntry
- vaultfs.go
- rcUser
- liveSession
- watchSet
- watchPattern
- highlight_test.go
- string
- guardSpec
- migrate_test.go
- codecheck/main.go
- changelog_test.go
- recordFlow
- wait
- Recorder
- op
- IntegrationSuite
- Backup
- classify
- LockdownStatus
- .admitGated
- sync.Mutex
- .filterEvent
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- batchInodeRows
- parseGuardEvent
- launch_probe.c
- README.md
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- EventType
- CandidateDir
- buildOneGuard
- Well-known bypass classes
- OpenConfined
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- revertSystemFiles
- Build & sign release assets (reusable workflow)
- canonicalBinaryPath
- ReplaceInstalledBinary
- IntegrationSuite
- linkView
- daemon.conf reference
- IntegrationSuite
- GenerateConf
- bufio.Reader
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- .TestRecord_GuardParity
- RefreshSection
- WebSocket /ws client
- refuseOutsideHardlinks
- install.sh
- reloadOnce
- ReadInstallCert
- make test-integration (rootful Docker suite)
- IntegrationSuite
- daemon: permanent protection with encryption at rest
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- bpfLsmListed
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- catalogRefresher
- serve.go
- currentSession
- daemon_multicall_test.go
- Ledger
- BinaryStat
- io.Writer
- RemoveLegacyCatalogRefresh
- UI
- fakeStore
- Monitor
- IntegrationSuite
- DeployInstalledBinary
- io/fs.FileInfo
- maintainerKeeper
- TestCleanRel
- Installation
- backend_test.go
- graphify-refresh.sh
- layout.go
- debouncer
- IntegrationSuite
- PlanDaemonUnitUpdate
- github.com/spf13/cobra.Command
- shell
- Limitations
- update/update.go
- newTestTarget
- filevault_test.go
- session
- planUpdaters
- BinaryEntry
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- LibraryClosure
- safeio.go
- go_pkg_strings
- parseDaemonEvents
- KernelDev
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- `[watch <path>]`
- Self-updating apps and the catalog
- net_tester/main.go
- wire.go
- os.FileInfo
- time.Duration
- kernel-prof.sh
- controlManager
- pathCache
- DaemonEvent
- Existing
- binaryVetter
- mountTable
- monitor
- IntegrationSuite
- .netIntegrityContainer
- launchKey
- .eventTypeAllowed
- runNetworkGuard
- fileedit_symlink_test.go
- unix_connect.c
- IntegrationSuite
- `[launch_rules]`
- Open
- RawTarget
- IntegrationSuite
- run.go
- sshConfigScan
- edit-protected
- supersede_probe.c
- maintainer/plan.go
- inspector_probe.c
- tempGrantSetup
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- render.go
- Parse
- Troubleshooting
- IntegrationSuite
- certifyInstall
- procstats.go
- runOfflineEdit
- IntegrationSuite
- main_test.go
- IntegrationSuite
- uninstallAll
- VouchedDevs
- app-listener documentation
- .runEditorHarness
- golang.org/x/sys/unix.Timespec
- Development
- parseKernelRelease
- network monitor: see what a program talks to
- monitor: see what touches a path
- fileID
- MulticallError
- fakeDeleteVault

## God Nodes (most connected - your core abstractions)
1. `Config` - 173 edges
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

## Communities (252 total, 46 thin omitted)

### Community 0 - "Guard"
Cohesion: 0.06
Nodes (18): deferredBinary, exeRow, rootHandle, supersededBinary, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), SharedPinDegraded(), confinedEntry(), eventMask() (+10 more)

### Community 1 - "os.File"
Cohesion: 0.05
Nodes (51): confirmUserPlaced(), forwardCheck(), heldRole, VettedInode, Multicall, MulticallKind, bunAutoloadsBunfig(), bunGraphFlags() (+43 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "Vault"
Cohesion: 0.07
Nodes (33): lockOneRoot(), lockRootRecovering(), relockStaleVaults(), encryptDirectories(), secureResources(), collectFilesystemPrereqs(), confirmRunPrereq(), resolveFilesystemPrereqs() (+25 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (94): Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs(), TestInspectorsBlockBounded() (+86 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "GuardEvent"
Cohesion: 0.05
Nodes (37): holdHeadless(), HeadlessLine(), snapGuard, TestLocalizePaths(), GuardEvent, logBacklogDenial(), formatGuardEventLine(), sanitizeTerminalText() (+29 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.04
Nodes (29): addErrKind, ReplacementCheck, TestWithChmodDropWriteNeedsReadOnly(), canonicalPaths(), classifyAddErr(), commMatchesGuardedBinary(), guardModeKey(), modeString() (+21 more)

### Community 9 - "mkdirs"
Cohesion: 0.10
Nodes (46): plantBun(), TestOpenBunTmp_KeepsVettedDir(), configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped() (+38 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 11 - "fakeGuardRepo"
Cohesion: 0.07
Nodes (15): TempBinary, TemporaryGrant, TempRule, applyTempGrants(), closeTempBinaries(), TemporaryAccess, logTempGrant(), newExeTap() (+7 more)

### Community 12 - "mutedText"
Cohesion: 0.04
Nodes (67): actionGate, binaryRow, binSource, checkGrid, handButton, handCheck, handSelect, homePage (+59 more)

### Community 13 - "runView"
Cohesion: 0.05
Nodes (19): daemonPage, logGrid, logHook, logLine, runHost, runView, stageItem, stageState (+11 more)

### Community 14 - "openBunTmp"
Cohesion: 0.15
Nodes (18): fdPath(), notFUSE(), openAnchoredRoot(), openOrMakeDir(), pinAnchored(), checkFreshDir(), fileID(), openBunTmp() (+10 more)

### Community 15 - "github.com/charmbracelet/bubbletea.Model"
Cohesion: 0.10
Nodes (9): recordTickCmd(), recordModel, renderBullets(), TestNoticeViewFitsAndPlacesOKLast(), TestRenderBulletsVerbatimAndIndented(), noticeModel, servedModel, serveTestModel (+1 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.08
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (19): appTheme, clickPanel, iconTileRenderer, navItem, navItemRenderer, panelRenderer, pillRenderer, tabBar (+11 more)

### Community 19 - "fileEditModel"
Cohesion: 0.07
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (59): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+51 more)

### Community 22 - "Resource"
Cohesion: 0.04
Nodes (20): backingDeviceUnion(), buildGuards(), fakeDaemon, Resource, NestedLabel(), BackingDevices(), guardedMatch(), overlaps() (+12 more)

### Community 23 - "auth_test.go"
Cohesion: 0.09
Nodes (50): ensurePinStateFilePlaceholder(), ensurePlaceholder(), bootstrapSelfProtectPlaceholders(), CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash() (+42 more)

### Community 24 - "LaunchRule"
Cohesion: 0.06
Nodes (56): ShortOpts, argvEntry, applyLaunchRule(), envName(), LaunchRule, LaunchWordForms(), ParseAllowEnv(), parseLaunchRule() (+48 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "TrustGuard"
Cohesion: 0.04
Nodes (35): argvMatches, GlobChild, statFunc, tempGrant, tempMaskOp, tempRow, trustRows, deleteResKeys() (+27 more)

### Community 27 - "collectDeletePlan"
Cohesion: 0.05
Nodes (58): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), applyCatalogDelete(), collectDeletePlan(), confirmDelete() (+50 more)

### Community 28 - "loginServer"
Cohesion: 0.06
Nodes (32): newCatalogRefresher(), markReadyWithLogin(), startCatalogRefresh(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+24 more)

### Community 29 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.12
Nodes (23): placedWalk, treeJudge, SuperblockDev(), confineBelow(), inUserHome(), vouchedFd(), GlobSystemPlaced(), placedDir() (+15 more)

### Community 30 - "cursor.go"
Cohesion: 0.09
Nodes (16): buttonCursor, handCheckGroup, handRadioGroup, handCursor(), handCursors(), handCursorsOn(), newButtonCursor(), showConfirm() (+8 more)

### Community 31 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.13
Nodes (14): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeNetworkGuardRepo(), newFakeNetworkMonitorRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+6 more)

### Community 32 - "CheckBPFLSM"
Cohesion: 0.22
Nodes (10): CheckBPFLSM(), confirmMasterKeyOverwrite(), runBPFCheck(), runGenKey(), runOneShotMode(), ensureMasterKey(), checkKeyLen(), GenerateMasterKey() (+2 more)

### Community 33 - "UnifiedDiff"
Cohesion: 0.13
Nodes (17): refreshCatalogConfig(), groupOpCodes(), isHeaderLine(), slideOp(), slideToHeaders(), changedLines(), TestSlideToHeadersKeepsAValidEdit(), TestUnifiedDiffInsertedSectionStartsAtItsHeader() (+9 more)

### Community 34 - "picker"
Cohesion: 0.07
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, openPicker(), pickerTree() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

### Community 36 - "Finder"
Cohesion: 0.14
Nodes (19): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+11 more)

### Community 37 - "Message"
Cohesion: 0.08
Nodes (18): checkSecret(), checkTrustLine(), trustRows(), TestLiveSessionWatchAndPinger(), holdForward(), pingInterval(), File, TrustItem (+10 more)

### Community 38 - "controlServer"
Cohesion: 0.14
Nodes (11): readConfigPut(), authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor (+3 more)

### Community 39 - "pinstate_test.go"
Cohesion: 0.30
Nodes (13): pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip(), TestReadPinStateMalformed() (+5 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.04
Nodes (12): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, inNosuidNamespace() (+4 more)

### Community 43 - "monitorUnitTest"
Cohesion: 0.15
Nodes (4): sameInode(), dirTarget(), newMountTable(), monitorUnitTest

### Community 44 - "changelog.go"
Cohesion: 0.13
Nodes (14): cellToRune(), clipboardText(), osc52Copy(), setClipboard(), cellOf(), repeat(), selKey(), TestOSC52Wrapping() (+6 more)

### Community 45 - "options.go"
Cohesion: 0.22
Nodes (13): InstallMode, InstallRequest, Options, stagedBinary, UninstallHooks, UninstallRequest, UpdateHooks, hashFile() (+5 more)

### Community 46 - "fileedit_model_test.go"
Cohesion: 0.21
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "editView"
Cohesion: 0.12
Nodes (7): codeEntry, editView, Entry, fileSize(), joinRel(), newCodeEntry(), relOf()

### Community 49 - "fadeScroll"
Cohesion: 0.08
Nodes (15): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, fadeScrollOf(), newTestFadeScroll(), settle(), TestFadeBarDragEndsGlide() (+7 more)

### Community 50 - "NetGuardEvent"
Cohesion: 0.16
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 51 - "RunCmd"
Cohesion: 0.11
Nodes (26): offerDaemonStart(), runDiffCatalog(), applyLiveRefresh(), markInstallComplete(), preflightDeployedBinary(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), TestApplyLiveRefreshDeliversReload() (+18 more)

### Community 52 - "Client"
Cohesion: 0.10
Nodes (14): Client, childEnv(), launch(), Start(), verifiedBinary(), TestChildEnvIsAllowlisted(), TestHelperBackend(), TestReaderCapsLines() (+6 more)

### Community 53 - "Config"
Cohesion: 0.05
Nodes (88): agentSocketEnv(), agentSocketPaths(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), auditEntry(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree() (+80 more)

### Community 54 - "User"
Cohesion: 0.03
Nodes (127): allowedEnv(), homeEnv(), TestAllowedEnvKeepsOnlyRootPlaced(), TestHomeEnvAllowsEachUsersOwnDirs(), browserPolicyLabel(), browserPolicyOffer(), entryConfigured(), entryPresent() (+119 more)

### Community 55 - ".apply"
Cohesion: 0.14
Nodes (10): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 56 - "bpfstats/main.go"
Cohesion: 0.38
Nodes (9): chownToSudoUser(), compare(), dumpFullLog(), dumpTrace(), loadOne(), main(), measure(), resizeMaps() (+1 more)

### Community 57 - "SanitizeText"
Cohesion: 0.04
Nodes (35): LockedError, sweepID, sweepMemo, backendLink, configView, forwardForm, forwardView, installUI (+27 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (64): engine, portOwner, refusedReplacements, resInfo, taintOwner, TestNearestRootClaims(), TestTieRank(), confineConnect() (+56 more)

### Community 59 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 60 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 61 - "runMode"
Cohesion: 0.18
Nodes (14): needsBinary(), runMode(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), Mode, Request (+6 more)

### Community 62 - "inode_dev"
Cohesion: 0.09
Nodes (35): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+27 more)

### Community 63 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 64 - "FileTarget"
Cohesion: 0.05
Nodes (25): filesPage, netGuardTab, policyEditor, policyHooks, policyTab, guardPill(), newPolicyTab(), verbFor() (+17 more)

### Community 65 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.09
Nodes (26): class, pos, diffModel, editorModel, classOf(), column(), dedent(), Edit() (+18 more)

### Community 66 - "ConfinedEntry"
Cohesion: 0.11
Nodes (32): markReady(), notifySystemdReady(), binaryVerifyState, HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared() (+24 more)

### Community 67 - "vaultfs.go"
Cohesion: 0.09
Nodes (29): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), Vault, IsBinaryContent(), IsOctalMode(), Open(), ParseMode() (+21 more)

### Community 68 - "rcUser"
Cohesion: 0.11
Nodes (49): rcTarget, TestHasRCBlocksTrackEnsureAndRemove(), TestRemoveSSHAgentShellEnvKeepsSSHConfig(), appendRCBlock(), applyRC(), BunLauncherEnvCurrent(), bunTargets(), EnsureAddKeysToAgent() (+41 more)

### Community 69 - "liveSession"
Cohesion: 0.26
Nodes (8): parseErr(), TestLiveSessionConfigAndPut(), chooseResources(), eventsLabel(), forwardBinaries(), normalizedEvents(), runForward(), liveSession

### Community 70 - "watchSet"
Cohesion: 0.17
Nodes (9): isSymlink(), newWatchSet(), TestDecryptTargetsKeepsVaultsStillInUse(), fakeInotify, watchDir, watchPos, watchSet, `[secret <name>]` (+1 more)

### Community 71 - "watchPattern"
Cohesion: 0.19
Nodes (12): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), systemBinaryPatterns(), TestCatalogWatchPlanWatchesInspectors() (+4 more)

### Community 72 - "highlight_test.go"
Cohesion: 0.12
Nodes (26): New(), SetText(), TestBackspaceAndDeleteRemoveAnIndentStep(), TestCursorDoesNotBlink(), TestEditKeys(), TestEnterKeepsIndentation(), TestEnterPastNinetyNineLines(), TestSetTextStartsAtFirstLine() (+18 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "guardSpec"
Cohesion: 0.21
Nodes (12): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+4 more)

### Community 75 - "migrate_test.go"
Cohesion: 0.08
Nodes (29): offerLeftoverCleanup(), RemoveLeftover(), stripImmutableFlags(), swapInPlaintext(), TestCopyXattrsPreservesUserAttributes(), TestDecryptFileRefusesNonEncrypted(), TestDecryptMissingPath(), TestDecryptRefusesExistingTempDir() (+21 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "changelog_test.go"
Cohesion: 0.25
Nodes (10): newChangelogModel(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit(), TestChangelogModelQuitKeys(), TestChangelogModelResize(), TestChangelogText(), TestCumulativeChangelog() (+2 more)

### Community 78 - "recordFlow"
Cohesion: 0.09
Nodes (29): dialLiveSession(), applyEdit(), checkAndApply(), editAgain(), fetchConfig(), nextConfig(), putConfig(), runEditConfig() (+21 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 80 - "Recorder"
Cohesion: 0.13
Nodes (17): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+9 more)

### Community 81 - "op"
Cohesion: 0.14
Nodes (17): clearExcept(), createTemp(), holds(), readlinkat(), removeDir(), ignoreNotExist(), openBeneath(), openDir() (+9 more)

### Community 82 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 83 - "Backup"
Cohesion: 0.24
Nodes (15): deletePostBackups(), listBackups(), restoreBackups(), findCleanup(), offerBackupCleanup(), Editor keys, Delete(), Find() (+7 more)

### Community 84 - "classify"
Cohesion: 0.13
Nodes (21): call(), dictFrame(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply() (+13 more)

### Community 85 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 86 - ".admitGated"
Cohesion: 0.14
Nodes (6): placedKey(), Caller, Role, placeableAttributes(), TestPlaceableAttributes(), Judge

### Community 87 - "sync.Mutex"
Cohesion: 0.05
Nodes (43): actionBar, bleedLayout, cell, column, counterStrip, dataTable, eventFeed, feedAction (+35 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "batchInodeRows"
Cohesion: 0.24
Nodes (11): inodeBatchFn, appendInodeRow(), batchInodeRows(), inodeRowsOf(), fakeBatches(), TestBatchInodeRows(), walkInodeBatches(), countInodeRows() (+3 more)

### Community 92 - "parseGuardEvent"
Cohesion: 0.09
Nodes (19): bpfGuardEvent, BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity() (+11 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "NetGuard"
Cohesion: 0.06
Nodes (26): lsmHook, trustHook, PumpRingbuf(), WithSuspectsFrom(), reasonText(), mcNameKey(), statInodeKey(), codeVouched() (+18 more)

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
Cohesion: 0.07
Nodes (19): snapMonitor, BpfEvent, EventType, eventUnitTest, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), specFromForm() (+11 more)

### Community 100 - "CandidateDir"
Cohesion: 0.05
Nodes (44): entryWriters(), reserveChain(), symlinkTargetGlob(), underResource(), appendSectionsAndEdit(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates() (+36 more)

### Community 101 - "buildOneGuard"
Cohesion: 0.07
Nodes (41): buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor(), newSelfGuards(), startSelfGuard() (+33 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "OpenConfined"
Cohesion: 0.08
Nodes (36): lines(), pickBinaries(), pickLibs(), reviewRecording(), loaderName(), LoaderRefusal(), soNames(), OpenConfined() (+28 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "revertSystemFiles"
Cohesion: 0.28
Nodes (9): removeSessionHooks(), revertSystemFiles(), RemoveLoginDropIn(), installFile(), removeFile(), SyncSecretServiceFiles(), RemoveBinSymlink(), RemoveBinSymlinkAt() (+1 more)

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "canonicalBinaryPath"
Cohesion: 0.08
Nodes (20): keptEntries, BtrfsLayout, fakeTypes, typeSource, checkBtrfsKeys(), ensureBtrfsLayout(), canonicalBinaryPath(), diffBinaries() (+12 more)

### Community 110 - "ReplaceInstalledBinary"
Cohesion: 0.20
Nodes (10): installGUI(), ensureInstalledBinary(), prepareInstallation(), TestEnsureInstalledBinary(), DeployGUIBinary(), EnsureBinSymlinkAt(), ReplaceInstalledBinary(), TestEnsureAndRemoveBinSymlink() (+2 more)

### Community 112 - "linkView"
Cohesion: 0.31
Nodes (5): linkTarget(), newLinkView(), TestCheckLinksJudgesEachTarget(), entryKind, linkView

### Community 113 - "daemon.conf reference"
Cohesion: 0.14
Nodes (14): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, `lib_binary`, `lib_dir` (+6 more)

### Community 115 - "GenerateConf"
Cohesion: 0.06
Nodes (47): TestDiffMergePreservesExistingAndParses(), discordCatalogEntry(), groupedDiscordConf(), TestAskEncryptionSkipsNeedEncryptionFalse(), TestAskSSHAgentUsersNoGuardedSSH(), TestCollectFilesystemPrereqsNoPanic(), TestCollectFilesystemPrereqsSkipsRegularFiles(), TestGroupedSectionAddressedByEncryptionRoot() (+39 more)

### Community 116 - "bufio.Reader"
Cohesion: 0.12
Nodes (17): TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest(), TestReadGrantRequestForward() (+9 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - ".TestRecord_GuardParity"
Cohesion: 0.35
Nodes (4): IntegrationSuite, parityKey(), parseParityRecording(), withoutKey()

### Community 121 - "RefreshSection"
Cohesion: 0.05
Nodes (62): LibraryBlock, NarrowSection, NestedPresence, RefreshOptions, ScopedRule, SectionScan, BinaryRule, SortWhitelist() (+54 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - "refuseOutsideHardlinks"
Cohesion: 0.47
Nodes (6): refuseOutsideHardlinks(), TestRefuseOutsideHardlinks_FileRoot(), TestRefuseOutsideHardlinks_InTreeLinksAccepted(), TestRefuseOutsideHardlinks_MissingRootFails(), TestRefuseOutsideHardlinks_OutsideLinkRefused(), writeFile()

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "reloadOnce"
Cohesion: 0.03
Nodes (84): configureDaemonLogging(), loadDaemonConfig(), makeReloadHandler(), newPinGeneration(), noteReloadedSettings(), prepareDaemonStart(), recordPinState(), reloadOnce() (+76 more)

### Community 127 - "ReadInstallCert"
Cohesion: 0.36
Nodes (8): InstallCert, ReadInstallCert(), RemoveInstallCert(), RequireNoInstallCert(), TestInstallCertRoundTrip(), TestInstallCertSymlinkRefuses(), TestInstallCertUnreadableRefuses(), withCertPath()

### Community 128 - "make test-integration (rootful Docker suite)"
Cohesion: 0.40
Nodes (4): make test-integration (rootful Docker suite), app-listener docker-compose service, ptrace_race POC, Docker usage (docker compose)

### Community 130 - "daemon: permanent protection with encryption at rest"
Cohesion: 0.12
Nodes (16): App maintainers (Steam runtime updates), Boot ordering, Commands and flags, Core dumps, daemon: permanent protection with encryption at rest, Filesystem-wide gates, Lifecycle, Process inspectors and taint (+8 more)

### Community 131 - "testing.T"
Cohesion: 0.02
Nodes (211): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), TestAwaitStartupOrSignalAbortsAndLocksDown(), TestAwaitStartupOrSignalAbortWithFailedStartup() (+203 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "bpfLsmListed"
Cohesion: 0.40
Nodes (6): bpfLsmListed(), CheckBPFLSMAt(), TestBpfLsmListed(), TestBpfLsmListedMissingFile(), TestCheckBPFLSM(), writeLSM()

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "catalogRefresher"
Cohesion: 0.23
Nodes (4): drain(), readEvents(), swapFile(), catalogRefresher

### Community 143 - "serve.go"
Cohesion: 0.09
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 144 - "currentSession"
Cohesion: 0.12
Nodes (20): invokingIDs(), readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), CopyToClipboard(), credential() (+12 more)

### Community 145 - "daemon_multicall_test.go"
Cohesion: 0.16
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.06
Nodes (25): newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows(), candidates(), confirmAll(), describe(), record(), run() (+17 more)

### Community 147 - "BinaryStat"
Cohesion: 0.23
Nodes (11): BinaryStat, binaryStatOf(), binaryStatOf(), StatBinary(), StatBinaryFile(), durableFS(), fsidOf(), hostVouches() (+3 more)

### Community 148 - "io.Writer"
Cohesion: 0.13
Nodes (11): formatElapsed(), orNone(), printBinary(), printRecording(), TestProgressReader(), fyneLogFilter, bottomBar, newBottomBar() (+3 more)

### Community 149 - "RemoveLegacyCatalogRefresh"
Cohesion: 0.33
Nodes (6): dropLegacyCatalogRefresh(), LegacyCatalogRefreshFiles(), removeLegacy(), RemoveLegacyCatalogRefresh(), TestLegacyCatalogRefreshFilesCoverEveryTrigger(), TestRemoveLegacyRemovesPresentFilesOnly()

### Community 150 - "UI"
Cohesion: 0.08
Nodes (16): showChangelog(), cancelUI, confirmUI, deleteUI, TestEditTextMapsUICancel(), MultiSelectKeymap(), Active(), Confirm() (+8 more)

### Community 152 - "Monitor"
Cohesion: 0.16
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 154 - "DeployInstalledBinary"
Cohesion: 0.16
Nodes (14): buildBinaryIfNeeded(), installBinaryOnly(), installConfig(), mustCwd(), ConfirmOverwrite(), WriteLoginDropIn(), DaemonUnitInstalled(), DeployInstalledBinary() (+6 more)

### Community 155 - "io/fs.FileInfo"
Cohesion: 0.22
Nodes (13): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+5 more)

### Community 156 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 158 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 159 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 161 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 162 - "debouncer"
Cohesion: 0.33
Nodes (4): TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), debouncer

### Community 164 - "PlanDaemonUnitUpdate"
Cohesion: 0.31
Nodes (9): ConfirmUnitFunc, InstalledDaemonUnit(), PlanDaemonUnitUpdate(), ShippedDaemonUnit(), fakeBinary(), TestPlanDaemonUnitUpdate(), TestPlanDaemonUnitUpdateDropsLocalEdits(), TestShippedDaemonUnit() (+1 more)

### Community 165 - "github.com/spf13/cobra.Command"
Cohesion: 0.07
Nodes (44): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+36 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (66): anyDaemonRunning(), fakeLink, pageDef, pageID, reel, resizeWatch, shell, sizedDialog (+58 more)

### Community 167 - "Limitations"
Cohesion: 0.11
Nodes (20): TestMovedFlagError(), movedFlagError(), Already-running processes, Binaries you can write, Commands that stop working, Event masks are not confinement, Interpreters and JITs, Limitations (+12 more)

### Community 168 - "update/update.go"
Cohesion: 0.05
Nodes (88): installHooks(), staged(), changelogText(), cumulativeChangelog(), newReleaseWindow(), releasesSince(), applyUpdate(), archAssets() (+80 more)

### Community 169 - "newTestTarget"
Cohesion: 0.24
Nodes (15): newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded(), TestApplyFromWhitelistStopsFirst(), TestApplyOffStopsGuard() (+7 more)

### Community 170 - "filevault_test.go"
Cohesion: 0.08
Nodes (47): harnessSuite, classifyRegularFileTarget(), clearRecovery(), deriveFileVaultSubkey(), EnsureRecoverySidecarPlaceholder(), fileVaultRecoverPath(), looksLikeFileVaultRecord(), newFileVaultAEAD() (+39 more)

### Community 171 - "session"
Cohesion: 0.09
Nodes (11): userGate, connectionGone(), Gate, Listen(), peerCred(), TestConnectionGoneOnlyFromTheBus(), readFrame(), Bus (+3 more)

### Community 172 - "planUpdaters"
Cohesion: 0.09
Nodes (29): inspectorPaths(), TestInspectorPathsOnlyRootPlaced(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree(), keys(), TestWarnUntrustedLibs_OnlyWhatTheKernelRefuses() (+21 more)

### Community 173 - "BinaryEntry"
Cohesion: 0.03
Nodes (40): binaryList, snapNetMonitor, BinaryEntry, NetEvent, NetEventType, NetRecord, eventsOrAll(), netGuardPill() (+32 more)

### Community 175 - "inet_connect.c"
Cohesion: 0.25
Nodes (17): attack_connect(), attack_fastopen(), attack_uring(), denied(), dial(), fill_addr(), handoff(), listen_on() (+9 more)

### Community 176 - "netinject.c"
Cohesion: 0.50
Nodes (7): attach_child(), await_exec(), do_connect(), errname(), main(), sleep_ms(), traceme()

### Community 177 - "process_vm_readv.c"
Cohesion: 0.35
Nodes (6): dump_memory(), find_all_rw_regions(), find_heap(), find_victim_by_fd(), main(), spawn_less_pty()

### Community 178 - "LibraryClosure"
Cohesion: 0.06
Nodes (32): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), IsScript(), ldConfInclude(), ldSoConfDirs() (+24 more)

### Community 179 - "safeio.go"
Cohesion: 0.26
Nodes (13): TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned(), removeCheckedFile(), AtomicWriteAt(), CreateExclNoFollow(), descend() (+5 more)

### Community 180 - "go_pkg_strings"
Cohesion: 0.09
Nodes (22): tempJournalRow, Progress, User, invalidPassword, recordTick, linkedFile, argvMatch, launchRule (+14 more)

### Community 181 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 182 - "KernelDev"
Cohesion: 0.09
Nodes (33): fdStat, rootSlot, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot(), physicalParent() (+25 more)

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "`[watch <path>]`"
Cohesion: 0.25
Nodes (8): Installer placeholder, `[narrow <path>]`, `need_encryption`, `[readable <path>]`, `runtime:`, `scoped_binary`, `watch:`, `[watch <path>]`

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 194 - "wire.go"
Cohesion: 0.26
Nodes (9): decodeFrame(), distinctDictKeys(), header(), sameDict(), sameEntries(), sameList(), signatureField(), skipHeaderValue() (+1 more)

### Community 195 - "os.FileInfo"
Cohesion: 0.21
Nodes (5): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata()

### Community 197 - "time.Duration"
Cohesion: 0.12
Nodes (16): procStats, statsSample, duration(), formatAgo(), formatClock(), cpuTime(), humanBytes(), rssBytes() (+8 more)

### Community 199 - "controlManager"
Cohesion: 0.33
Nodes (3): newControlManager(), startControlManager(), controlManager

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 202 - "DaemonEvent"
Cohesion: 0.09
Nodes (37): UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+29 more)

### Community 203 - "Existing"
Cohesion: 0.22
Nodes (6): existingSection(), refusedPath(), sectionFor(), validateTarget(), Existing, ExistingRule

### Community 204 - "binaryVetter"
Cohesion: 0.07
Nodes (24): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), systemPatterns(), systemRule(), resolveInspectors() (+16 more)

### Community 205 - "mountTable"
Cohesion: 0.15
Nodes (8): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), ReadMountinfo(), unescapeMountinfo(), mountTable, editorHarness

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 211 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 212 - "runNetworkGuard"
Cohesion: 0.06
Nodes (41): DrainUntilSignal(), CheckEBPF(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runMonitor() (+33 more)

### Community 213 - "fileedit_symlink_test.go"
Cohesion: 0.42
Nodes (9): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+1 more)

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 216 - "`[launch_rules]`"
Cohesion: 0.40
Nodes (5): `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env`, `[launch_rules]`, refuses()

### Community 217 - "Open"
Cohesion: 0.11
Nodes (28): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+20 more)

### Community 218 - "RawTarget"
Cohesion: 0.27
Nodes (10): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+2 more)

### Community 222 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 223 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 224 - "edit-protected"
Cohesion: 0.22
Nodes (9): edit-protected, Editing the daemon config, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record`, Temporary access for other programs: `forward` (+1 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "maintainer/plan.go"
Cohesion: 0.08
Nodes (32): TestGeneratedLibraryBlockRoundTrips(), lstatOf(), outsideHardlinks(), isWhiteout(), opaque(), pathByte(), pathRecord(), scanLib() (+24 more)

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "tempGrantSetup"
Cohesion: 0.23
Nodes (9): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), fakeTempGrant (+1 more)

### Community 231 - "render.go"
Cohesion: 0.16
Nodes (12): lineStyles, viewportState, baseStyle(), gutterLabel(), lineLen(), markStyle(), repeatSpaces(), setGutter() (+4 more)

### Community 234 - "Parse"
Cohesion: 0.05
Nodes (56): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+48 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "certifyInstall"
Cohesion: 0.25
Nodes (9): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled() (+1 more)

### Community 239 - "procstats.go"
Cohesion: 0.38
Nodes (8): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic()

### Community 242 - "runOfflineEdit"
Cohesion: 0.11
Nodes (21): auditAfterEdit(), auditFindings(), reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive() (+13 more)

### Community 246 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 249 - "uninstallAll"
Cohesion: 0.08
Nodes (26): releaseBuild(), Run(), removeFacultatives(), askDecrypt(), cleanOrphanedMetadata(), confirmKeyDeletion(), decryptDirectories(), decryptStep() (+18 more)

### Community 250 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 251 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 256 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 258 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 261 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 262 - "monitor: see what touches a path"
Cohesion: 0.67
Nodes (3): Events, Flags, monitor: see what touches a path

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 733 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **46 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `daemon_multicall_test.go`, `IntegrationSuite`, `main_test.go`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `.TestRecord_GuardParity`?**
  _High betweenness centrality (0.047) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Guard` be split into smaller, more focused modules?**
  _Cohesion score 0.05880780539962577 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `os.File`, `GuardEvent`, `guardUnitTest`, `Resource`, `TrustGuard`, `loginServer`, `BinaryEntry`, `go_pkg_strings`, `KernelDev`, `SanitizeText`, `GuardInodeKey`, `ConfinedEntry`, `time.Duration`, `DaemonEvent`, `binaryVetter`, `sync.Mutex`, `parseGuardEvent`, `buildOneGuard`, `canonicalBinaryPath`, `reloadOnce`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._
- **Should `os.File` be split into smaller, more focused modules?**
  _Cohesion score 0.054098360655737705 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `secret_probe/main.go`, `app-listener documentation`, `time.Duration`, `Installation`?**
  _High betweenness centrality (0.016) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._