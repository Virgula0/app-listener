# Graph Report - app-listener  (2026-12-18)

## Corpus Check
- 621 files · ~1,893,281 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 8, .service 2, .pub 1)

## Summary
- 8121 nodes · 39166 edges · 269 communities (220 shown, 49 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 3403 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `e70eb707`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Guard
- os.File
- IntegrationSuite
- wipe
- daemonconfig_test.go
- networkguard.bpf.c
- monitor.bpf.c
- github.com/charmbracelet/bubbletea.Cmd
- guardUnitTest
- mkdirs
- IntegrationSuite
- fakeGuardRepo
- mutedText
- runView
- User
- .showSized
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
- prepareDaemonStart
- GuardEvent
- picker
- SelectOrphans
- Finder
- Message
- controlServer
- CandidateDir
- secret_probe/main.go
- IntegrationSuite
- absPath
- monitorUnitTest
- selection_test.go
- installPage
- fileedit_model_test.go
- stdio
- editView
- fadeScroll
- NetGuardEvent
- updatePage
- proto.go
- Config
- ListUsers
- .apply
- fakeDaemon
- protectedPage
- GuardInodeKey
- BrowserPolicy
- journal
- User
- inode_dev
- wm.go
- sync.Mutex
- github.com/charmbracelet/bubbles/textarea.Model
- ConfinedEntry
- vaultfs.go
- rcUser
- liveSession
- watchSet
- update_test.go
- highlight_test.go
- string
- bpfstats/main.go
- migrate_test.go
- codecheck/main.go
- changelog.go
- dialLiveSession
- wait
- Recorder
- op
- IntegrationSuite
- installSSHAgent
- runNetworkMonitor
- LockdownStatus
- secretJudge
- feed.go
- .filterEvent
- daemon mode (fscrypt + whitelist lifecycle)
- FORWARD temporary -w/-b whitelist grants
- policyEditor
- parseGuardEvent
- launch_probe.c
- NetGuard
- check-compatibility.sh
- BPF verifier 1M-insn complexity budget
- Inode-based (dev:ino) executable identity
- EventType
- expandPlaceholders
- buildOneGuard
- Well-known bypass classes
- Binary
- jit_provenance.c
- ptrace_seize.c
- recordops.c
- Vault
- Build & sign release assets (reusable workflow)
- btrfsLayoutFrom
- recordFlow
- IntegrationSuite
- protected_test.go
- daemon.conf reference
- IntegrationSuite
- GenerateConf
- bufio.Reader
- IntegrationSuite
- IntegrationSuite
- Regenerate eBPF bindings in pinned builder image
- go_pkg_github_com_testcontainers_testcontainers_go
- RefreshSection
- WebSocket /ws client
- .ExpandLibDirWriters
- install.sh
- Vault
- ReadInstallCert
- make test-integration (rootful Docker suite)
- IntegrationSuite
- daemon: permanent protection with encryption at rest
- testing.T
- trace-app-libs.sh
- IntegrationSuite
- Parse
- Bun TMPDIR redirect with reserved .bun-* name
- Daemon self-protection (selfguards.go)
- github.com/Virgula0/app-listener
- network-monitor mode
- uninstall subcommand
- time.Duration
- serve.go
- currentSession
- daemon_multicall_test.go
- Ledger
- pinstate_test.go
- WithBottomBar
- classify
- UI
- fakeStore
- Monitor
- IntegrationSuite
- RunCmd
- io/fs.FileInfo
- maintainerKeeper
- AdmitSelfInHandover
- Installation
- backend_test.go
- graphify-refresh.sh
- layout.go
- secretGates
- IntegrationSuite
- trustManager
- github.com/spf13/cobra.Command
- shell
- Limitations
- update/update.go
- newTestTarget
- filevault_test.go
- session
- planUpdaters
- NetEventType
- IntegrationSuite
- inet_connect.c
- netinject.c
- process_vm_readv.c
- LibraryClosure
- os.FileMode
- go_pkg_strings
- parseDaemonEvents
- KernelDev
- Binary trust
- guard: block file access by program
- network-guard: block network access by program
- mountsUnitTest
- ensurePortAnchors
- time.Time
- Self-updating apps and the catalog
- net_tester/main.go
- wire.go
- os.FileInfo
- Pulse
- kernel-prof.sh
- runDaemonUndumpable
- pathCache
- auditGroupCoverage
- DaemonEvent
- Plan
- SanitizeText
- mountTable
- monitor
- IntegrationSuite
- .netIntegrityContainer
- plan_test.go
- .eventTypeAllowed
- runNetworkGuard
- fileedit_symlink_test.go
- unix_connect.c
- IntegrationSuite
- bleedLayout
- newTestVetter
- runMonitor
- configedit_test.go
- IntegrationSuite
- selfGuards
- run.go
- sshConfigScan
- edit-protected
- supersede_probe.c
- sources_test.go
- inspector_probe.c
- tempGrantSetup
- IntegrationSuite
- github.com/Virgula0/app-listener/tools/codecheck
- github.com/charmbracelet/lipgloss.Style
- maintainer/plan.go
- eventUnitTest
- RefreshCatalog
- rcTarget
- Troubleshooting
- IntegrationSuite
- certifyInstall
- procstats.go
- openLedger
- browserPolicy
- runBackend
- writeWithin
- unifiedDiffLines
- IntegrationSuite
- main_test.go
- IntegrationSuite
- settled.go
- uninstallAll
- VouchedDevs
- app-listener documentation
- linkView
- .runEditorHarness
- Vault
- golang.org/x/sys/unix.Timespec
- Development
- RunWith
- parseKernelRelease
- network monitor: see what a program talks to
- monitor.md
- daemon-config.md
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

## Communities (269 total, 49 thin omitted)

### Community 0 - "Guard"
Cohesion: 0.04
Nodes (28): deferredBinary, exeRow, keptEntries, rootHandle, supersededBinary, BinaryEntry, TestCheckBinaryEventsReadOnlyAcceptsUnrestricted(), checkBtrfsKeys() (+20 more)

### Community 1 - "os.File"
Cohesion: 0.03
Nodes (85): openOrMakeDir(), checkFreshDir(), openDirNoFollow(), renewDir(), setConfinedHomes(), confirmUserPlaced(), forwardCheck(), heldRole (+77 more)

### Community 2 - "IntegrationSuite"
Cohesion: 0.09
Nodes (8): configBinaryLines(), IntegrationSuite, probeExeAs(), procGateMatrix(), procReadProbe(), rawExec(), shQuote(), watchPathsInConfig()

### Community 3 - "wipe"
Cohesion: 0.12
Nodes (19): deprovisionKind, isFileVaultCiphertext(), isRegularFileTarget(), classifyDeprovision(), classifyDeprovisionErr(), hasEncryptionPolicy(), isLockedRegularFileErr(), isNotEncryptedErr() (+11 more)

### Community 4 - "daemonconfig_test.go"
Cohesion: 0.06
Nodes (95): TestSetSectionWhitelistPreservesGroupStructure(), Load(), ResolvePendingPaths(), hasBinary(), hasPendingBinary(), TestElectronAppsBlockParsed(), TestElectronAppsBlockRejectsMalformedLines(), TestEncryptionGroupsSkipsLibDirs() (+87 more)

### Community 5 - "networkguard.bpf.c"
Cohesion: 0.09
Nodes (51): prctl_gate(), guard_task_prctl(), admit_refusal(), check_watched(), code_vouched(), emit_event(), emit_gate(), env_loader() (+43 more)

### Community 6 - "monitor.bpf.c"
Cohesion: 0.11
Nodes (48): current_exe(), emit_dentry(), emit_event(), emit_event_kern(), emit_file_write(), emit_kern(), emit_unix_peer(), emit_user() (+40 more)

### Community 7 - "github.com/charmbracelet/bubbletea.Cmd"
Cohesion: 0.04
Nodes (45): recordTickCmd(), recordModel, diffModel, editorModel, listenForDaemonEvents(), tickDaemonStats(), formatGuardEventLine(), sanitizeTerminalText() (+37 more)

### Community 8 - "guardUnitTest"
Cohesion: 0.05
Nodes (22): addErrKind, ReplacementCheck, classifyAddErr(), guardModeKey(), addRecorder(), copySelf(), guardUnitTest, runTool() (+14 more)

### Community 9 - "mkdirs"
Cohesion: 0.11
Nodes (42): configuredUnder(), newWatchPattern(), newFakeInotify(), TestConfiguredUnder(), TestWatchSetBinaryWriteTriggersNotMkdir(), TestWatchSetFloodIsCapped(), TestWatchSetHomeDepartureTriggersRefresh(), TestWatchSetIntermediateDepartureNeedsConfiguredPath() (+34 more)

### Community 10 - "IntegrationSuite"
Cohesion: 0.23
Nodes (5): guardBinaryFlag(), IntegrationSuite, guardNetTypesForComm(), netGuardBlockedEventCount(), netGuardHasBlockedEvent()

### Community 11 - "fakeGuardRepo"
Cohesion: 0.07
Nodes (17): forwardRequest, TempBinary, TemporaryGrant, TempRule, applyTempGrants(), closeTempBinaries(), TemporaryAccess, logTempGrant() (+9 more)

### Community 12 - "mutedText"
Cohesion: 0.06
Nodes (46): filesPage, multiAnswer, panel, recordForm, newLogo(), newBinaryList(), newBinaryRow(), newCheck() (+38 more)

### Community 13 - "runView"
Cohesion: 0.07
Nodes (16): logGrid, logHook, logLine, runView, stageItem, stageState, journalLine(), TestJournalLine() (+8 more)

### Community 14 - "User"
Cohesion: 0.08
Nodes (31): fdPath(), notFUSE(), openAnchoredRoot(), pinAnchored(), fileID(), openBunTmp(), plantBun(), TestOpenBunTmp_KeepsVettedDir() (+23 more)

### Community 15 - ".showSized"
Cohesion: 0.11
Nodes (10): installUI, resizeWatch, sizedDialog, newFadeScroll(), ask(), diffText(), promptBody(), MultiSelectKeymap() (+2 more)

### Community 16 - "IntegrationSuite"
Cohesion: 0.10
Nodes (8): attrOpCase, eventsForPath(), IntegrationSuite, guardDeltaEvents(), le64HexKey(), parseGuardEvents(), guardEvent, guardExploitTest

### Community 17 - "guard_trust.bpf.c"
Cohesion: 0.08
Nodes (74): argv0_basename(), argv_argv0(), argv_env(), argv_matched(), argv_not_root(), argv_rule_at(), argv_short(), argv_word() (+66 more)

### Community 18 - "tabs.go"
Cohesion: 0.03
Nodes (23): appTheme, binaryRow, clickPanel, iconTile, iconTileRenderer, navItem, navItemRenderer, panelRenderer (+15 more)

### Community 19 - "fileEditModel"
Cohesion: 0.08
Nodes (11): clipLabel(), humanSize(), listEntries(), clamp(), paneTitle(), sortNodes(), chownUser, fileEditMode (+3 more)

### Community 20 - "networkmonitor.bpf.c"
Cohesion: 0.13
Nodes (26): mc_attest(), mc_basename(), mc_leader_start(), mc_stamp_fork(), mc_stamp_free(), mc_tag_bits(), netg_exec_applet(), netg_task_free() (+18 more)

### Community 21 - "usecase/daemon_test.go"
Cohesion: 0.11
Nodes (59): NewDaemonUseCase(), partitionEncryptionRoots(), newFakeVault(), resource(), slicesClone(), startDaemon(), TestDaemonStopReleasesHoldsBeforeLocking(), TestDaemonUseCaseConstructorMismatch() (+51 more)

### Community 22 - "Resource"
Cohesion: 0.07
Nodes (12): Resource, GuardRepository, ConcurrencyLimit(), encryptionRootOf(), DaemonUseCase, TestRepeatLogOncePerErrorAndOnRecovery(), uniqueEncryptionRoots(), unlockRoots() (+4 more)

### Community 23 - "auth_test.go"
Cohesion: 0.12
Nodes (40): CheckPassword(), Hash(), HashConfigured(), importLegacyHash(), LoadHash(), MigrateLegacyHash(), openLedger(), OriginOf() (+32 more)

### Community 24 - "LaunchRule"
Cohesion: 0.06
Nodes (52): loadDaemonConfig(), noteReloadedSettings(), launchRulesByPath(), refuseUnfitLaunchRules(), TestLaunchRulesByPath(), TestLaunchRulesByPathMergesSpellings(), TestRefuseUnfitLaunchRules(), TestLoadDaemonConfigEmptyResourcesIsCriticalStartup() (+44 more)

### Community 25 - "guard.bpf.c"
Cohesion: 0.07
Nodes (90): add_inode_to_guard(), admit_port(), agent_dialed(), agent_only_use(), btrfs_copy_gate(), bus_key(), chmod_only_drops_write(), code_suspect() (+82 more)

### Community 26 - "TrustGuard"
Cohesion: 0.05
Nodes (24): statFunc, tempGrant, tempMaskOp, tempRow, trustHook, trustRows, ensureBtrfsLayout(), deleteResKeys() (+16 more)

### Community 27 - "collectDeletePlan"
Cohesion: 0.07
Nodes (50): applyCatalogDelete(), collectDeletePlan(), confirmDelete(), decryptTargets(), decryptWithBar(), dropNestedRoots(), isStrictlyInside(), libraryBlockName() (+42 more)

### Community 28 - "loginServer"
Cohesion: 0.11
Nodes (18): markReady(), markReadyWithLogin(), notifySystemdReady(), hasSentinel(), lockDownMode(), lockParent(), makeRuntimeDir(), onParentMount() (+10 more)

### Community 29 - "golang.org/x/sys/unix.Stat_t"
Cohesion: 0.13
Nodes (20): placedWalk, treeJudge, confineBelow(), inUserHome(), GlobSystemPlaced(), placedDir(), placedEntry(), placedFileStat() (+12 more)

### Community 30 - "cursor.go"
Cohesion: 0.06
Nodes (18): binaryList, buttonCursor, handCheckGroup, handRadioGroup, handSelect, handCursor(), handCursors(), handCursorsOn() (+10 more)

### Community 31 - "TestMonitorUseCaseLifecycle"
Cohesion: 0.17
Nodes (13): NewGuardUseCase(), NewMonitorUseCase(), NewNetworkGuardUseCase(), newFakeMonitorRepo(), newFakeNetworkGuardRepo(), TestGuardUseCaseLifecycle(), TestGuardUseCaseStartError(), TestMonitorUseCaseLifecycle() (+5 more)

### Community 32 - "prepareDaemonStart"
Cohesion: 0.08
Nodes (27): CheckBPFLSM(), CheckEBPF(), configureDaemonLogging(), confirmMasterKeyOverwrite(), newPinGeneration(), prepareDaemonStart(), resolveConfigPath(), runBPFCheck() (+19 more)

### Community 33 - "GuardEvent"
Cohesion: 0.06
Nodes (23): holdHeadless(), HeadlessLine(), taintOwner, snapGuard, nextLabel(), TestDeliverLabelsCrossResourceProcessGates(), TestDispatchFullChannelNeverDropsDenials(), TestDispatchWithoutAllowedEvents() (+15 more)

### Community 34 - "picker"
Cohesion: 0.08
Nodes (31): keyEntry, listOpts, pickEntry, picker, pickMode, treeSearch, lstatOf(), outsideHardlinks() (+23 more)

### Community 35 - "SelectOrphans"
Cohesion: 0.20
Nodes (17): modifiedContextWithSource(), appProtectorSet(), CleanOrphans(), isAppProtector(), listPolicies(), listProtectors(), orphanedPolicies(), orphanedProtectors() (+9 more)

### Community 36 - "Finder"
Cohesion: 0.15
Nodes (19): findButton, span, findAll(), Finder, lowerRunes(), NewFinder(), newFindInput(), overlay() (+11 more)

### Community 37 - "Message"
Cohesion: 0.10
Nodes (11): checkSecret(), checkTrustLine(), trustRows(), pingInterval(), backend, backendOp, backendState, OpenLedger() (+3 more)

### Community 38 - "controlServer"
Cohesion: 0.16
Nodes (10): authSelfPeer(), readClientLines(), startControlServer(), streamEvents(), TestEditControlSessionEndIdempotent(), TestRecordFailureLockout(), configEditor, controlServer (+2 more)

### Community 39 - "CandidateDir"
Cohesion: 0.07
Nodes (44): systemPatterns(), systemRule(), binaryLaunchRules(), collectDiffAdditions(), TestUncoveredCandidates(), uncoveredCandidates(), orphanScanPaths(), TestOrphanScanPathsSkipsRuntimeAndAnchors() (+36 more)

### Community 40 - "secret_probe/main.go"
Cohesion: 0.18
Nodes (31): busPath(), connexec(), connFD(), createItem(), dial(), dupkey(), execInto(), failf() (+23 more)

### Community 41 - "IntegrationSuite"
Cohesion: 0.20
Nodes (3): exploitTest, newEventTypes(), IntegrationSuite

### Community 42 - "absPath"
Cohesion: 0.04
Nodes (11): IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite, IntegrationSuite (+3 more)

### Community 43 - "monitorUnitTest"
Cohesion: 0.15
Nodes (4): sameInode(), dirTarget(), newMountTable(), monitorUnitTest

### Community 44 - "selection_test.go"
Cohesion: 0.22
Nodes (11): clipboardText(), setClipboard(), cellOf(), repeat(), selKey(), TestSelectionEditing(), TestSelectionLargeDelete(), TestSelectionMouseDrag() (+3 more)

### Community 45 - "installPage"
Cohesion: 0.10
Nodes (14): actionGate, binSource, installAction, InstallMode, installPage, InstallRequest, Options, UninstallHooks (+6 more)

### Community 46 - "fileedit_model_test.go"
Cohesion: 0.20
Nodes (26): newFileEditModel(), inodeOf(), maxLineWidth(), selectNamed(), TestChmodSuidEndToEnd(), TestFileChmod(), TestFileChmodTypedThenChown(), TestFileChownFlow() (+18 more)

### Community 47 - "stdio"
Cohesion: 0.06
Nodes (4): main(), report(), put(), wait_then_read()

### Community 48 - "editView"
Cohesion: 0.10
Nodes (11): codeEntry, editView, Entry, selectable(), fileSize(), joinRel(), newCodeEntry(), newEditView() (+3 more)

### Community 49 - "fadeScroll"
Cohesion: 0.06
Nodes (18): fadeBar, fadeBarRenderer, fadeScroll, fadeScrollRenderer, encodeTable(), TestAdaptiveGridDropsColumns(), TestEncodeTable(), fadeScrollOf() (+10 more)

### Community 50 - "NetGuardEvent"
Cohesion: 0.16
Nodes (6): snapNetGuard, NetGuardEvent, protoString(), netGuardEventLine, netGuardEventMsg, netGuardModel

### Community 51 - "updatePage"
Cohesion: 0.11
Nodes (18): anyDaemonRunning(), installedBinary, latestRelease, updatePage, hashFile(), hashReader(), readInstalled(), probeSystem() (+10 more)

### Community 52 - "proto.go"
Cohesion: 0.06
Nodes (27): Client, File, Progress, TrustItem, User, childEnv(), launch(), Start() (+19 more)

### Community 53 - "Config"
Cohesion: 0.05
Nodes (92): agentSocketEnv(), agentSocketPaths(), allowedEnv(), sectionRoots(), TestAgentSocketEnvLeavesOutWhatDoesNotFit(), TestAllowedEnvKeepsOnlyRootPlaced(), scopedRule, SecretScope (+84 more)

### Community 54 - "ListUsers"
Cohesion: 0.04
Nodes (101): browserPolicyLabel(), browserPolicyOffer(), entryConfigured(), entryPresent(), installBrowserPolicy(), offerBrowserPolicies(), askBunTmpdirUsers(), bunEntryConfigured() (+93 more)

### Community 55 - ".apply"
Cohesion: 0.14
Nodes (10): TestApplyKeepsConfirmedLedgerVerdict(), TestApplyPinsUserBinariesAndRetriesStale(), TestApplyRefusesUnpreparedFilesystemBeforeTouchingAnything(), TestApplyRollsBackOnRefusal(), testPlan(), applier, ledgerOps, PlannedBinary (+2 more)

### Community 57 - "protectedPage"
Cohesion: 0.05
Nodes (23): backendLink, checkGrid, configView, forwardForm, forwardView, handCheck, protectedPage, recordReview (+15 more)

### Community 58 - "GuardInodeKey"
Cohesion: 0.03
Nodes (62): engine, inodeBatchFn, portOwner, refusedReplacements, resInfo, TestNearestRootClaims(), TestTieRank(), confineConnect() (+54 more)

### Community 59 - "BrowserPolicy"
Cohesion: 0.26
Nodes (12): BrowserPolicy, anyList(), chromiumPolicy(), firefoxBlock(), firefoxFilter(), firefoxSeed(), parsePolicies(), pruneFirefoxBlock() (+4 more)

### Community 60 - "journal"
Cohesion: 0.13
Nodes (8): TestRingKeepsNewest(), fakeGuard, fakeMonitor, fakeNet, fakeNetGuard, fakeNetMonitor, journal, NetGuardConfig

### Community 61 - "User"
Cohesion: 0.29
Nodes (14): bunRedirectInstalled(), BunTmpDir(), TestHasRCBlocksTrackEnsureAndRemove(), applyRC(), bunTargets(), EnsureBunLauncherEnv(), EnsureBunTmpDir(), HasBunLauncherEnv() (+6 more)

### Community 62 - "inode_dev"
Cohesion: 0.09
Nodes (35): exe_is_superseded(), exe_last_link_key(), exe_note_freed(), exe_note_supersede(), exe_refused(), exe_seq_now(), exe_stamp_exec(), exe_stamp_fork() (+27 more)

### Community 63 - "wm.go"
Cohesion: 0.11
Nodes (25): detectWM(), reachable(), centered(), Detect(), FitSize(), Session, hyprlandSocket(), i3RuntimeSocket() (+17 more)

### Community 64 - "sync.Mutex"
Cohesion: 0.05
Nodes (29): fyneLogFilter, newFilesPage(), netGuardPill(), NetworkGuardRepository, newActivity(), newExeResolver(), Files, FileSpec (+21 more)

### Community 65 - "github.com/charmbracelet/bubbles/textarea.Model"
Cohesion: 0.07
Nodes (40): class, lineStyles, pos, viewportState, classOf(), column(), dedent(), Edit() (+32 more)

### Community 66 - "ConfinedEntry"
Cohesion: 0.13
Nodes (29): binaryVerifyState, HashStore, sharedHashEntry, ConfinedEntry(), claimHash(), hashFileShared(), hashPathShared(), HashStats() (+21 more)

### Community 67 - "vaultfs.go"
Cohesion: 0.11
Nodes (26): entryOf(), DefaultNewFileMode(), FileModeToUnixMode(), IsBinaryContent(), IsOctalMode(), ParseMode(), sameOwner(), inodeOf() (+18 more)

### Community 68 - "rcUser"
Cohesion: 0.20
Nodes (24): TestRemoveSSHAgentShellEnvKeepsSSHConfig(), EnsureAddKeysToAgent(), EnsureSSHAgentEnv(), rcBlock(), rcTargets(), RemoveSSHAgentEnv(), SSHAgentEnvCurrent(), sshConfigTarget() (+16 more)

### Community 69 - "liveSession"
Cohesion: 0.19
Nodes (10): parseErr(), TestLiveSessionConfigAndPut(), TestLiveSessionWatchAndPinger(), chooseResources(), eventsLabel(), forwardBinaries(), holdForward(), normalizedEvents() (+2 more)

### Community 70 - "watchSet"
Cohesion: 0.12
Nodes (17): refreshAdmits(), TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(), addSystemBinary(), catalogPatterns(), catalogWatchPlan(), inHome(), isSymlink(), systemBinaryPatterns() (+9 more)

### Community 71 - "update_test.go"
Cohesion: 0.07
Nodes (28): newerThanInstalled(), parseChecksum(), parsePublicKey(), rsaPublicKeyPEM(), signedChecksum(), TestAssetsFor(), TestFetchGUIWithoutAsset(), TestFetchReleaseByTag() (+20 more)

### Community 72 - "highlight_test.go"
Cohesion: 0.13
Nodes (22): New(), SetText(), TestCursorDoesNotBlink(), TestSetTextStartsAtFirstLine(), Highlighter, lexerFor(), NewHighlighter(), shebangLexer() (+14 more)

### Community 73 - "string"
Cohesion: 0.13
Nodes (7): denied(), main(), dump_via_debugfs(), main(), probe_open(), denied(), main()

### Community 74 - "bpfstats/main.go"
Cohesion: 0.15
Nodes (21): guardSpec(), TestGuardSpecKeepsIoctlCompatOnlyWhereKernelHasIt(), verifyCollection(), VerifyLoad(), applyInodeCapacity(), TestApplyInodeCapacity(), InertProgram(), KernelHasFunc() (+13 more)

### Community 75 - "migrate_test.go"
Cohesion: 0.08
Nodes (29): offerLeftoverCleanup(), RemoveLeftover(), stripImmutableFlags(), swapInPlaintext(), TestCopyXattrsPreservesUserAttributes(), TestDecryptFileRefusesNonEncrypted(), TestDecryptMissingPath(), TestDecryptRefusesExistingTempDir() (+21 more)

### Community 76 - "codecheck/main.go"
Cohesion: 0.09
Nodes (22): finding, srcFile, collect(), deadcodeRun(), deadFuncs(), eachFunc(), fail(), fieldLists() (+14 more)

### Community 77 - "changelog.go"
Cohesion: 0.17
Nodes (22): changelogText(), cumulativeChangelog(), newChangelogModel(), newReleaseWindow(), releasesSince(), rel(), tags(), TestChangelogModelOtherKeysDoNotQuit() (+14 more)

### Community 78 - "dialLiveSession"
Cohesion: 0.09
Nodes (26): auditAfterEdit(), TestValidatePassword(), ValidatePassword(), dialLiveSession(), applyEdit(), checkAndApply(), editAgain(), fetchConfig() (+18 more)

### Community 79 - "wait"
Cohesion: 0.12
Nodes (3): dump(), hold_forever(), main()

### Community 80 - "Recorder"
Cohesion: 0.16
Nodes (15): Target, drain(), Recorder, Target, monitorTargets(), newRecorder(), selfExe(), Start() (+7 more)

### Community 81 - "op"
Cohesion: 0.17
Nodes (11): clearExcept(), createTemp(), holds(), removeDir(), ignoreNotExist(), openDir(), removeAll(), removeAllDepth() (+3 more)

### Community 82 - "IntegrationSuite"
Cohesion: 0.24
Nodes (6): netMonitorEvent, fmtEvents(), IntegrationSuite, netMonitorDeltaEvents(), netMonitorHasTypes(), parseNetMonitorEvents()

### Community 83 - "installSSHAgent"
Cohesion: 0.08
Nodes (33): disableCompetingAgents(), competingAgentsFixture(), openDir(), TestDisableCompetingAgentsDeclinedChangesNothing(), TestDisableCompetingAgentsMasksAndRecords(), dupFD(), installFileAs(), installServices() (+25 more)

### Community 84 - "runNetworkMonitor"
Cohesion: 0.09
Nodes (15): DrainUntilSignal(), ParseEventsFlag(), ParseNetEventsFlag(), parseTypesFlag(), validateForwardEvents(), runHeadless(), runHeadless(), runNetworkMonitor() (+7 more)

### Community 85 - "LockdownStatus"
Cohesion: 0.11
Nodes (21): newLockdownReporter(), TestLockdownReporterMarksSelf(), lockdownReporter, FindHolders(), LockdownStatus, holds(), mapsHold(), ReadLockdownStatus() (+13 more)

### Community 86 - "secretJudge"
Cohesion: 0.10
Nodes (11): placedKey(), secretJudge, SecretService, LiveGuardAt(), Caller, Gate, Role, Scope (+3 more)

### Community 87 - "feed.go"
Cohesion: 0.06
Nodes (41): actionBar, cell, column, counterStrip, dataTable, eventFeed, feedAction, feedSpec (+33 more)

### Community 89 - "daemon mode (fscrypt + whitelist lifecycle)"
Cohesion: 0.18
Nodes (10): Daemon catalog refresh (catalogrefresh.go / catalogwatch.go), exe_supersede.h superseded-key tracking, glob_plant reserved glob name POC, launch_probe risky-launch POC, preload_wait code-suspect POC, supersede_probe reused-inode POC, Daemon boot ordering (Type=notify, Before=user sessions), daemon mode (fscrypt + whitelist lifecycle) (+2 more)

### Community 90 - "FORWARD temporary -w/-b whitelist grants"
Cohesion: 0.21
Nodes (9): CONFIG post-AUTH daemon.conf editing (configedit.go), FORWARD temporary -w/-b whitelist grants, Daemon self-key (GUARD_ALLOW_ROOT) bypass, swap_benign / swap_reader in-place binary swap POC, edit-protected --edit-config, edit-protected subcommand, edit-protected live mode, edit-protected --forward (+1 more)

### Community 91 - "policyEditor"
Cohesion: 0.13
Nodes (12): netGuardTab, policyEditor, policyHooks, policyTab, newPolicyTab(), verbFor(), netWarnings(), newNetGuardTab() (+4 more)

### Community 92 - "parseGuardEvent"
Cohesion: 0.11
Nodes (17): bpfGuardEvent, BusClient, AttestBusClient(), busClientKey(), execStamp(), imageOf(), pidfdPid(), procIdentity() (+9 more)

### Community 93 - "launch_probe.c"
Cohesion: 0.13
Nodes (19): main(), read_full(), serve(), anchor(), copy(), errname(), is_verb(), main() (+11 more)

### Community 95 - "NetGuard"
Cohesion: 0.06
Nodes (26): lsmHook, guardLSMHooks(), TestCoredumpGateRequired(), TestGuardLSMHooksIoctlCompatOnlyWhenPresent(), TestSocketHooksAreRequired(), MulticallNameTags(), reasonText(), eventTypeKey() (+18 more)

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
Nodes (19): snapMonitor, EventType, FileEvent, TestAddBinaryActionsRefusesBeforeWriting(), TestCheckBinaryEventsReadOnlyRejectsRestriction(), specFromForm(), specSummary(), EventTypes() (+11 more)

### Community 100 - "expandPlaceholders"
Cohesion: 0.13
Nodes (8): symlinkTargetGlob(), expandPlaceholders(), TestExpandWhitelist(), TestExtraWatchPathsForSkipsMissing(), LibDirGlob, TrustGlob, reservedGlobs(), splitTrustGlob()

### Community 101 - "buildOneGuard"
Cohesion: 0.07
Nodes (44): buildOneGuard(), ensureRecoverySidecar(), eventFilterOptions(), withResourceKind(), TestEventFilterOptions(), selfEventsFor(), startSelfGuard(), displayEntries() (+36 more)

### Community 102 - "Well-known bypass classes"
Cohesion: 0.24
Nodes (9): btrfs copy-ioctl gate (file_ioctl / file_ioctl_compat), Well-known bypass classes, btrfs_search POC, io_uring POC, open_by_handle_at POC, process_vm_readv POC (remaining monitor gap), raw_block_device POC, statonly stat/statx metadata leak (+1 more)

### Community 103 - "Binary"
Cohesion: 0.14
Nodes (20): lines(), pickBinaries(), pickLibs(), reviewRecording(), beyondEvents(), Classify(), classifyLibs(), finishBinary() (+12 more)

### Community 104 - "jit_provenance.c"
Cohesion: 0.47
Nodes (8): copy_into(), main(), make_temp_copy(), mode_hold(), mode_memfd(), mode_passfd(), mode_self(), report_dlopen()

### Community 105 - "ptrace_seize.c"
Cohesion: 0.21
Nodes (11): main(), peek_buffer(), run_tracer(), run_victim(), wait_for_file(), main(), peek_buffer(), run_tracer() (+3 more)

### Community 106 - "recordops.c"
Cohesion: 0.36
Nodes (15): fail(), fd_of(), in(), main(), op_mmap(), op_read(), op_readdir(), op_write() (+7 more)

### Community 107 - "Vault"
Cohesion: 0.24
Nodes (3): Vault, Open(), WriteFileKeepMeta()

### Community 108 - "Build & sign release assets (reusable workflow)"
Cohesion: 0.31
Nodes (8): Build & sign release assets (reusable workflow), app-listener-gui best-effort build, Promote to stable release workflow, Release workflow (pre-release per push to main), Release promote flow, make check-compatibility, scripts/install.sh one-line installer, update self-update subcommand

### Community 109 - "btrfsLayoutFrom"
Cohesion: 0.15
Nodes (11): BtrfsLayout, fakeTypes, typeSource, btrfsLayoutFrom(), findMember(), memberOffset(), ResolveBtrfsLayout(), btrfsTypes() (+3 more)

### Community 110 - "recordFlow"
Cohesion: 0.16
Nodes (15): encryptBlocker(), confirmAndApply(), confirmExtend(), declined(), offerBackupDeletion(), pickEncryption(), runRecord(), runRecordView() (+7 more)

### Community 112 - "protected_test.go"
Cohesion: 0.20
Nodes (15): fakeLink, isOwnExecutable(), newFakeLink(), protectedShell(), TestForwardRefusesOwnExecutable(), TestProtectedEditFlow(), TestProtectedLiveCardsGated(), TestRecordReviewExtendsAnExistingSection() (+7 more)

### Community 113 - "daemon.conf reference"
Cohesion: 0.09
Nodes (22): A complete example, `allow_lib`, Binary lines and events, daemon.conf reference, `[electron_apps]`, File format, Installer placeholder, `lib_binary` (+14 more)

### Community 115 - "GenerateConf"
Cohesion: 0.06
Nodes (46): TestDiffMergePreservesExistingAndParses(), encryptDirectories(), collectFilesystemPrereqs(), confirmRunPrereq(), resolveFilesystemPrereqs(), askEncryption(), sectionsFromCandidates(), discordCatalogEntry() (+38 more)

### Community 116 - "bufio.Reader"
Cohesion: 0.12
Nodes (17): readConfigPut(), TestReadGrantRequestConfig(), readAuthRequest(), readBareRequest(), readForwardRequest(), readGrantRequest(), readPathLines(), TestReadAuthRequest() (+9 more)

### Community 119 - "Regenerate eBPF bindings in pinned builder image"
Cohesion: 0.33
Nodes (5): CI workflow (lint + test on non-draft PRs), CI lint job (make lint), CI test job (make test), golangci-lint v2 configuration, Issue #45 (clang 14 guard_path_rename over budget)

### Community 120 - "go_pkg_github_com_testcontainers_testcontainers_go"
Cohesion: 0.12
Nodes (7): inNosuidNamespace(), IntegrationSuite, parityKey(), parseParityRecording(), withoutKey(), readSource(), TestGuardHookCoverage()

### Community 121 - "RefreshSection"
Cohesion: 0.04
Nodes (76): appendSectionsAndEdit(), editConfig(), libraryBlocksFromCandidates(), runConfigEditor(), sharedSection(), LibraryBlock, NarrowSection, NestedPresence (+68 more)

### Community 122 - "WebSocket /ws client"
Cohesion: 0.29
Nodes (3): AppListener Shared Session page, WebSocket /ws client, --serve WebSocket mirroring

### Community 124 - ".ExpandLibDirWriters"
Cohesion: 0.11
Nodes (19): IsScript(), TestIsScript(), confSafeMatch(), homeMatchConfined(), symlinkStaysInParent(), TestExpandLibDirWritersGlob(), TestFilterExistingWhitelistSymlinkEscape(), TestSteamLibDirsExcludeScoutRuntime() (+11 more)

### Community 125 - "install.sh"
Cohesion: 0.57
Nodes (6): die(), download(), info(), install.sh script, usage(), warn()

### Community 126 - "Vault"
Cohesion: 0.08
Nodes (34): backingDeviceUnion(), buildGuards(), lockOneRoot(), lockRootRecovering(), makeReloadHandler(), reloadOnce(), reloadSlotsNeeded(), relockStaleVaults() (+26 more)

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
Cohesion: 0.01
Nodes (201): newTestSession(), TestRunSessionIdleTimeoutResetsOnPing(), TestRunSessionStreamsEventsAsActivity(), awaitStartupOrSignal(), TestDaemonSelfBaselineEventsNeverWrites(), TestGroupUnlockSelfEventsIsBaselinePlusMknod(), selfProtectSpecs(), TestAwaitStartupOrSignalAbortsAndLocksDown() (+193 more)

### Community 132 - "trace-app-libs.sh"
Cohesion: 0.60
Nodes (3): conf_directive_values(), list_conf_binaries(), trace-app-libs.sh script

### Community 134 - "Parse"
Cohesion: 0.23
Nodes (15): Parse(), TestParsePortSectionRefusals(), TestPortSectionTakesNoFilesystemPath(), resourceAt(), rulePaths(), scopedFixture(), TestScopedBinaryDeferredOnItsWatchPath(), TestScopedBinaryOnlyItsWatchPath() (+7 more)

### Community 135 - "Bun TMPDIR redirect with reserved .bun-* name"
Cohesion: 0.50
Nodes (4): lib_probe reserved library POC, Bun TMPDIR redirect with reserved .bun-* name, install --diff-catalog, install TUI wizard

### Community 142 - "time.Duration"
Cohesion: 0.12
Nodes (10): drain(), newCatalogRefresher(), readEvents(), swapFile(), TestDebouncerCoalescesAndBoundsWait(), TestDebouncerMinGap(), TestDebouncerPendingCoversWaitAndRun(), catalogRefresher (+2 more)

### Community 143 - "serve.go"
Cohesion: 0.09
Nodes (29): basicAuth(), configureWebSocket(), isInteractiveTerminal(), newServeListener(), newServeServer(), parseResize(), readResizeLoop(), relayServeSignals() (+21 more)

### Community 144 - "currentSession"
Cohesion: 0.13
Nodes (18): readOwnedFile(), restoreSessionEnv(), TestReadOwnedFileRefusesSymlink(), writePrivate(), xauthority(), CopyToClipboard(), credential(), currentSession() (+10 more)

### Community 145 - "daemon_multicall_test.go"
Cohesion: 0.17
Nodes (10): decodeMulticall(), IntegrationSuite, multicallBypasses(), multicallConfig(), uutilsStrays(), vettedGroupIndex(), tailLast(), mcBypass (+2 more)

### Community 146 - "Ledger"
Cohesion: 0.07
Nodes (20): candidates(), confirmAll(), describe(), record(), run(), `allow_env`, `deny_args`, `warn_args`, `deny_env`, `warn_env` (+12 more)

### Community 147 - "pinstate_test.go"
Cohesion: 0.18
Nodes (20): recordPinState(), pinOwnerLikelyAlive(), readPinState(), recoverPinState(), pinStateInode(), TestPinOwnerLikelyAlive(), TestPinOwnerLikelyAliveDeadPID(), TestPinStateRoundTrip() (+12 more)

### Community 148 - "WithBottomBar"
Cohesion: 0.14
Nodes (12): askDecrypt(), decryptDirectories(), decryptStep(), pickDirsToDecrypt(), TestDecryptDirectoriesEmpty(), TestProgressReader(), VerifyEncryptedKeys(), bottomBar (+4 more)

### Community 149 - "classify"
Cohesion: 0.18
Nodes (15): call(), TestClassify(), TestClassifyCreateItemReplace(), TestClassifyItemTypeIsSchema(), TestClassifyOpenCallsExact(), arg(), attributesOf(), classify() (+7 more)

### Community 150 - "UI"
Cohesion: 0.08
Nodes (17): showChangelog(), confirmUpdate(), isTerminal(), TestConfirmUpdateRoutesToActiveUI(), TestConfirmUpdateWithoutTerminalOrUIRefuses(), cancelUI, confirmUI, deleteUI (+9 more)

### Community 152 - "Monitor"
Cohesion: 0.16
Nodes (4): NewMonitor(), putBtrfsLayout(), Monitor, watchedInode

### Community 154 - "RunCmd"
Cohesion: 0.07
Nodes (41): applyLiveRefresh(), buildBinaryIfNeeded(), installBinaryOnly(), markInstallComplete(), preflightDeployedBinary(), runRefreshCatalogOnly(), softenAutomatedRefreshErr(), TestApplyLiveRefreshDeliversReload() (+33 more)

### Community 155 - "io/fs.FileInfo"
Cohesion: 0.20
Nodes (14): clearImmutableFlags(), openFlagged(), stripFlagsAt(), vanishedMidWalk(), copyDirContents(), copyEntry(), copyRegularAt(), copySymlinkAt() (+6 more)

### Community 156 - "maintainerKeeper"
Cohesion: 0.18
Nodes (12): appRunning(), libDirSig(), maintainedApps(), ownedBy(), sameDevice(), startMaintainers(), TestMaintainedAppsNeedTheUsersReadOnlyLibDir(), maintainedApp (+4 more)

### Community 157 - "AdmitSelfInHandover"
Cohesion: 0.21
Nodes (16): takeHandover(), walkReadable(), AdmitSelfInHandover(), handoverGen(), handoverResources(), isHandoverGen(), RetireHandover(), pinNames() (+8 more)

### Community 158 - "Installation"
Cohesion: 0.14
Nodes (14): Browser file:// block, Build from source, Bun-based apps (opencode), Claude Code managed settings, Docker, Facultatives, fscrypt prerequisites, Install subcommands and flags (+6 more)

### Community 159 - "backend_test.go"
Cohesion: 0.23
Nodes (22): call(), editingBackend(), mustRead(), mustWrite(), newTestBackend(), TestBackendAuthRefusedOffline(), TestBackendAuthTimeoutBounds(), TestBackendChownOnlyLoginUsers() (+14 more)

### Community 161 - "layout.go"
Cohesion: 0.43
Nodes (5): adaptiveGrid, gapVBox, cellMin(), rowHeights(), visible()

### Community 162 - "secretGates"
Cohesion: 0.23
Nodes (7): loggedInUsers(), newSecretGates(), secretGates, userGate, SecretRelaySocket(), RegisterBusDir(), UnregisterBusDir()

### Community 164 - "trustManager"
Cohesion: 0.12
Nodes (19): inspectorPaths(), resolveInspectors(), TestInspectorPathsOnlyRootPlaced(), TestResolveInspectorsKeepsOnlyAdmitted(), buildTrustedSet(), TestBuildTrustedSetExcludesLibraryClosure(), closureRejections(), inGuardedTree() (+11 more)

### Community 165 - "github.com/spf13/cobra.Command"
Cohesion: 0.08
Nodes (39): AddHeadlessFlag(), AddServeFlags(), credentialFlagState(), ServeConfig, isLoopbackHost(), ParseServeFlags(), requestedBoolFlag(), validateEnabledServe() (+31 more)

### Community 166 - "shell"
Cohesion: 0.04
Nodes (47): daemonPage, homePage, pageDef, pageID, procStats, reel, runHost, shell (+39 more)

### Community 167 - "Limitations"
Cohesion: 0.07
Nodes (40): offerDaemonStart(), runDiffCatalog(), installGUI(), runMode(), deletePostBackups(), listBackups(), restoreBackups(), findCleanup() (+32 more)

### Community 168 - "update/update.go"
Cohesion: 0.10
Nodes (44): installHooks(), staged(), applyUpdate(), archAssets(), assetsFor(), channelOf(), checkUpdatePreconditions(), confirmUnit() (+36 more)

### Community 169 - "newTestTarget"
Cohesion: 0.22
Nodes (17): FileEngines, NewFiles(), newTestTarget(), since(), TestAddRefusesOverlap(), TestApplyFromBlacklistFailureKeepsOldGuard(), TestApplyFromBlacklistOverlaps(), TestApplyFromWhitelistFailureReportsUnguarded() (+9 more)

### Community 170 - "filevault_test.go"
Cohesion: 0.06
Nodes (58): TestPickEncryptedDirSingleSkipsPicker(), chooseResource(), pickDir(), pickEncryptedDir(), runOfflineEdit(), harnessSuite, classifyRegularFileTarget(), clearRecovery() (+50 more)

### Community 171 - "session"
Cohesion: 0.09
Nodes (9): connectionGone(), peerCred(), placeableAttributes(), TestConnectionGoneOnlyFromTheBus(), TestPlaceableAttributes(), readFrame(), queued, senderQueue (+1 more)

### Community 172 - "planUpdaters"
Cohesion: 0.13
Nodes (20): hardLinked(), libBinaries(), mayUpdate(), planUpdaters(), resourceBinaries(), resourceLinks(), rules(), TestGeneralToolsToWarn_HardLinkIsNoUpdaterButNoWarning() (+12 more)

### Community 173 - "NetEventType"
Cohesion: 0.07
Nodes (20): snapNetMonitor, NetEvent, NetEventType, NetRecord, eventsOrAll(), newNetEventChecks(), BinariesSummary(), TestBinariesSummary() (+12 more)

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
Cohesion: 0.07
Nodes (29): ldConfParser, defaultLibDirs(), elfInterp(), fileExists(), hostView(), ldConfInclude(), ldSoConfDirs(), LdSoPreloadPaths() (+21 more)

### Community 179 - "os.FileMode"
Cohesion: 0.14
Nodes (15): invokingIDs(), TestWriteUserFileRefusesSymlinks(), writeUserFile(), seedPath(), createOwned(), removeCheckedFile(), WriteInstallCert(), AtomicWriteAt() (+7 more)

### Community 180 - "go_pkg_strings"
Cohesion: 0.10
Nodes (20): tempJournalRow, invalidPassword, recordTick, linkedFile, argvMatch, launchRule, trustEvent, textAnswer (+12 more)

### Community 181 - "parseDaemonEvents"
Cohesion: 0.14
Nodes (6): IntegrationSuite, IntegrationSuite, IntegrationSuite, parseDaemonEvents(), daemonEvent, IntegrationSuite

### Community 182 - "KernelDev"
Cohesion: 0.08
Nodes (41): fdStat, rootSlot, BinaryStat, inodeChain(), isProcFD(), mountinfoShowsSbRoot(), mountShowsSbRoot(), openRoot() (+33 more)

### Community 186 - "Binary trust"
Cohesion: 0.20
Nodes (10): Binary ledger, Binary replacement, Binary trust, Browser profiles, Hash cache, Launch rules, Launch scan, Multicall binaries (+2 more)

### Community 187 - "guard: block file access by program"
Cohesion: 0.33
Nodes (6): Executables inside the guarded tree, Flags, guard: block file access by program, Multicall binaries, Replaced binaries, Whitelist and blacklist

### Community 188 - "network-guard: block network access by program"
Cohesion: 0.33
Nodes (6): Code integrity (`-w`), Flags, Multicall binaries, network guard: block network access by program, Replaced binaries, What code integrity cannot stop

### Community 190 - "ensurePortAnchors"
Cohesion: 0.13
Nodes (15): ensureAnchor(), ensurePortAnchors(), ensureRootDir(), ephemeralRange(), parseReservedPorts(), readReservedPorts(), TestParseReservedPorts(), ensureSecretAnchors() (+7 more)

### Community 191 - "time.Time"
Cohesion: 0.22
Nodes (6): LockedError, newWatchSet(), fakeInotify, sweepID, sweepMemo, dirEntry

### Community 192 - "Self-updating apps and the catalog"
Cohesion: 0.40
Nodes (5): Catalog refresh, Self-updating apps, Self-updating apps and the catalog, The catalog, What an entry can't cover

### Community 193 - "net_tester/main.go"
Cohesion: 0.19
Nodes (7): connFD(), tcpClient(), tcpServer(), tcpServerDelayed(), udpRecvLoop(), udpSendLoop(), waitForMarker()

### Community 194 - "wire.go"
Cohesion: 0.17
Nodes (15): dictFrame(), TestDuplicateDictKeyRefused(), TestLearnKeyringFromFirstReply(), TestReadFrame(), decodeFrame(), distinctDictKeys(), encodeWithSerial(), header() (+7 more)

### Community 195 - "os.FileInfo"
Cohesion: 0.19
Nodes (6): migrationTarget, writeTempWithMetadata(), classifyMigrationTarget(), readClassifiedFile(), stampCopyMetadata(), OpenRegularNoFollow()

### Community 197 - "Pulse"
Cohesion: 0.28
Nodes (7): New(), recv(), TestSubDeliversMissedTickLate(), TestSubFiresEveryPeriod(), TestSubscribeDoesNotFireImmediately(), Pulse, Sub

### Community 199 - "runDaemonUndumpable"
Cohesion: 0.18
Nodes (8): newControlManager(), startControlManager(), catchLifecycleSignals(), runDaemon(), runDaemonUndumpable(), writePidFile(), mergeDaemonEvents(), controlManager

### Community 200 - "pathCache"
Cohesion: 0.39
Nodes (4): evalSymlinksOrEmpty(), newPathCache(), pathCache, pathCacheEntry

### Community 201 - "auditGroupCoverage"
Cohesion: 0.20
Nodes (12): auditEntry(), auditFindings(), auditFindingsWithConfig(), auditGroupCoverage(), auditTree(), coveredByWatch(), findResource(), groupWatchPaths() (+4 more)

### Community 202 - "DaemonEvent"
Cohesion: 0.12
Nodes (31): UIDResolver, NewUIDResolver(), drainEphemeral(), hintUnguardedAgent(), newDaemonModel(), runDaemonUI(), runHeadless(), runServedTUI() (+23 more)

### Community 203 - "Plan"
Cohesion: 0.20
Nodes (6): dedupe(), Plan, libOfChosen(), sectionFor(), Existing, ExistingRule

### Community 204 - "SanitizeText"
Cohesion: 0.05
Nodes (30): multicallAdmissible(), newBinaryVetter(), openBinaryVetter(), ownerPaths(), scriptIdentity(), newHashCache(), ds(), TestHashCacheFlushKeepsOnlyThisRunsRows() (+22 more)

### Community 205 - "mountTable"
Cohesion: 0.16
Nodes (9): MountInfo, mountinfoUnitTest, MountByID(), ParseMountinfo(), PathUnder(), ReadMountinfo(), unescapeMountinfo(), userMountable() (+1 more)

### Community 206 - "monitor"
Cohesion: 0.07
Nodes (33): Architectures, BPF-LSM must be active, not just compiled in, Check your host first, Compatibility, Distributions, Kernel floors per mode, Low-end hardware, Mandatory and best-effort hooks (+25 more)

### Community 210 - "plan_test.go"
Cohesion: 0.40
Nodes (12): scanLib(), fixture(), TestApplyRefusesAStageChangedAfterValidation(), TestApplyWritesValidatedContent(), TestPlanDropsWhatTheLibDirHolds(), TestScanAndValidateAcceptsLibDirContent(), TestScanRefusesSpecialFiles(), TestScanUntouchedLibDir() (+4 more)

### Community 211 - ".eventTypeAllowed"
Cohesion: 0.29
Nodes (3): TestEventTypeAllowedConcurrent(), TestSetEventTypesBeforeStartNoRace(), TestSetEventTypesRace()

### Community 212 - "runNetworkGuard"
Cohesion: 0.12
Nodes (21): computeGuardBinaries(), confirmUnsafe(), discoverInfra(), resolveGuardMode(), runNetworkGuard(), runTUI(), WithSuspectsFrom(), DiscoverInfraBinaries() (+13 more)

### Community 213 - "fileedit_symlink_test.go"
Cohesion: 0.25
Nodes (10): mustRead(), mustWrite(), swappedParent(), TestChmodRefusesSymlinkedParent(), TestCreateEntryRefusesPlantedSymlink(), TestCreateEntryRefusesSymlinkedParent(), TestDeleteRefusesSymlinkedParent(), TestSaveFollowsPinnedVaultNotSwappedAncestor() (+2 more)

### Community 214 - "unix_connect.c"
Cohesion: 0.38
Nodes (14): attack_connect(), attack_dgram(), attack_uring(), denied(), fill_addr(), handoff(), hold(), main() (+6 more)

### Community 217 - "newTestVetter"
Cohesion: 0.44
Nodes (10): newTestVetter(), testBinary(), TestVetterBootstrapRecordsThenChecks(), TestVetterLinkKeyedOnLink(), TestVetterRecordLiveUnderLinkLines(), TestVetterRefusesNewLineAfterBootstrap(), TestVetterResolverOnlyApproved(), TestVetterSeesInPlaceRewriteThroughSharedHashes() (+2 more)

### Community 218 - "runMonitor"
Cohesion: 0.10
Nodes (19): BuildEBPFTargets(), RawTarget, isSubDir(), MakeDisplayPaths(), pathWithinDir(), ResolveTargets(), validatePair(), ValidateTargets() (+11 more)

### Community 219 - "configedit_test.go"
Cohesion: 0.47
Nodes (9): newTestConfigEditor(), readFile(), TestConfigEditorApply(), TestConfigEditorRefusals(), TestConfigEditorRefusesNewMulticallLine(), TestConfigEditorRestoresOnFailedReload(), TestRunConfigEditOverTheSocket(), TestRunConfigEditRefusedDuringALiveSession() (+1 more)

### Community 221 - "selfGuards"
Cohesion: 0.33
Nodes (6): ensurePinStateFilePlaceholder(), ensurePlaceholder(), bootstrapSelfProtectPlaceholders(), newSelfGuards(), startSelfGuards(), selfGuards

### Community 222 - "run.go"
Cohesion: 0.36
Nodes (8): planFrom(), newStage(), Run(), runSandbox(), tail(), TestCopyScriptHoldsOnlyTheConfirmedContent(), Spec, stage

### Community 223 - "sshConfigScan"
Cohesion: 0.25
Nodes (6): sshConfigScan, hasGlobMeta(), sshConfigInputs(), sshIncludeArgs(), TestSSHConfigInputs(), TestSSHIncludeArgs()

### Community 224 - "edit-protected"
Cohesion: 0.20
Nodes (10): edit-protected, Editing the daemon config, Editor keys, Exit audit, Extending a path `daemon.conf` already guards, Non-interactive writes, Offline and live mode, Recording a new path: `config record` (+2 more)

### Community 225 - "supersede_probe.c"
Cohesion: 0.76
Nodes (6): answer(), main(), read_ok(), read_secret(), run_child(), spin()

### Community 226 - "sources_test.go"
Cohesion: 0.18
Nodes (6): libDirDev(), newSources(), TestSourcesHoldFilesAndArchiveMembers(), TestSourcesRefuseOtherFilesystem(), writeTar(), sources

### Community 227 - "inspector_probe.c"
Cohesion: 0.56
Nodes (8): check_attach(), check_exe(), check_mem(), check_root(), check_vmread(), main(), report(), traced_exec()

### Community 228 - "tempGrantSetup"
Cohesion: 0.29
Nodes (8): journalTo(), tempBinary(), tempGrantSetup(), TestGrantTemporaryAccessJournalsBeforeApplyAndClearsAfterRevoke(), TestGrantTemporaryAccessRefusals(), TestGrantTemporaryAccessRevokesOnInPlaceRewrite(), TestGrantTemporaryAccessRollsBackOnApplyFailure(), tempTrace

### Community 231 - "github.com/charmbracelet/lipgloss.Style"
Cohesion: 0.22
Nodes (5): fg(), markStyle(), formatType(), padStyled(), formatNetType()

### Community 232 - "maintainer/plan.go"
Cohesion: 0.27
Nodes (7): isWhiteout(), opaque(), pathByte(), pathRecord(), TestPathRecord(), opKind, walker

### Community 233 - "eventUnitTest"
Cohesion: 0.27
Nodes (4): BpfEvent, eventUnitTest, Cstr(), DecodeBpfEvent()

### Community 234 - "RefreshCatalog"
Cohesion: 0.07
Nodes (39): logRefreshChange(), sameConfig(), discordRefreshFixture(), TestRefreshOnceAppliesAndReloads(), TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(), TestRefreshOnceRestoresTheFileWhenTheReloadFails(), TestRefreshOnceSkipsAConfigChangedSinceLoad(), TestLogRefreshChange() (+31 more)

### Community 235 - "rcTarget"
Cohesion: 0.38
Nodes (10): rcTarget, appendRCBlock(), ensureLastRCBlock(), ensureRCBlock(), lastRCText(), openOwnedRegular(), removeRCBlock(), replaceRCBlock() (+2 more)

### Community 236 - "Troubleshooting"
Cohesion: 0.17
Nodes (12): A crashed app left no core dump, A program I use is denied, After a package update replaced a binary, An app breaks and nothing is logged, An Electron app won't start: `op=STAT comm=chrome_crashpad ... path=.../Crashpad`, Backups, Check the guard by hand, Encryption key errors (+4 more)

### Community 238 - "certifyInstall"
Cohesion: 0.25
Nodes (9): certifyInstall(), checkInstalledMatchesSource(), checkRunningBinaryMatchesInstalled(), fileSHA256(), runningExe(), runningInstalledBinary(), sameContent(), TestCheckRunningBinaryMatchesInstalled() (+1 more)

### Community 239 - "procstats.go"
Cohesion: 0.30
Nodes (9): Stats, parseKBValue(), parseStat(), parseStatus(), Read(), TestReadConcurrentRace(), TestStatsFieldsNonZero(), TestStatsValuesMonotonic() (+1 more)

### Community 240 - "openLedger"
Cohesion: 0.33
Nodes (9): ConfirmGiven(), ConfirmPending(), stillHolds(), openLedger(), TestConfirmGivenNeedsTheReviewedContent(), TestConfirmPendingNeverOpensALineTheLedgerDoesNotRefuse(), TestConfirmPendingOnlyWhatWasRefusedAndIsStillThere(), TestPendingRowsSkipChangedContent() (+1 more)

### Community 241 - "browserPolicy"
Cohesion: 0.42
Nodes (9): browserPolicy(), policyDoc(), TestChromiumPolicyConflicts(), TestChromiumPolicyInstallRemove(), TestFirefoxPolicyConflicts(), TestFirefoxPolicyFreshInstallRemove(), TestFirefoxPolicyMergesExisting(), TestFirefoxPolicySeedsFromDistribution() (+1 more)

### Community 242 - "runBackend"
Cohesion: 0.36
Nodes (6): reserveStdout(), runBackend(), LiveModeAvailable(), requireRoot(), runEditProtected(), runLive()

### Community 243 - "writeWithin"
Cohesion: 0.25
Nodes (8): atomicWriteAt(), refuseExistingSymlink(), TestWriteWithin_PlainFile(), TestWriteWithin_RefusesSymlinkDirComponent(), TestWriteWithin_RefusesSymlinkTarget(), TestWriteWithin_RejectsEscape(), writeAndSync(), writeWithin()

### Community 244 - "unifiedDiffLines"
Cohesion: 0.32
Nodes (7): groupOpCodes(), isHeaderLine(), slideOp(), slideToHeaders(), TestSlideToHeadersKeepsAValidEdit(), unifiedDiffLines(), unifiedRange()

### Community 246 - "main_test.go"
Cohesion: 0.13
Nodes (6): IntegrationSuite, infraContainerPaths(), TestIntegrationSuite(), TestMain(), helperChild(), TestMain()

### Community 248 - "settled.go"
Cohesion: 0.46
Nodes (6): readlinkat(), openBeneath(), dirHoldsOnly(), entryMatches(), fileHolds(), holdsOnly()

### Community 249 - "uninstallAll"
Cohesion: 0.11
Nodes (22): releaseBuild(), Run(), confirmKeyDeletion(), run(), runUninstall(), RunWith(), removeKeyAndEmptyDir(), removeMasterKey() (+14 more)

### Community 250 - "VouchedDevs"
Cohesion: 0.29
Nodes (7): hostVouchedDevs(), isFuseType(), parseMountDev(), VouchedDevs(), TestParseMountDevMatchesStatEncoding(), TestVouchedDevs(), TestVouchedDevsFailsClosed()

### Community 251 - "app-listener documentation"
Cohesion: 0.33
Nodes (6): app-listener documentation, Command tree, Getting started, Modes, Operating, The daemon in depth

### Community 252 - "linkView"
Cohesion: 0.43
Nodes (3): linkTarget(), entryKind, linkView

### Community 256 - "Development"
Cohesion: 0.33
Nodes (6): Demo GIFs, Development, Docker, Makefile targets, Profiling, Tests

### Community 257 - "RunWith"
Cohesion: 0.16
Nodes (15): needsBinary(), RunWith(), TestNeedsBinary(), TestRunWithRefusesDeployWithoutBinary(), TestRunWithRefusesNonHeadlessBinary(), stagedBinary, Mode, Request (+7 more)

### Community 258 - "parseKernelRelease"
Cohesion: 0.67
Nodes (4): ciliumVersion, parseKernelRelease(), TestParseKernelRelease(), unameKernelVersion()

### Community 261 - "network monitor: see what a program talks to"
Cohesion: 0.50
Nodes (4): Events, Flags, Multicall binaries, network monitor: see what a program talks to

### Community 262 - "monitor.md"
Cohesion: 0.50
Nodes (3): Events, Flags, monitor: see what touches a path

## Knowledge Gaps
- **35 isolated node(s):** `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite` (+30 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 733 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **49 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `absPath()` connect `absPath` to `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `IntegrationSuite`, `.netIntegrityContainer`, `daemon_multicall_test.go`, `IntegrationSuite`, `main_test.go`, `IntegrationSuite`, `parseDaemonEvents`, `IntegrationSuite`, `go_pkg_github_com_testcontainers_testcontainers_go`?**
  _High betweenness centrality (0.038) - this node is a cross-community bridge._
- **What connects `github.com/Virgula0/app-listener`, `IntegrationSuite`, `IntegrationSuite` to the rest of the system?**
  _35 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Guard` be split into smaller, more focused modules?**
  _Cohesion score 0.04471744471744472 - nodes in this community are weakly interconnected._
- **Why does `Guard` connect `Guard` to `sync.Mutex`, `GuardEvent`, `os.File`, `TrustGuard`, `ConfinedEntry`, `buildOneGuard`, `Pulse`, `CandidateDir`, `guardUnitTest`, `DaemonEvent`, `go_pkg_strings`, `secretJudge`, `KernelDev`, `fakeDaemon`, `GuardInodeKey`, `selfGuards`, `Vault`, `time.Time`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `os.File` be split into smaller, more focused modules?**
  _Cohesion score 0.033535353535353536 - nodes in this community are weakly interconnected._
- **Why does `monitor()` connect `monitor` to `secret_probe/main.go`, `time.Duration`, `app-listener documentation`, `Installation`?**
  _High betweenness centrality (0.019) - this node is a cross-community bridge._
- **Should `IntegrationSuite` be split into smaller, more focused modules?**
  _Cohesion score 0.0943859649122807 - nodes in this community are weakly interconnected._