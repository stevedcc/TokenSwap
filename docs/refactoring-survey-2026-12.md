# Refactoring survey, December 2026

A survey of behaviour-preserving refactorings and simplifications in TokenSwap, taken at `main` 4ac1697 (17 December
2026). Line numbers are as of that commit. Each finding gives its evidence, the proposed change, a risk and a rough
size; the list is ranked by value ÷ risk. The low-risk items at the top were carried out as separate draft pull
requests (section 1); everything else is left for a human to decide.

**Out of bounds** (another brief is restructuring them; read, not edited): `TswapCore/Extract/{Detection, Exclusions,
SettingShapes, ExtractScan, ExtractConversion, EnvEntries, ElsewhereScan, EmbeddedConfig, ExtractPlan}.cs`,
`TswapTests/Extract/`, the `release/*` branches, `docs/release-notes/` and `docs/briefs/`. The brief also names
`TswapCore/Extract/MarkerFill.cs` and `JsonMarkerFill.cs`, which don't exist there: they are
`TswapCore/Markers/MarkerFill.cs` and `TswapCore/Markers/JsonMarkerFill.cs`. This survey treats those two as out of
bounds too. `TswapCli/Commands/ExtractCommand.cs` and `ExtractAttachRule.cs` are not on the list, but were left
untouched as well, so that the other brief's restructuring doesn't meet conflicts from here.

**How it was surveyed.** A script looked for runs of six or more identical lines across files. Three read-only
passes covered `TswapCli/`, `TswapCore/` (without `Extract/`) and `TswapTests/` (without `Extract/`), looking for
duplicates, dead members, needless indirection, inconsistent patterns and tests that check less than their names
say. Every finding acted on was then checked by hand: each claimed duplicate was diffed, and each claimed dead member
was grepped across the whole repository, docs and scripts included.

Risk scale:
- **low**: a mechanical change; the old and new code are provably the same, and existing tests cover the path.
- **medium**: the copies differ in small ways, it touches code that handles secrets or the vault key, or it needs a
  judgement call.
- **high**: it changes structure across many files.

## 1. Done: draft pull requests (low risk)

Each pull request changes no output, exit code, file format, record, flag or JSON field. Each was:
- built;
- run against its related unit tests, then the whole unit suite;
- reviewed for behaviour changes by two independent reviewers: a Claude subagent, and GLM 5.4 through z.ai.

| # | Pull request and branch | What | Lines (net) |
|---|---|---|---|
| D1 | [#591](https://github.com/stevedcc/TokenSwap/pull/591) `claude/refactor-record-codec-burns` | `SecretRecordCodec`'s format-2 encoder and decoder write and read the burn list inline (`SecretRecordCodec.cs:174-187`, `:344-365`), line for line the same as `WriteBurns`/`ReadBurns` (`:963`, `:982`), which format 3 already uses. Both now call the helpers. | −34 |
| D2 | [#584](https://github.com/stevedcc/TokenSwap/pull/584) `claude/refactor-record-store` | `ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.")` appears 8 times: `CommandContext.cs:375,383`, `FieldWhoSource.cs:21`, `CheckCommand.cs:66`, `ConflictsCommand.cs:114,273`, `ExtractCommand.cs:109` and `ExtractAttachRule.cs:77`. A new `CommandContext.RecordStore` property replaces the first six. The two Extract sites are left for the other brief. | +5 (one doc comment) |
| D3 | [#585](https://github.com/stevedcc/TokenSwap/pull/585) `claude/refactor-check-status` | `CheckCommand.WritePlaintextJson` and `WriteJson` repeat the same status-to-JSON-name switch and the same counting switch (`CheckCommand.cs:269-282`, `:354-367`). Both are now `JsonStatus` and `Count`. | −3 |
| D4 | [#586](https://github.com/stevedcc/TokenSwap/pull/586) `claude/refactor-stamp-time` | `FieldCommand.Time` (`FieldCommand.cs:411`) is character for character `ConflictWarnings.JsonTime` (`ConflictWarnings.cs:102`). `RestoreCommand.cs:78` reached `ConflictWarnings` through `ConflictsCommand`'s pass-through wrappers (`ConflictsCommand.cs:336,338`). It now calls `ConflictWarnings` directly, and the wrappers become private. | −3 |
| D5 | [#587](https://github.com/stevedcc/TokenSwap/pull/587) `claude/refactor-dead-code` | Removes three members nothing calls: `CommandContext.SelectSerial` (`CommandContext.cs:385`), `KeyringUnion.Covers` (`KeyringUnion.cs:37`) and `RecordVaultStore.ModeKeptWarning` (`RecordVaultStore.cs:3044`). | −11 |
| D6 | [#588](https://github.com/stevedcc/TokenSwap/pull/588) `claude/refactor-fingerprint-helpers` | Three fingerprint-matching helpers become one each: <br>• The CR/LF/space/tab test appears 3 times (`FingerprintScanner.cs:738`, `SecretMatcher.cs:831`, `FingerprintStreamMatcher.cs:181`); it becomes `SecretVariants.IsStrippedWhitespace`, next to the variant it describes. <br>• The hit comparison appears twice (`FingerprintIndex.cs:102`, `FingerprintScanner.cs:361`); it becomes `FingerprintHit.ScanOrder`. <br>• The `LineOf` local function appears twice (`SecretMatcher.cs:668`, `:757`); it becomes `LineIndex`. | 0 (−3 copies) |
| D7 | [#589](https://github.com/stevedcc/TokenSwap/pull/589) `claude/refactor-cli-flag-helpers` | The two ways commands take a boolean flag each get one shared helper in `CliArgs`: <br>• **Twice is a usage error.** `slot enrol` had `TakeFlag` (`SlotEnrol.cs:757`); hand-written copies were in `VaultCommand.cs:51`, `SlotCommand.cs:1831` and `VaultCommand.Move.cs:49`. <br>• **Any number of times.** `JsonFlag.Consume` (`CliJson.cs:179`) was the shared one; copies were in `IngestCommand.cs:17`, `CheckCommand.cs:18` and `ToCommentCommand.cs:16`. | +6 (a new 28-line file; −22 elsewhere) |
| D8 | [#590](https://github.com/stevedcc/TokenSwap/pull/590) `claude/refactor-test-helpers` | Test-only clean-up: <br>• Five private `CopyFolder` copies shadowed the identical `RecordVaultTestSupport.CopyFolder` (`RecordVaultTestSupport.cs:111`) that their files already import with `using static`: `RecordConflictTests.cs:263`, `NewerFormatRecordTests.cs:121`, `VaultMergeTests.cs:228`, `FixRoundShouldFixTests.cs:169`, `KeyringFileTests.cs:173`. <br>• Four unreferenced members are removed: `SlotStageTests.GoodHash` (`:411`), `KeyringV2FixtureTests.UnlockOn` (`:188`), `BrokerControlTestSupport.ResetProveEntered` (`:193`) and `VaultPasswordJoinTests.NotThisVaultsPassword` (`:27`). <br>• No test or assertion changes. | −57 |

## 2. Left for a human: ranked findings

### Low risk, not done (the eight-PR cap)

1. **The AES-GCM `Encrypt` overloads are copies** (`TswapCore/Crypto.cs:56-70` and `:76-90`). The overload without
   associated data could call the other one with an empty span: AES-GCM with empty associated data is the same as
   none. It is security code, so it deserves its own pull request. *About −12 lines.*
2. **`CommandRegistry.AsksForHelp` and `HasGlobalFlagAmongOptions` are the same loop** (`CommandRegistry.cs:114`,
   `:133`); only the matched values differ. They could share one `AmongLeadingOptions(args, names)`. The same file
   also looks a command up by name twice (`:68`, `:86`). *About −8 lines.*
3. **The 8-hex short id is written inline about 17 times.**
   - The id is `Convert.ToHexStringLower(x)[..8]`, or `ToHexString(..).ToLowerInvariant()[..8]`.
   - CLI copies: `SecurityWarnings.cs:81`, `RecordMigration.cs:449,482,486`, `VaultCommand.Rollback.cs:82,226`,
     `SlotCommand.cs:2089` (`ShortId`) and `ConflictWarnings.cs:92` (`Short`).
   - Core copies: `RecordVaultStore.Seen.cs:74,114`, `KeyringUnion.cs:30`, `VaultUnlocker.cs:866,955,972`,
     `RecordVaultStore.cs:3161`, `Hlc.cs:136` and `SeenFloor.cs:194`.
   - The 16-hex vault prefix appears at `SeenState.cs:55`, `AgentSocketPath.cs:38` and `VaultCommand.Rollback.cs:215`.
   - The full stamp text appears at `SeenState.cs:175` and `ConflictsCommand.cs:343`.
   - **Proposal:** add `Slot.ShortId`, `Stamp.ShortOrigin` and `Stamp.FullText`. *About 0 net lines; it touches about
     12 files.*
4. **`ConflictsCommand`'s remaining wrappers** (`ConflictsCommand.cs:336-347`: `Time`, `Short`, `JsonTime`,
   `Machine`) only forward to `ConflictWarnings`, and `Mine` repeats the test inside `ConflictWarnings.Machine`. D4
   made them private. Removing them is a readability call: they keep the call sites short. *About −8 lines.*
5. **Shared one-line test helpers.**
   - `ErrorLine` has 7 copies, among them `CommandArgumentErrorTests.cs:17` and `RunEnvTests.cs:33`.
   - `J(string) => JsonSerializer.Serialize(s)` has 9 copies plus 2 local functions in the broker tests (for example
     `BrokerTemplateConfigTests.cs:41`). They belong in `BrokerTestSupport`.
   - `DecodeKeyring` has 6 copies (`InitKeyringOneKeyTests.cs:44` …).
   - `LoadConfig(dir)` has 4 copies.
   - `Bytes(StretchedPassword)` has 5 copies.
   - `RandomString` has 3 copies.
   - `Short(FleetMachine)` (`ConflictWarningTests.cs:47`) is the same as `DiscardedFleet.Short`, and `Id8`
     (`SlotsKindLabelTests.cs:79`) is the same as `Fido2TestSlots.Id8`.
   - *About −60 lines in total.*
6. **Test occurrence counters.** About 16 copies in four spellings: `Split(part).Length - 1`, an `IndexOf` loop,
   `Replace` and `Regex`. Examples are `ConflictsCommandTests.cs:39` and `GuidedInitTests.cs:64`.
   - All of these agree for a non-empty part.
   - `ToCommentDiscardedInvariantTests.cs:375` counts overlapping matches and must stay apart; its local copy at
     `:387` is redundant.
   - *About −60 lines.*
7. **Test repo-root walk-up.**
   - The shared helper is `Docs/MarkdownLinks.cs:20`. It has 5 identical private copies:
     `OrdinalControlCharacterScanTests.cs:33`, `BannerAlignmentTests.cs:70` (its comment says it is a copy),
     `StdinUtf8ReaderTests.cs:147`, `VaultPasswordPromptTests.cs:89` and `SecureEnclaveFactoryScanTests.cs:32`.
   - The fixed `AppContext.BaseDirectory/../../../..` form (`RepoFile`, 7 copies) is a different method. Moving it to
     the walk-up stops it depending on the output folder's depth, a small change of behaviour: **medium**.
8. **`RecoveryKeyFrom` has 5 test copies** (`SlotAddHardwareScenarios.cs:72`, `RecoveryKeyTests.cs:41` …) next to a
   stricter shared one (`RecordVaultTestSupport.cs:54`). They are not identical: on a missing header a copy returns
   `lines[0]` and fails later. Switching them over would make those tests fail earlier, at the right place. *About −25
   lines.*
9. **Unused `ITestOutputHelper` parameters** in `SshAgentRecordedFramesTests.cs:19`, `SshAgentHardeningTests.cs:20`,
   `SshAgentBindTests.cs:133` and `SshAgentFramingTests.cs:15`. *About −8 lines.*

### Medium risk

10. **The broker reads a secret the same way in three places.**
    - Unlock, read one value, zero the key: `BrokerSecrets.cs:72-103` (`Read`), `:115-147` (`ReadMany`) and
      `SshAgent/SshKeys.cs:75-107` (`ReadKey`).
    - The unlock block, its exception filter and its `BrokerUnlockException` text are identical in all three. The
      value read differs only in `Read`'s CR/LF/NUL header check, and in `ReadMany` zeroing the key once at the end.
    - **Proposal:** two internal helpers, one for unlock and one for the value read. *About −35 lines.*
    - Medium because this code holds the vault key and the order in which it is zeroed matters.
11. **`SlotCommand.ExecuteRequest` and `ExecuteHardwareRequest` build the pending-request `Config` the same way.**
    - The construction and save are at `SlotCommand.cs:206-233` and `:323-351`: the same 12 named arguments, the
      `KeepRecordStoreFields`/`Acknowledge` calls, the backup and the save.
    - They also share the closing banners and instructions (`:244-265`, `:359-385`). Those differ in two sentences.
    - **Proposal:** a `SavePendingRequest(ctx, slotId, keyPair, kek, hwBlob, …)` helper; keep each caller's own text.
      *About −25 lines.*
12. **The RNG-mode prompt has 3 copies** (`SlotCommand.cs:199-204`, `InitCommand.cs:348-353`,
    `MigrateCommand.cs:122-128`).
    - Init skips the read in test mode.
    - Migrate's wording differs.
    - Only Slot and Init could share an `AskRngMode`. *About −8 lines.*
13. **Boxed banners: 12 copies of the same three `WriteLine` calls** (`GuidedInit.cs:452`, `InitCommand.cs:329,375,412,
    443,765`, `SlotCommand.cs:168,248,292,367`, `MigrateCommand.cs:24`).
    - A `Banner(c, middleLine)` helper is exact only if every leading and trailing `\n` is checked.
    - `BannerAlignmentTests` guards the widths. *About −20 lines.*
14. **`CheckCommand.FlushAll` and `ExtractCommand.FlushAll` are near-copies** (`CheckCommand.cs:142-172`,
    `ExtractCommand.cs:325-344`).
    - They differ in the withheld-count sentence and in check's `FlushFaultForTests` hook.
    - Only the held-items loop plus the summary is shareable.
15. **Agent and broker clients read a response frame the same way** (`AgentClient.cs:170-180`,
    `BrokerControlClient.cs:142-150`).
    - `AgentProtocol.ReadFrameAsync` (`AgentProtocol.cs:78`) is close, but only tests use it, and it can't tell
      "closed" from "short".
    - **Proposal:** a `TryReadFrameAsync` returning that outcome.
16. **`FileOwnership` writes a temporary file under the same name in two places** (`FileOwnership.cs:163`, `:205`),
    while `TemporaryName` (`:477`) and `ReplaceCalls.RandomHex` (`:787`) already exist.
    - Sharing the name is low risk.
    - Merging the two write bodies is medium: they differ in Windows `File.Replace`, keepMode and `WriteThrough`.
17. **Members only their own tests use.** Removing them deletes tests that are not duplicates, so it needs a decision:
    - `Keyring/DurableFileWriter.cs` (whole class);
    - `GenerationGuard.IsStale`/`CheckNotStale` (`GenerationGuard.cs:22-43`);
    - `Validation.SubstituteTokensInArgs` (`Validation.cs:3215`);
    - `Validation.GetBlockedCommand` (`:712`);
    - `Redact.RedactLine` (`Redact.cs:122`);
    - `VaultView.IsBurned` (`VaultView.cs:204`);
    - `SecretRecordCodec.OpenValue` (`:670`);
    - `AgentProtocol.ReadFrameAsync`;
    - `RecordVaultStore.OwnedByAnotherWarning` (`:3042`).

    `BrokerNative.GetDumpable` (`BrokerNative.cs:134`) has no caller at all, but brief T17 names it as the check
    for an intended E2E hardening test; decide whether that test is still wanted before deleting it.
18. **35 tests return early when privileged** (`if (Environment.IsPrivilegedProcess) return;`), for example
    `SlotAddHardwareScenarios.cs:518`, `SlotCommandTests.cs:435,460`, `RotateTests.cs:96` and
    `CommandArgumentErrorTests.cs:92,167`.
    - Under root, and on elevated Windows CI, they pass while checking nothing. `UnixNonRootFactAttribute`
      (`PlatformFacts.cs:82`) exists to avoid exactly this (#181), but it is Unix-only.
    - A cross-platform `NonRootFact` would report these as skipped instead. That changes test reporting, not
      assertions.
19. **Near-duplicate `[Fact]` pairs** could become `[Theory]`s (renaming test ids):
    - `CommandTests.cs:478/488` and `:519/529`;
    - `FileOwnershipTests.cs:741/750/777`;
    - `YubiKeySlotUnlockTests.cs:77/87`;
    - `WriteCommandDecryptionTests.cs:204/433`. Its names are inconsistent: one says "RefusesNamingTheFile_WritesNothing",
      the other only "NamesTheFile", yet they assert the same.
20. **Inconsistent flag policies.** Unifying them changes behaviour, so it is a design decision:
    - **Repeating a flag:** a usage error for `--yes` and `slot enrol`'s flags; silently accepted for `--json` (most
      commands), `--plaintext`, `--rotate` and tocomment's `--dry-run`; yet rejected for `--json`/`--dry-run` by
      `extract` (`ExtractCommand.cs:373-380`), `conflicts` (`ConflictsCommand.cs:66-68`) and `field show`
      (`FieldCommand.cs:341`).
    - **A value flag followed by `--x`:** refused in `ConflictsCommand.cs:107` and `RestoreCommand.cs:110`; taken as
      the value in `ExtractCommand.cs:382`, `FieldCommand.cs:178`, `VaultCommand.Rollback.cs:129`,
      `BrokerCommand.cs:917` and `AgentCommand.cs:502`.

### High risk (structure)

21. **Long methods that would need state objects to split:**
    - `GuidedInit.Execute` (`GuidedInit.cs:95`, about 400 lines);
    - `RunCommand.Execute` (`RunCommand.cs:51`, about 350);
    - `SlotCommand.ExecuteAccept` (`:803`, about 330);
    - `RecordVaultStore.LoadMetadata` (`:2230`, about 300);
    - `SecretMatcher.ToCommentReport` (`:173`, about 236);
    - `VaultUnlocker.Unlock` (`:160`, about 212);
    - `SlotCommand.ExecuteApprove` (`:548`, about 210);
    - `RecordMigration.Run` (`:48`, about 210).

    `Validation.cs` (3,238 lines) and `RecordVaultStore.cs` (3,199) are the largest files. None of these splits is
    mechanical.
22. **`InstallScript`'s bash templates repeat a 25-line block.** The `BINARY=…` line, the `CLEANUP`/`on_exit` trap
    and the comment appear at `InstallScript.cs:58` (Linux) and `:203` (macOS binary steps). Sharing it through string
    composition must keep the generated scripts byte-identical; `InstallScript*Tests` would show any drift.

## 3. Out-of-bounds files (read only)

- `TswapCore/Markers/MarkerFill.cs:213` and `JsonMarkerFill.cs:90` open each marker with the same "not found", "no
  previous value" and `where` checks. These could share one `ResolveMarker(db, parsed, line)`.
- `TswapCore/Extract/JsonScalarReader.cs:275` (`FinishObject`) and `YamlScalarReader.cs:325` (`FinishMapping`) are near
  copies. One tests `string.IsNullOrEmpty(value.Value)`, the other `value.Value.Length == 0`, so they are not exactly
  equivalent. These two files are not on the out-of-bounds list, but sit beside files that are.

## 4. Bugs and questions found (not fixed in any refactor)

- **`check --json` without `--plaintext` prints marker names and problems unredacted** (`CheckCommand.WriteJson`,
  `CheckCommand.cs:368-371`).
  - It writes `r.Marker.SecretName`, `r.Marker.Shown` and `r.Marker.Problem` as they are.
  - The `--plaintext` writer passes them through `matcher.RedactName` and `Validation.Printable`, and its BAD MARKER
    `name` is `""` rather than `Shown` (`:283-286`).
  - The text output uses `Validation.TerminalSafeLine(matcher.RedactName(…))` for problems (GLM r3 M-2: "it can hold
    part of a value").
  - That may be deliberate: without `--plaintext` there may be no matcher. But a JSON consumer gets less protection
    than the text output. Worth a decision.
- **`VaultBrokerSecretSource.ReadMany` skips `Read`'s CR/LF/NUL check** (`BrokerSecrets.cs:104-108`). That is probably
  fine if template values never go into a header, but it wasn't confirmed.
- **Tests that check less than their names say:**
  - `AddWhitespaceWarningTests.Add_Warning_LeaksNoValueOrLength` (`:90`) asserts only absences, so it passes if the
    warning disappears.
  - `RunRedactionThroughputTests.Throughput_BeforeAndAfter` (`:117`) returns early, reported as passed, without
    `TSWAP_PERF=1`.
  - `SecureEnclaveHardwareServiceTests.Unwrap_RequiresUserPresence` (`:175`) is a permanently skipped empty test.
- **Stale references:**
  - `docs/briefs/t74-slot-file-hygiene.md:845` names `Contains(NotThisVaultsPassword)` in
    `VaultPasswordJoinTests.Accept_WrongPassword_…`; the test now asserts `AcceptPendingPasswordText`. D8 removes the
    constant that was left behind.
  - `RecordDirectoryScanner.cs:61-66` says `DurableFileWriter` uses `Path.GetRandomFileName()`; it uses the
    `.<12 hex>.tmp` name.
- **An intermittent hang in `AgentServerTests.SlowClient_ClosedAfterFiveSeconds_WithoutAnAnswer`: a race in the
  test.**
  - **Seen:** twice in 13 full unit runs here, once on unmodified `main` and once on a branch that doesn't touch the
    agent. Both times it hung until the 10-minute hang limit (`--blame-hang-timeout`) aborted the run.
  - **Cause:** `AgentServer.ServeAsync` calls `ReadStartedObserver` as soon as it starts serving an accepted
    connection (`TswapCore/Agent/AgentServer.cs:394`). The test sets the observer only after
    `AgentHarness.ConnectAsync` has returned (`TswapTests/AgentServerTests.cs:691-693`). When the server gets there
    first, the observer is still null, and `await reading.Task` never completes. The fake clock means no timeout ends
    it.
  - **When:** more likely under load (three suites in parallel here).
  - **Fix:** set `AgentServer.ReadStartedObserver` before `ConnectAsync`. Not done in a refactor PR, since it is a test
    fix.
- **`BrokerContainerMatchTests.Observe_Real_ReturnsThisProcesssOwnCgroup_AndIsAllowedWhenBoundToIt` fails in this
  cloud container** (`Assert.NotNull`, `:321`): it can't observe its own cgroup here. It fails the same way on every
  branch, so it's environmental.
- **Running the unit suite as root fails many tests here.** Examples are `AgentServerTests.Probe_SomethingAnswers_AlreadyRunning`
  and the "Don't run the agent as root" refusals. This container runs as uid 0, so the suites for section 1 ran as an
  unprivileged user (umask 022), `main` included, which is how the suite is meant to run.
