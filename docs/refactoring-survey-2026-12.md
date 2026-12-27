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

**Status, 18 December 2026:** all eight (#584 to #591) are merged. The follow-up work is in section 5.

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

- **Correction: `check --json` without `--plaintext` is as designed.** This entry first said that the JSON writer
  prints marker names and problems unredacted where the text output redacts them. That was wrong in part:
  - Plain `check` prints a bad marker's tail in its text output too. Brief T73 specifies it (`Name = Printable(Tail)`),
    and `CheckMarkerWordTests` pins it. Only `check --plaintext` drops the tail.
  - `Problem` is always a fixed text, never bytes from the file, so there is nothing in it to redact.
  - The plain path has no matcher. Building one as `--plaintext` does would make plain `check` refuse a vault with
    records that have no fingerprints.
  - Decision (owner, 18 December): leave it as designed.
  - Since #523, plain `check` prints no tail for a bad marker either, in text or `--json`.
  - What the look did find: the plain text output printed a file's path as it is, where `--plaintext` passes it
    through `Validation.TerminalSafeLine`. Fixed in #601 (section 5).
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

## 5. Follow-up, 18 December 2026

A second pass over this survey, on `main` e3b454c (with #584 to #591 merged). One branch and one draft pull request
per item, as before. Each was:
- built, and run against the whole unit suite as a non-root user (umask 022);
- compared with `main` run the same way: 14,249 passed, 38 skipped, 2 failed. The two failures are the cgroup test of
  section 4 and `ControllingTerminalPtyTests.ReadSecret_Resume_DiscardsWhatWasTypedBeforeTheStop`, a timing test that
  failed once under load and passes alone. Every branch below has the cgroup test as its only failure;
- reviewed by two external models, GLM and MiMo. The review service returned HTTP 502 for some hours, so several
  reviews arrived late; where one is still missing, the pull request says so.

Not run for any of them: E2E, the hardware suites (YubiKey, TPM, Secure Enclave), the sudo suites, Windows and macOS.

### Section 4: bugs and questions

| Item | Pull request | Result |
|---|---|---|
| `AgentServerTests` race | [#594](https://github.com/stevedcc/TokenSwap/pull/594) | Test fix: the observer is set before the connect. |
| `check --json` redaction | none | Not a bug; see the correction in section 4. |
| `check` text output, raw file path | [#601](https://github.com/stevedcc/TokenSwap/pull/601) | Fix, with two tests written first: the path heading goes through `TerminalSafeLine`. Only paths with control characters print differently; JSON, exit codes and order are unchanged. |
| `ReadMany` and CR/LF/NUL | [#602](https://github.com/stevedcc/TokenSwap/pull/602) | The check does not belong there: a template secret reaches the child as an env value or a file, never a header, and a `files` secret is often a multi-line key. A comment says so and ten test cases pin it, including that NUL in an env value is refused before anything runs. |
| Three weak tests | [#604](https://github.com/stevedcc/TokenSwap/pull/604) | The whitespace test asserts the warning; the throughput tests skip without `TSWAP_PERF=1` (both tests of the class, not only the one named); the empty skipped test is deleted, with its reason kept as a comment. |
| Stale comment in `RecordDirectoryScanner.cs` | [#600](https://github.com/stevedcc/TokenSwap/pull/600) | Comment corrected. The code beneath it is right. The 8.3 pattern there now matches a name nothing writes; left alone. |

### Section 2, low risk

| Finding | Pull request | Result |
|---|---|---|
| 1, AES-GCM | [#614](https://github.com/stevedcc/TokenSwap/pull/614) | The overloads without associated data call the ones with it. A fixed vector, cross-checked outside .NET, pins both. A new internal `EncryptWithNonce` is the seam for the fixed nonce. `Decrypt` is unified too. |
| 2, `CommandRegistry` | [#595](https://github.com/stevedcc/TokenSwap/pull/595) | One leading-option scan and one name lookup. |
| 3, short ids | [#596](https://github.com/stevedcc/TokenSwap/pull/596) | All 17 sites behave the same and share `TswapCore.ShortId.Of`, one new public method. The 16-hex prefix and full-stamp sites are left. |
| 4, `ConflictsCommand` wrappers | none | Skipped, as instructed. |
| 5, test one-liners | [#608](https://github.com/stevedcc/TokenSwap/pull/608) | Token-identical copies only; six copies that differ stay and are listed. |
| 6, test occurrence counters | [#609](https://github.com/stevedcc/TokenSwap/pull/609) | The seven copies spelled `Split(part).Length - 1` share `TextCount.Count`, and `Survivors` loses its local copy of its class's counter. A commit that moved ten more (other spellings, the same result only for a non-empty search text) is reverted on the branch at the owner's request: only strictly equivalent copies are merged. The overlapping counter stays apart. |
| 7, repo-root walk-up | [#597](https://github.com/stevedcc/TokenSwap/pull/597) | The five named copies use `MarkdownLinks.RepoRoot()`. Four other walk-ups differ and stay. |
| 8, `RecoveryKeyFrom` | [#598](https://github.com/stevedcc/TokenSwap/pull/598) | All five copies use the shared one. They differed from it when the key header is missing (a copy went on with the first line; the shared one fails the test). No test on main reaches that path; `RecoveryKeyFromTests` in the PR now does, with the output of `init --no-recovery`, and shows both behaviours. |
| 9, unused `ITestOutputHelper` | [#599](https://github.com/stevedcc/TokenSwap/pull/599) | Removed from the four classes. |

### Section 2, medium risk

| Finding | Pull request | Result |
|---|---|---|
| 18, tests that return early when privileged | [#615](https://github.com/stevedcc/TokenSwap/pull/615) | `NonRootFact`, `NonRootTheory` and `LinuxNonRootFact` beside `UnixNonRootFact`; 41 tests converted, so a privileged run reports them skipped, not passed. Four stay, where the check is only part of the test. `AGENTS.md`'s "Sudo-refusal tests" paragraph is updated in the same PR. |
| 10, broker unlock and read | [#612](https://github.com/stevedcc/TokenSwap/pull/612), stacked on #602 | One `WithUnlockedVault` for the three reads. The order of unlock, read, checks and zeroing is tabled before and after in the pull request; three new tests observe the zeroing. One difference: an allocation failure for `ReadMany`'s result now zeroes the key, where it did not before. |
| 11, pending-request `Config` | [#610](https://github.com/stevedcc/TokenSwap/pull/610) | One `SavePendingRequest`; ten new cases pin every field of the written config first. |
| 12, RNG prompt (Slot and Init) | [#611](https://github.com/stevedcc/TokenSwap/pull/611), stacked on #610 | One `AskRngMode`; 17 new cases pin the question and its answers first. `migrate` is untouched. |
| 13, banners | [#616](https://github.com/stevedcc/TokenSwap/pull/616) | Two commits. First, tests: no site had a byte-exact test, and all 13 now have one (the survey had counted 12). Then one `Banner.Write` for all 13. `BannerAlignmentTests`' source scan required the literals in source, so with the owner's go-ahead a test of the helper's rows replaces it, and a third commit adds a guard that fails on a box corner or side in any `TswapCli` source file but the helper's. |
| 14, `FlushAll` | none | Skipped, as instructed. |
| 15, client frame read | [#607](https://github.com/stevedcc/TokenSwap/pull/607) | One `TryReadFrameAsync` for both clients (the copies are asynchronous, not synchronous as finding 15 said). 16 new cases pin the broken-frame paths first, which had no test. |
| 16, temporary file name | [#603](https://github.com/stevedcc/TokenSwap/pull/603) | Both inline names come from `TemporaryName`, with `ReplaceCalls.Real` so a test seam can't steer them. |
| 19, `Fact` pairs | none | Skipped, as instructed. |

### Finding 17, member by member

Pull request [#606](https://github.com/stevedcc/TokenSwap/pull/606) deletes the two clear cases and their eleven
tests. The rest stay.

A member is deleted only when all four hold: no production caller; live code does its job; no brief or doc relies
on it; its tests test nothing else. The evidence is a search of the whole repository for each name and `git log -S`
over the full history. `TswapCore` is not a published library, so being public settles nothing.


| Member | Production callers | Tests that use it (count) | Verdict | Why |
|---|---|---|---|---|
| `Redact.RedactLine` | None since a3a7c95b (July 2026): `StreamRedactor` was its last caller and took its own replacement list. | `RedactTests.RedactLine_*` (5) | **delete** | Its own five-line loop, reached by nothing; `run` output is masked by the stream matcher and files by `RedactProcessor`. Brief T30 already lists it as "used by tests only". |
| `GenerationGuard.IsStale` / `CheckNotStale` | None, ever (added 3b36f7e6, July 2026, for #118). | `GenerationGuardTests` (6, the whole class) | **delete** | They compare a record generation counter that T6 item 1 (e09c6042) removed from the format; T6 decision 6 chose "any difference", which is `CheckUnchanged` (`RecordVaultStore`, tested by `StaleWriteGuardTests`). One caveat: `docs/design/multi-machine-keying.md` still lists a *keyring* generation counter under the unbuilt revocation step; it names neither member, and `CheckNotStale`'s message is about record origins. |
| `DurableFileWriter` (class) | None; every durable write calls `DirectoryOwnerMatcher.WriteDurable` directly. | `DurableFileWriterTests` (6), one comment in `RecordDirectoryScannerTests` | keep | A wrapper over the live `WriteDurable`, and its six tests are the only direct tests of that primitive's basic contract (overwrite, no temp file left, empty file); `docs/multi-machine.md` cites the file for the durability claim. Settled by: retarget the tests at `WriteDurable`, repoint the doc, then delete. |
| `Validation.SubstituteTokensInArgs` | None since 9f17db73 (November 2026): `run` calls `SubstituteAllTokensInArgs`. | `ValidationTests.SubstituteTokensInArgs_*` (6) | keep | A wrapper over the live method; five of its tests are the only unit tests of plain `{{name}}` substitution into argv (raw value, no shell quoting, #75). Settled by: retarget the tests, then delete. Note that the wrapper's own NUL refusal throws `Exception` where the live one throws `TswapException`. |
| `Validation.GetBlockedCommand` | None since f6112f88 (October 2026, #105): `run` calls `GetBlockedInvocation`. | `ValidationTests.GetBlockedCommand_*` (6) | keep | It reads the live `BlockedCommands` set, and its tests are the only ones that pin `cat`, `tee` and `printf` as blocked and the match as case-insensitive: part of the exfiltration argument. Settled by: the same six cases against `GetBlockedInvocation`, then delete. |
| `VaultView.IsBurned` | None, ever (5fa743af, T16-S2 task 4). | `FieldSecretCheckTests.BurnedSecretValue_Checked` (1, as a precondition) | keep | Removing it means editing a test of live code, and the T16 stage 2 plan specifies it as part of `VaultView`. Settled by: the owner dropping it from that plan. |
| `SecretRecordCodec.OpenValue` | None, ever (8e678f7c, T16-S1 task 4); the store opens a version through `SecretEntry.DecryptValue`. | `SecretRecordCodecV3Tests` (2: `OpenValue_DecryptsOneVersion`, and as the oracle in `EncodeFromMetadata_OpaqueSections_NeverOpened`) | keep | Brief T16-S1 specifies it, and both tests are part of format 3's argument that one value opens without the others and that the encoder never opens a section. |
| `AgentProtocol.ReadFrameAsync` | None (1fc78440, T17 task 10); the clients read a frame inline. | `AgentProtocolTests` (3), `AgentServerTests` (1) | keep | Finding 15's pull request (#607) shares a new `TryReadFrameAsync` beside it, since the clients must tell a closed stream from a truncated one without an exception; `ReadFrameAsync` stays as the throwing form that the server-side tests use. Settled by: deciding whether those four tests move to `TryReadFrameAsync`. |
| `RecordVaultStore.OwnedByAnotherWarning` | None (e7878571, T36 task 2); production calls `LooseModeTexts.OwnedByAnother`, which this forwards to. | `RecordVaultLooseModesTests.AFileOfAnotherUser_IsLeftAsItIs_WithAWarning` (1, as the expected text) | keep | A one-line forwarder, but removing it means editing an assertion in a test of live code. Settled by: allowing that one-line test edit (`LooseModeTexts` is internal and visible to the tests). |
| `BrokerNative.GetDumpable` | None, and no test. | 0 | keep | Owner's decision. Brief T17 (task 11) names it as the check for the `agent serve` hardening test, which is not written. |

### Finding 20: flag policy

No code. [#605](https://github.com/stevedcc/TokenSwap/pull/605) adds `docs/flag-policy-proposal.md`: a repeated flag
is a usage error, and a value flag never takes `--x` as its value. It lists 49 rows over 48 command and flag pairs
that would change, each read in the parser and most run against a built binary. Three points for the owner:
- The lenient cases do harm today. For example `broker route add … --secret --path --path /` stores a route whose
  secret is `{{--path}}`, and `extract --prefix --json` takes `--json` as the prefix.
- The rule reverses two earlier rulings: brief T75 made `tocomment --dry-run` repeatable, and brief B6 copied that
  for `check --plaintext`.
- Whether the global `-v`/`--verbose` is exempt is left open.

### Section 2, high risk

| Finding | Pull request | Result |
|---|---|---|
| 21, long methods | none | Skipped, as instructed. |
| 22, `InstallScript` | [#613](https://github.com/stevedcc/TokenSwap/pull/613) | The duplicate was two pieces, the clean-up trap and `install_binary` (29 lines); both are now constants put into both templates. A golden test pins 93 generated scripts by length and SHA-256, written first on the unmodified code; dumps of every variant before and after are identical under `diff -r`. Hashes were computed on Linux only. |

### Reviewer findings rejected

Each is contradicted by tests that pass; the reasoning is in the pull request.
- #614: MiMo expected `CryptographicException` for a null key; .NET 11 throws `ArgumentNullException`.
- #609: GLM read `Split("")` as splitting on white space; the `Split(string)` overload returns the whole text.
- #613: GLM expected a 94th empty line from a raw string literal's last line break; the literal has none.
- #616, first commit: GLM expected `CompareOrdinal` to throw past the end; MiMo expected a second banner from the
  guided `init`. Both said OK to the two commits together.

GLM ran with its thinking mode off for #613, #614, #615 and #616: with it on, the answer did not arrive within the
output budget. #615 was reviewed by GLM from the diff and `PlatformFacts.cs`, not from every changed file whole.

### Found on the way, not fixed

- `docs/multi-machine.md` cites `DurableFileWriter.cs` for the durable write; the code that does it is
  `DirectoryOwnerMatcher.WriteDurable` in `TswapCore/FileOwnership.cs`.
- `names`, `burned` and `list` ignore unknown options (`names --bogus` exits 0); `get`, `add`, `delete`, `apply`,
  `redact`, `export` and plain `migrate` ignore extra arguments.
- `create --x` makes a secret named `--x`, which `get` reads but `ingest`, `rotate`, `field`, `conflicts` and
  `restore` refuse as a name.
- `Validation.SubstituteTokensInArgs`, which only tests call, refuses a NUL value with a plain `Exception` where the
  live method throws `TswapException`.
- A binary path that contains one of `InstallScript`'s placeholder names is rewritten by the later replacements. It
  needs a folder of exactly that name; #613's golden test pins today's result.
- `StretchedPasswordTests.Stretch_UnderOneSecond` (category `Perf`) missed its wall-clock budget once on the loaded
  container.
