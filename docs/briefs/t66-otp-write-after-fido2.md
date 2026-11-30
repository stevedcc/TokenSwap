# Brief T66: OTP write after a same-key FIDO2 check: "nothing was written" said as such, and retried (#302)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. Base: `origin/main` at f2e3a5a (this brief's branch, `brief/t66`, starts there); every citation is at
f2e3a5a. Read AGENTS.md and CLAUDE.md first, then issue #302 (`gh issue view 302 -R stevedcc/TokenSwap --comments`),
and: `TswapCli/Commands/YubiKeyCommand.cs` (`Execute` `:47-69`, `CheckFido2Slots` `:278-302`, `Program` `:500-533`);
`TswapCore/Vault/YubicoOtpKeys.cs` (`ProgramSlot2` `:157-168`, `ProgramSlot2WithKey` `:178-249`, `Configure`
`:269-282`, `KeyboardDevice` `:419-433`); `TswapCore/Vault/SdkYubiKeyService.cs` (constructors `:22-33`,
`ProgramSlot2` `:164-179`); `TswapCore/Vault/IOtpKeys.cs` (`ProgramSlot2` `:24-30`, `OtpFailure` `:64-92`);
`TswapCore/Vault/YubiKeyProgramException.cs`; `TswapCore/Vault/YubiKeyLock.cs:38-40`, `:66` (the `pause` seam to copy);
`TswapCli/CliHost.cs:74-76`, `:141-146`; the tests `TswapTests/FakeOtpKeys.cs`, `SdkYubiKeyServiceTests`
(`Service` `:19-20`, `ProgramSlot2_*` `:347-380`), `YubiKeySetupTests` (`Setup` `:45-60`,
`Setup_ProgramFails_SaysSlotMayBeEmpty` `:1097-1108`), `SimulatedYubiKeyService` (`ProgramOutcome` `:92`, `ProgramSlot2`
`:123-134`); and `docs/superpowers/fido2-owner-checks.md` B8 (`:469-487`).

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end, both run
as `flock -o ~/.cache/tswap-suite.lock ./runtests.sh …` (another implementer may run a suite at the same time). No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`: simulated services and temp folders only. Tests
never use the real clock and never sleep: every pause goes through the injected seam below. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase; stop and
report when the brief can't be built as written. **No existing test's assertion changes**; this brief adds test
methods, a fake knob and a test-helper parameter (Task 2). In particular `Setup_ProgramFails_SaysSlotMayBeEmpty` keeps
its "may now be empty or half-written" assertion: `ProgramFailed` keeps that text. If any other existing test fails on
an assertion, stop and list it. British spelling in new text. No message or test failure text contains key material
(the slot secret); `KeyMaterial.AssertNone` in `YubiKeySetupTests.Setup` stays in force.

**Test first, every task:** for each test below, write the test, run it and quote the failure, then write the code.

Commits say `Part of #302`, not `Closes`: the issue closes after the owner's hardware check (below) passes
(controller default; owner may change).

**Review history:** round 1 MiMo (on 3bfbd6f), folded in round 2; round 2 MiMo (on 444cbbd), ready with six Minors, folded in round 3; round 3 GLM (on b69d70c; code read at f2e3a5a), one Important and twelve Minors, folded in round 4; round 4 GLM + MiMo, folded in round 5; round 5 GLM + MiMo (on bd7dca9), **both said "Ready to implement: yes"** (no Critical, no Important; GLM eight Minors, MiMo three Minors and nits), folded in round 6.

**Parallel briefs.** T65 (in review) and T60/T61 own no file this brief touches (T65's table: `Validation.cs`,
`RunCommand.cs`, `RecordVaultStore.cs`, docs `commands.md`, `security-model.md`, `broker-threat-model.md`, `AGENTS.md`).
This brief touches only the files named in its tasks.

## What is wrong (evidence)

**The path.** `yubikey setup --replace` on a configured slot (`YubiKeyCommand.Execute`, `:56-65`) confirms the serial,
then `CheckVault` → `CheckFido2Slots` (`:278-302`) prints `CheckingFido2Text` (`:40-41`) and asks the unlocker's
`Fido2SlotOpens` (`VaultUnlocker.cs:1223-1231`) for a PIN + touch assertion. On Linux and macOS that runs through
`SdkFido2Keys.Verified` (`SdkFido2Keys.cs:95-121`), whose `using var session = _devices.Open(key, collector)` (`:100`)
disposes the SDK's `Fido2Session`, and so its FIDO HID connection, before `Fido2SlotOpens` returns. Then `Program`
(`YubiKeyCommand.cs:500-533`) calls `IYubiKeyService.ProgramSlot2` → `SdkYubiKeyService.ProgramSlot2` (`:164-179`) →
`YubicoOtpKeys.ProgramSlot2WithKey` (`:178-249`), which looks the key up again by serial (`KeyboardDevice(serial)`,
`:190`, which calls `YubiKeyDevice.FindAll()` at `:422`), opens a **new** `OtpSession` (`:192`) and sends the configure
command (`Configure`, `:269-282`). A status other than `Success` throws `InvalidOperationException("the key refused
the configuration: {StatusMessage}")` (`:275-276`), which `:208-211` turns into `OtpFailure.ProgramFailed`, which
`SdkYubiKeyService.ProgramSlot2` (`:171-174`) passes on as `YubiKeyProgramException(ProgramFailed)`, which
`YubiKeyCommand.Program`'s default arm (`:526-529`) words as "slot 2 of YubiKey N may now be empty or half-written".

**Where "state of non-volatile memory is unchanged" comes from** (Yubico.NET.SDK at tag 1.18.1, the pinned version,
`TswapCore/TswapCore.csproj:63`; read with `gh api repos/Yubico/Yubico.NET.SDK/contents/<path>?ref=1.18.1`). A key's
OTP application over the keyboard interface returns no ISO 7816 status word. The SDK makes one up:
- `KeyboardConnection` sends every command through `new OtpErrorTransform(_kb)`
  (`Yubico.YubiKey/src/Yubico/YubiKey/KeyboardConnection.cs:32-33`).
- `ConfigureSlotCommand`'s response type is `ReadStatusResponse` (`Otp/Commands/SlotConfigureBase.cs:27`, `:280-281`),
  so `OtpErrorTransform.Invoke` (`Pipelines/OtpErrorTransform.cs`) reads the OTP status **before** the command, sends
  it, reads the status in the answer, and keeps the answer only when `IsValidSequenceProgression(before, after)`:
  the programming sequence number went up by one, or reset to 0 with both slots empty. Otherwise it returns
  `CreateFailedApdu(...)`, a response with status word `SWConstants.WarningNvmUnchanged`.
- `SWConstants.WarningNvmUnchanged` is `0x6200` (`Yubico.Core/src/Yubico/Core/Iso7816/SWConstants.cs:23`), and
  `YubiKeyResponse.StatusCodeMap` maps it to `ResponseStatus.Failed` with `ResponseStatusMessages.BaseWarningNvmUnchanged`
  = "Warning, state of non-volatile memory is unchanged." (`YubiKeyResponse.cs`; the text is also in the shipped
  `Yubico.YubiKey.dll`, `strings` shows it).

So on the keyboard interface, 0x6200 means exactly: **the key's programming sequence number did not advance** between
the SDK's status read before the command and the status in its answer (1.18.1 also returns 0x6200 if its progression
check itself hits a keyboard connection exception, `OtpErrorTransform.cs:62-67`; that branch does no I/O and can't fire
here). Usually that is because the key did not take
the configuration, so tswap treats slot 2 as unchanged; it is not proof. (The SDK once called a successful slot
deletion "unchanged", Yubico.NET.SDK issue #182, a reset to 0 that the `validReset` clause now accepts; a slot-2
configure can't produce that case.) Two limits remain where a write that happened reads as "unchanged":
- **The wrap.** `after == before + 1` is computed on `int`s, so any wrap to 0 while a slot is configured (255 → 0 as the
  SDK reads the status byte; `ReadStatusResponse` reads the whole of byte 3 and the firmware's own counter width is not
  checked here) fails both clauses.
- **Another writer.** tswap's `YubiKeyLock` covers tswap only. If another program (for example `ykman`) writes the OTP
  application between the SDK's before-read and tswap's configure command, the number goes up by two (before 5, theirs
  6, ours 7) and reads as "unchanged" although tswap's write was taken.

A retry after either draws a fresh secret, programs it and verifies it, so a false "unchanged" followed by a success
leaves a correct, verified slot. Only a false "unchanged" on the **last** attempt is not repaired: then slot 2 may hold
an unverified new secret. So the final message (Task 1) says what the key reported, not that slot 2 is as it was, and
tells the user how to check (`tswap names`) and what to do if the vault no longer opens with the key.

**What precedes the write on Linux and macOS.** Three SDK FIDO steps, all before `ProgramSlot2`, all on the key that
holds the vault's FIDO2 slot (`VaultUnlocker.cs:463` → `Fido2Service.Locate`, `:105-111`): (1) the silent holder probe,
`keys.FindHolder` (`Fido2Service.cs:111`; `CompositeFido2Keys.FindHolder`, which asks the SDK first, `:52-62`; the four FIDO2 files are `TswapCore/Vault/Fido2/Fido2Service.cs`, `SdkFido2Keys.cs`, `SdkFido2Session.cs` and `Libfido2/CompositeFido2Keys.cs`), which
for each listed YubiKey in turn, up to and including the first one that holds the credential (`FirstHolder`,
`SdkFido2Session.cs:68-84`), opens a raw FIDO connection with `device.Connect`, sends a GetAssertion with user presence
off and no PIN, and disposes the connection (`SdkFido2Session.cs:30-34`, listing `:93-97`); no `Fido2Session` is opened
on a key that is only probed; (2) the PIN + touch assertion
(`SdkFido2Keys.Verified`, below); (3) the SDK's dispose-time `SelectApplication(Management)`, which
`ApplicationSession.Dispose` sends before closing the connection (`ApplicationSession.cs:135-143`, Yubico.NET.SDK
1.18.1) and so follows only a `Fido2Session` opened on the key: tswap's `Read` after the probe found the holder
(`SdkFido2Session.cs:118`, also `Find()`) and `SdkFido2Session.Dispose` (`:208`, the PIN session). The probe's own raw
connection is closed without a select (`FidoConnection.Dispose` is only the pipeline clean-up and the HID close,
`FidoConnection.cs:60-72`; stated by both round-4 reviewers from the SDK source, which is not in this checkout, and it
only affects how the owner's runs are read). So a **spare that holds no FIDO2 slot gets step (1) only**: in the
cross-key run `Fido2Service.Locate` returns `Found` as soon as libfido2 names the Token2 (`Fido2Service.cs:111-113`),
before `keys.Find`, and `CompositeFido2Keys.FindHolder` asks the SDK first (`:52-68`, the SDK lists only Yubico keys),
so the spare is probed (it is listed, and no holder is found before it) but no session is opened on it. A spare that
**does** hold the slot (the same-key run) gets (1), (2) and (3). Each `OtpSession` tswap opens later (the state read,
each retry) does not close its keyboard HID connection on dispose (SDK behaviour, round-4 GLM M-6, informational and
already true today between `GetSlot2State` and `ProgramSlot2`): the connection is left to the finaliser, so "opens a
new `OtpSession`" never means the old one was closed. Windows is the only OS with no SDK FIDO
traffic at all (its FIDO2 check goes through the webauthn dialog).

**The same-key FIDO2 check and the SDK's interface switch.** The listing returns the same `YubiKeyDevice` object for a
key while it stays plugged in (`YubiKeyDeviceListener._internalCache`, `GetAll()`; tswap relies on this too,
`SdkFido2Session.cs:8-12`), so `KeyboardDevice(serial)` already re-lists the key afresh and gets the very object the
FIDO2 check used: there is no other "fresh" object to get, and a new one would not help (a new object's
`LastActiveTransport` is `None`, which makes the SDK wait the same reclaim time, `YubiKeyDevice.Instance.cs:1012-1034`).
The SDK's `ConnectionFactory.WaitForReclaimTimeout` (`ConnectionFactory.cs:143-189`) waits before switching USB
interfaces, measured from the last report on the old one (`HidDevice.LastAccessed`, set on every report read and write,
`LinuxHidIOReportConnection.cs:79`, `:104`): 3.01 s, or **100 ms** on firmware with `FastUsbReclaim` (5.6.0 and later,
`YubiKeyFeatureExtensions.cs:108-109`). The spare is firmware 5.8.0, so the OTP write starts at least 100 ms after the last
FIDO2 report (the SDK sleeps only the remainder of the wait). That is the one difference found between the failing run and the passing ones (setup with no vault,
B6's repeated programming: no SDK FIDO2 traffic before the write). Whether 5.8.0 refuses an OTP configuration that soon
after that FIDO2 traffic (the probe, or the PIN + `hmac-secret` assertion, or both) is **not proven**: no Yubico SDK or yubikey-manager issue reports it (searched:
Yubico.NET.SDK issues "non-volatile" → #48, #182, neither about FIDO2; "reclaim" → #93 and #203, neither a failure report; yubikey-manager "write failed"
→ #553, an access code). The owner's check below tells.

**What this brief does about it.** (1) It says "nothing was written" when the key says so, and keeps "may be empty or
half-written" for every other failure. (2) Because a write the key reports as not taken is safe to repeat, it retries
the program a bounded number of times, pausing between tries, only while the key reports nothing written. No
code change is needed to "dispose the FIDO2 session and re-find the key": both already happen (above). Each retry
goes through `IOtpKeys.ProgramSlot2` again, which re-lists the key by serial, opens a new `OtpSession` and draws a new
secret.

## Task 1: "nothing was written" is its own kind and its own message

**`OtpFailure.NothingWritten`** (`TswapCore/Vault/IOtpKeys.cs`, new member after `Interrupted`), summary: "Brief T66
(#302): Yubico's SDK found the key's
programming sequence number unchanged after the configure command (status word 0x6200, `SWConstants.WarningNvmUnchanged`,
made by the SDK's `OtpErrorTransform`; 1.18.1 also returns 0x6200 if its progression check itself hits a keyboard
connection exception, a branch that does no I/O and can't fire here), so tswap treats slot 2 as unchanged. Not proof: a sequence number wrapping to 0 while a slot is configured
(255 → 0 as the SDK reads it), or another program writing the OTP application between the SDK's status read and the command, also reads as
unchanged after a write that was taken." Also, in `ProgramSlot2`'s summary (`:24-29`), name
`NothingWritten` among the kinds thrown before anything was written, and in `YubicoOtpKeys.ProgramSlot2WithKey`'s summary (`:171-177`, which lists only `ProgramFailed`, `VerifyNoAnswer` and `VerifyWrong`) add `NothingWritten` as a kind it throws. **`IYubiKeyService.ProgramSlot2`'s summary**
(`IYubiKeyService.cs:57-62`) says a `YubiKeyProgramException` means "a failure after writing started"; reword it: a
`YubiKeyProgramException` carries the <see cref="OtpFailure"/> kind, `NothingWritten` (the key's sequence number did not
advance: nothing written as far as the SDK can tell) among them.

**`YubicoOtpKeys.ConfigureFailure`** (new, `internal static OtpFailure ConfigureFailure(short statusWord)`):
`NothingWritten` when `statusWord == SWConstants.WarningNvmUnchanged` (`Yubico.Core.Iso7816`), `ProgramFailed` for every
other value. Parser-first: the status word is the SDK's field, the message is resource text, so only the status word
is compared, and only the one exact value: 0x6300 (`WarningNvmChanged`), the 0x62xx warnings with a qualifier
(`PartialCorruption` 0x6281, `NoSensorData` 0x6286 and the others), 0x6500 (`ErrorNvmChanged`) and any other value mean
a write may have happened and stay `ProgramFailed` (fail closed: the "half-written" wording).

**`Configure`** (`:269-282`) gets the serial (`Configure(OtpSession otp, int serial, byte[] key20, Slot2Programming
settings)`) and, for a status other than `Success`, throws `new OtpKeysException(ConfigureFailure(response.StatusWord),
serial, $"the key's answer to the configure command: {response.StatusMessage}")`. The detail is neutral on purpose:
"refused" is wrong for the wrap and other-writer cases. No test pins the old text (`grep -rn "refused the configuration"`
finds only `YubicoOtpKeys.cs:276`); it shows in the user's message as `Programming failed (<detail>): ...`. The catch at
`:208` becomes `catch (Exception e) when (e is not OtpKeysException)`, so an exception thrown while writing (a key pulled,
a keyboard timeout) stays `ProgramFailed`. `cmd.Clear()` stays in the `finally`.

**`SdkYubiKeyService.ProgramSlot2`** (`:171`): `NothingWritten` joins `ProgramFailed or VerifyWrong or VerifyNoAnswer`,
so it reaches the command as `YubiKeyProgramException(NothingWritten, serial, e.Detail)` (Task 2 puts the retry in
front of this).

**`YubiKeyProgramException.DefaultMessage`**: new arm `OtpFailure.NothingWritten => $"YubiKey {serial}'s
programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken)"` (the same wording as the command's message and `ProgramRetryNotice`). The summary (`:3-6`) says "failed after it started
writing", which `NothingWritten` is not; reword it to: "<see cref="IYubiKeyService.ProgramSlot2"/> failed: <see
cref="Kind"/> is <see cref="OtpFailure.NothingWritten"/> (the key's programming sequence number did not advance after
the configure command), <see cref="OtpFailure.ProgramFailed"/> (the write failed and may have happened), <see
cref="OtpFailure.VerifyWrong"/> or <see cref="OtpFailure.VerifyNoAnswer"/> (programmed, the check failed), and
<c>tswap yubikey setup</c> words its message from it."

**`YubiKeyCommand.Program`** (the switch at `:513-530`), new arm before `_`, exact text:

```
OtpFailure.NothingWritten =>
    $"Programming failed{detail}: YubiKey {serial}'s programming sequence number did not advance after the configure " +
    "command (the SDK reports the configuration as not taken), so tswap treats slot 2 as unchanged. To confirm, run " +
    $"`{ctx.Prefix} names`: if a vault uses this key's slot 2, it should open with it as before, without asking " +
    "for another key, a FIDO2 PIN or the recovery key. If it no longer opens with this key, run " +
    $"`{ctx.Prefix} yubikey setup --replace` again, then enrol the key again: with " +
    $"{ElevatedCommand.For(ctx.Prefix, "slot add --yubikey")} (it opens the vault through another slot), or, if only " +
    $"the recovery key is left, with {ElevatedCommand.For(ctx.Prefix, "recover --yubikey")} (the recovery key on " +
    "stdin). If it still opens with this key (or no vault uses it), nothing is broken; to finish programming, run " +
    $"`{ctx.Prefix} yubikey setup --replace` again (with --touch or --no-touch); if it keeps failing, check that " +
    "slot 2 has no access code set with another tool (tswap sends none, so such a slot refuses every write), then report it.",
```

`recover --yubikey` opens the vault with the recovery key on stdin and enrols the plugged-in YubiKey as a new slot
(`docs/commands.md:551-557`); `ElevatedCommand.For` is used as in the `VerifyNoAnswer` arm (`:522-525`).

The `_` arm (`ProgramFailed` and anything else) is unchanged, its "(or, if the failure came before anything was
written, unchanged)" included: `ProgramFailed` still covers an exception thrown inside `Configure` before the command reached the key (a
keyboard timeout from `SendCommand`; the `:208` catch makes it `ProgramFailed`), so that clause stays true (MiMo r1 M-5, kept).

**Tests** (new methods; `SdkYubiKeyServiceTests` for the first three, `YubiKeySetupTests` for the rest):

| Test | Input | Outcome |
|---|---|---|
| `ConfigureFailure_OnlyNvmUnchangedIsNothingWritten` (Theory; rows are `int`, cast with `(short)` in the call, since xUnit 2's binder won't convert `int` to `short`) | `0x6200` | `NothingWritten` |
| same | `0x6300`, `0x6281`, `0x6286`, `0x6500`, `0x6A80`, `0x6985`, `0x0000` | `ProgramFailed` |
| `ProgramSlot2_NothingWritten_ReachesTheCommandAsItsKind` | `WithKey(5)`, `ProgramOutcome[5] = NothingWritten` | `YubiKeyProgramException`, `Kind` `NothingWritten`, `Serial` 5, `Detail` `fake NothingWritten`. In Task 2 this test gets `pauses: []` from the helper (three tries, then the kind); no row is added to the existing `SdkService_ProgramSlot2_PassesKindThrough`, whose body can't take a pause list |
| `Setup_NothingWritten_SaysNothingWasWritten` | `EmptySlot(SerialA)`, `ProgramOutcome[SerialA] = NothingWritten`, `--touch` | exit ≠ 0; `r.Err` contains, exactly, `YubiKey {SerialA}'s programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken), so tswap treats slot 2 as unchanged.`, the text "To confirm, run `tswap names`:", "If it no longer opens with this key, run `tswap yubikey setup --replace` again, then enrol the key again" and "If it still opens with this key (or no vault uses it), nothing is broken; to finish programming, run `tswap yubikey setup --replace` again" and "slot 2 has no access code set with another tool"; `r.Err` does **not** contain `half-written` or `as they were`; `r.Out` has no `HMAC-SHA1 challenge-response` line |
| `Setup_ProgramFailed_StillSaysHalfWritten` | as above with `ProgramFailed` | `r.Err` contains `may now be empty or half-written` and not `treats slot 2 as unchanged` (the counterpart, so the two arms can't swap) |

Break-it-once: in `ConfigureFailure`, compare with `SWConstants.WarningNvmChanged` instead → the `0x6200` and `0x6300`
rows fail. Delete the `NothingWritten` arm in `YubiKeyCommand.Program` → `Setup_NothingWritten_SaysNothingWasWritten`
fails. Remove `NothingWritten` from `SdkYubiKeyService.ProgramSlot2`'s filter (`:171`, as it stands in Task 1) →
`ProgramSlot2_NothingWritten_ReachesTheCommandAsItsKind` fails (`Describe` keeps the kind but throws a `YubiKeyDeviceException`, so its
`Assert.Throws<YubiKeyProgramException>` fails). Task 2 reshapes that code, so its own version of this break is named
there. `Configure` itself needs
a key, so it is covered by the owner's check, not by a unit test; so is the rewritten catch filter at `:208`
(`when (e is not OtpKeysException)`): say both in the commit message.

## Task 2: retry while the key reports nothing written

**Constants** in `SdkYubiKeyService` (controller default; owner may change):
- `internal const int ProgramAttempts = 3;` (the first try and two retries).
- `internal static readonly TimeSpan ProgramRetryPause = TimeSpan.FromSeconds(3);` Why 3 s: it is Yubico's own
  conservative interface-switch wait, 3.01 s, the SDK's value for keys without fast reclaim and under
  `YubiKeyCompatSwitches.UseOldReclaimTimeoutBehavior` (`ConnectionFactory.cs:153-155`); the issue's lead was 1-2 s.
  Worst case: 6 s of pauses before the last refusal is reported.
- `internal static string ProgramRetryNotice(int serial, int nextAttempt) =>
  $"YubiKey {serial}'s programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken); trying again in {s} seconds (attempt {nextAttempt} of {ProgramAttempts}); touch the key again if it flashes..."`,
  where `{s}` is `ProgramRetryPause.TotalSeconds` formatted with `"0"` and `CultureInfo.InvariantCulture` (so `3`). The
  trailing "touch the key again if it flashes" is for `--touch`: each successful retry's verify asks for a fresh touch, and a
  user who has already touched must not let it time out into `VerifyNoAnswer`.

**Seams.** Copy `YubiKeyLock`'s (`YubiKeyLock.cs:38-40`, `:66`):
- public ctor: `SdkYubiKeyService(TextWriter? verboseOut = null, TextWriter? notices = null)`, forwarding `notices` to
  the internal one (`YubiKeyService_PassesNotices` goes through it, so it fails if the forwarding is dropped);
- internal ctor: `SdkYubiKeyService(IOtpKeys keys, OSPlatform os, TextWriter? verboseOut = null, TextWriter? notices = null, Action<TimeSpan>? pause = null)`,
  `_pause = pause ?? Thread.Sleep`. No test-only path: release builds take the same code, with `Thread.Sleep` and
  stderr.
- `internal TextWriter? Notices => _notices;` (for the wiring test).

**`ProgramSlot2`**: `RequireReachable(serial)` once, as now; then up to `ProgramAttempts` calls of
`_keys.ProgramSlot2(serial, requireTouch)`. An `OtpKeysException` of kind `NothingWritten` before the last attempt:
write `ProgramRetryNotice(serial, nextAttempt)` (the number of the try about to start, counting the first try as 1, so the first retry says attempt 2 of 3) as one line to `_notices` (when not null), call
`_pause(ProgramRetryPause)`, try again. `NothingWritten` on the last attempt: `YubiKeyProgramException(NothingWritten,
serial, e.Detail)` (the last attempt's detail). **Any other outcome stops at once**, exactly as today: success returns,
`ProgramFailed`/`VerifyWrong`/`VerifyNoAnswer` become `YubiKeyProgramException`, every other kind `Describe(e, serial)`
(a key pulled between tries is `NotPluggedIn`, named as now). The retry applies to every `ProgramSlot2`, not only after a
FIDO2 check: a refusal with nothing written is safe to repeat whatever came before. It runs inside the one
`LockedYubiKeyService.ProgramSlot2` lock hold (`LockedYubiKeyService.cs:32`), so no other tswap gets the key between
tries. Summary on `ProgramSlot2`: what it retries, why that is safe (Task 1's evidence, one sentence, citing the SDK's
`OtpErrorTransform`), and both limits (the wrap to 0 while a slot is configured; another program writing between the SDK's status read and
the command), with the one consequence: only a false "unchanged" on the last attempt goes unrepaired.

**`CliHost`**: `YubiKeyService(byte[]? testKey, YubiKeyLock? hardwareLock, TextWriter? verbose, TextWriter? notices =
null, Func<IYubiKeyService>? real = null)` passes `notices` to `new SdkYubiKeyService(verbose, notices)`; `:76` passes
`console.Error`. The two existing calls in `YubiKeyLockWiringTests` (`:229`, named arguments; `:238`, three positional)
compile unchanged.

**`FakeOtpKeys`**: new knob `public Dictionary<int, int> NothingWrittenFirst { get; } = [];` — per serial, how many
program calls fail with `OtpKeysException(NothingWritten, serial, "fake NothingWritten")` before the existing behaviour
applies; checked **first**, before `Busy` and before `ProgramOutcome` (so `ProgramSlot2_NothingWrittenThenBusy_StopsThere`,
which sets both, gets `NothingWritten` on call 1 and `Busy` on call 2), and decremented per call. Every call is still
recorded in `Programs`. No existing test sets the knob, so `ProgramSlot2_KeyBusy_SaysBusyAndProgramsNothing` and the
`Busy` row of `ProgramSlot2_OtherFailures_NeverRetried` (knob unset) are unaffected.

**`SdkYubiKeyServiceTests.Service`** (`:19-20`): gains `List<TimeSpan>? pauses = null, TextWriter? notices = null` and
always passes a pause: `pauses is null ? _ => throw new InvalidOperationException("unexpected pause") : pauses.Add`, so
a test built through the helper that reaches a pause fails loudly instead of sleeping. The tests that construct the
service directly (`SdkYubiKeyServiceTests` `:498`, `:512`, `:522`, `:535`, `:547`, `new SdkYubiKeyService(fake,
OSPlatform.Linux)`; `YubiKeySetupTests` `:1042`, `:1070`, `:1085`, `new SdkYubiKeyService(fake,
YubiKeyAccessTexts.CurrentOs())`) keep the default `Thread.Sleep`; so do `TswapTests/YubiKeyHardwareSdkTests.cs:57`, `:71`, `:91`, `:132` (hardware tests, `new SdkYubiKeyService()`, the public constructor, which takes no pause); none programs a slot through the service (B6 uses `YubicoOtpKeys.ProgramSlot2WithKey` directly), so none reaches a pause, and a future test that sets `NothingWrittenFirst`
must go through the helper (or inject a pause, as the setup tests above do; say so in the helper's comment, listing these sites). (Helper input, not an assertion.)

**Tests** (new methods in `SdkYubiKeyServiceTests` unless named). Every notices writer in an exact-text assertion is
`new StringWriter { NewLine = "\n" }`, so the assertions hold on the Windows CI leg, where `WriteLine` would otherwise
write `\r\n`:

| Test | Fake | Outcome |
|---|---|---|
| `ProgramSlot2_NothingWrittenTwice_ThenSucceeds` | `WithKey(5)`, `NothingWrittenFirst[5] = 2` | returns; `Programs` = `[(5, true), (5, true), (5, true)]`; pauses = `[SdkYubiKeyService.ProgramRetryPause, SdkYubiKeyService.ProgramRetryPause]` (not literals, so the owner can change the constant); notices is a `new StringWriter { NewLine = "\n" }`, and its text equals `ProgramRetryNotice(5, 2) + "\n" + ProgramRetryNotice(5, 3) + "\n"`; the literal `YubiKey 5's programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken); trying again in 3 seconds (attempt 2 of 3); touch the key again if it flashes...` is asserted once as a string literal (so the notice text can't drift unseen; the `3` and "3 seconds" in it are intentional, and the one test that carries the literal changes with the constant) |
| `ProgramSlot2_NothingWrittenEveryTime_StopsAfterThree` | `NothingWrittenFirst[5] = 10` | `YubiKeyProgramException`, `Kind` `NothingWritten`, `Detail` `fake NothingWritten`; exactly 3 `Programs`; pauses `[ProgramRetryPause, ProgramRetryPause]`; notices (`new StringWriter { NewLine = "\n" }`) text equals `ProgramRetryNotice(5, 2) + "\n" + ProgramRetryNotice(5, 3) + "\n"` |
| `ProgramSlot2_OtherFailures_NeverRetried` (Theory: `ProgramFailed`, `VerifyWrong`, `VerifyNoAnswer`, `Busy`) | `ProgramOutcome[5]` = kind (for `Busy`: `Busy.Add(5)`) | one `Programs` entry; no pause (the helper's default pause throws); empty notices; the kind as today (`YubiKeyProgramException.Kind`, or `YubiKeyDeviceException.Kind` `Busy`) |
| `ProgramSlot2_NothingWrittenThenOtherFailure_StopsThere` | `NothingWrittenFirst[5] = 1`, `ProgramOutcome[5] = ProgramFailed` | `YubiKeyProgramException` `ProgramFailed`; 2 `Programs`; pauses `[ProgramRetryPause]` |
| `ProgramSlot2_NothingWrittenThenBusy_StopsThere` | `NothingWrittenFirst[5] = 1`, `Busy.Add(5)` | `YubiKeyDeviceException` `Kind` `Busy` (through `Describe`, not rewrapped as a `YubiKeyProgramException`); 2 `Programs`; pauses `[ProgramRetryPause]`; notices has exactly one `ProgramRetryNotice(5, 2)` line (`new StringWriter { NewLine = "\n" }`) |
| `ProgramSlot2_NoNoticesWriter_StillRetries` | `NothingWrittenFirst[5] = 1`, notices null | returns; 2 `Programs`; pauses `[ProgramRetryPause]` |
| `YubiKeyLockWiringTests.YubiKeyService_PassesNotices` | `CliHost.YubiKeyService(null, null, null, notices: w)` | `IsType<SdkYubiKeyService>`, and `Notices` is `w` (`Assert.Same`) |
| `YubiKeySetupTests.Setup_KeyRefusesEveryTime_SaysNothingWrittenWithDetail` | `FakeOtpKeys().WithKey(SerialA)`, `Slot2Empty.Add(SerialA)`, `NothingWrittenFirst[SerialA] = 10`; `new SdkYubiKeyService(fake, YubiKeyAccessTexts.CurrentOs(), notices: n, pause: pauses.Add)`; `--no-touch` | exit ≠ 0; 3 `Programs`; `pauses` has two entries; `r.Err` contains `Programming failed (fake NothingWritten): YubiKey {SerialA}'s programming sequence number did not advance` and the "To confirm, run `tswap names`:" text, and not `half-written` (pins the three-refusals text with `Detail` through the real service) |
| `YubiKeySetupTests.Setup_KeyRefusesTwiceWithNothingWritten_ProgramsOnTheThird` | `FakeOtpKeys().WithKey(SerialA)`, `Slot2Empty.Add(SerialA)`, `NothingWrittenFirst[SerialA] = 2`; `new SdkYubiKeyService(fake, YubiKeyAccessTexts.CurrentOs(), notices: n, pause: pauses.Add)`; `--no-touch` | exit 0; `r.Out` contains `YubiKey {SerialA} slot 2: HMAC-SHA1 challenge-response, no touch required`; 3 `Programs`; `n` (`new StringWriter { NewLine = "\n" }`) text equals `ProgramRetryNotice(SerialA, 2) + "\n" + ProgramRetryNotice(SerialA, 3) + "\n"` |

Break-it-once: set `ProgramAttempts` to 1 → `ProgramSlot2_NothingWrittenTwice_ThenSucceeds`, `Setup_KeyRefusesEveryTime_SaysNothingWrittenWithDetail` and `Setup_KeyRefusesTwiceWithNothingWritten_ProgramsOnTheThird` fail.
Widen the retry filter to `NothingWritten or ProgramFailed` → `ProgramSlot2_OtherFailures_NeverRetried(ProgramFailed)`
fails. Drop the `_pause` call → the pause assertions fail. Drop `notices` from `CliHost.YubiKeyService`'s `new
SdkYubiKeyService(...)` → `YubiKeyService_PassesNotices` fails. Replace the retry's `catch (OtpKeysException e) when`
handling of other kinds by a blanket `throw new YubiKeyProgramException(e.Kind, ...)` (so `Busy` is rewrapped) →
`ProgramSlot2_NothingWrittenThenBusy_StopsThere` fails. Let the last attempt's `NothingWritten` fall to `Describe`
instead of becoming `YubiKeyProgramException(NothingWritten, ...)` → `ProgramSlot2_NothingWrittenEveryTime_StopsAfterThree`
and `ProgramSlot2_NothingWritten_ReachesTheCommandAsItsKind` fail (their `Assert.Throws<YubiKeyProgramException>`).
(`:76` passing `console.Error` is seen in the owner's
check: the retry lines on stderr.)

## Task 3: docs and comments

- `docs/superpowers/fido2-owner-checks.md`, B8 step 2 (`:485-487`): after "Expect setup to go on and program slot 2
  (touch for its check)." add: "Since brief T66 (#302): before that, zero to two lines `YubiKey <spare>'s
  programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken); trying again in 3 seconds (attempt N of 3); touch the key again if it flashes...` may
  show; record how many. If all three tries are refused, expect `Programming failed (the key's answer to the
  configure command: Warning, state of non-volatile memory is unchanged.): YubiKey <spare>'s programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken), so tswap treats slot 2
  as unchanged.` and the rest of that
  message, and check it as it says: `"$T" names` should still open through the OTP slot with a touch and no PIN."
  Then add steps 3 to 5 after step 2, in the doc's style (`$T`, `$W`, `<spare>`; the
  full text below, so the implementer writes it as given):

  ```
  3. The FIDO2 slot on another key (optional; needs the Token2 and libfido2, as in C1). Fresh folders:
     `export TSWAP_CONFIG_DIR="$W/t66-cross-config"`, `"$T" init --yubikey --no-password --no-recovery --folder
     "$W/vault-t66-cross"` on the spare, then, with the Token2 plugged in too, `sudo --preserve-env=TSWAP_CONFIG_DIR
     "$T" slot add --fido2 --no-password` and pick the Token2. Then `"$T" yubikey setup --replace --touch --serial
     <spare>` (type the serial; the Token2's PIN and touch for the check). The spare still gets the SDK's silent
     holder probe (no PIN, no session opened on it) before the write, so this is not a no-FIDO2-traffic control;
     seconds of other work (libfido2's probe of the Token2, its PIN and touch) follow before the write. Record
     whether retry lines show. That only tells whether a probe followed by that gap still leaves the key refusing;
     it does not separate the probe from the PIN-authenticated assertion, and no prediction is made. Expect the same
     pass lines as step 2.
  4. macOS (optional). Steps 1 and 2 on macOS with a macOS build of this branch (`libtswapse.dylib` next to
     `tswap`); same pass lines; record the retry count.
  5. Windows (optional). Steps 1 and 2 in PowerShell with a Windows build of this branch: `$env:TSWAP_CONFIG_DIR =
     "$W\t66-config"`; `& $T init --yubikey --no-password --no-recovery --folder "$W\vault-t66"`; from an elevated
     prompt (with `$T` and `$env:TSWAP_CONFIG_DIR` set again) `& $T slot add --fido2 --no-password` and pick the spare
     in Windows' dialog; then, from a normal prompt, `& $T slots`, `& $T yubikey setup --replace --touch --serial
     <spare>` and `& $T names`. The FIDO2 check goes through Windows' own security key dialog, not the SDK's FIDO
     HID connection; same pass lines; record the retry count.
  ```

  Also add to "## Clean up" (`fido2-owner-checks.md:773-785`; its last paragraph, `:783-784`, says what B leaves on
  the spare) one more sentence: "The B8 runs leave FIDO2 credentials on the spare (and on the Token2 after step 3); they are harmless on test keys,
  and tswap never resets a key (a FIDO2 reset with `ykman` removes them if wanted)." The doc has no "Afterwards"
  section.
- No user doc describes the programming failures (`grep -rn "half-written" docs` finds only a plan, `docs/superpowers/plans/2026-11-05-yubikey-sdk-stage1.md`, and release notes, `docs/release-notes/v0.3.0.md:454`, at f2e3a5a; the brief itself adds a match under `docs/briefs/`; quote the output in the commit message); the 0.3.3 release notes, written at release, say #302 is fixed. Nothing else to change.

Evidence in the commit message: the `grep` output, and `./runtests.sh --unit` passing.

## Owner check (hardware, not CI)

Who: the owner (PIN and touches). Where: the machine the spare YubiKey 5C (serial 40107596, firmware 5.8.0) is
plugged into, with only the spare plugged in for steps 1-2. **Start from:** the spare's slot 2 configured and touch-required, which is how B6 leaves it (if unsure, set it with `TSWAP_CONFIG_DIR="$W/no-vault" "$T" yubikey setup --replace --touch --serial 40107596`: plain `setup` refuses on a configured slot, `YubiKeyCommand.cs:56-62`; that command asks you to type the serial, so it needs a terminal, `YubiKeyCommand.cs:170-181`; `$W/no-vault` need not exist, setup warns that the folder holds no vault and goes on)
and a FIDO2 PIN set on it that you know (without one, `slot add --fido2` takes B9's set-PIN path and the run has an extra step; if the PIN is unknown, do B4's reset first). **Optional step 0, before the main run**, for the root cause: run the same setup command (the last of the five below) first with a build of f2e3a5a, expecting the old failure (`may now be empty or half-written`); `names` must still open through the OTP slot. Then rebuild this branch and start over from the `init` line. Build this branch's head as in AGENTS.md ("Building and
Running"), then, with the owner-checks doc's setup (`T`, `W`):

```bash
export TSWAP_CONFIG_DIR="$W/t66-config"
"$T" init --yubikey --no-password --no-recovery --folder "$W/vault-t66"   # touch the spare if it flashes
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --no-password --serial 40107596   # a touch to open, then PIN + touch twice
"$T" slots                                     # two slots: the spare's OTP slot and its FIDO2 slot, nothing else
"$T" yubikey setup --replace --touch --serial 40107596   # type 40107596; then PIN + touch for the FIDO2 check; then touch for setup's own check
"$T" names                                      # the OTP slot is dead now: the unlock asks for the FIDO2 PIN
```

**Pass:** setup prints `Checking that the vault's FIDO2 slot still opens it (the key's FIDO2 PIN and a touch)...`,
then zero to two `... trying again in 3 seconds (attempt N of 3); touch the key again if it flashes...` lines, then `YubiKey 40107596 slot 2: HMAC-SHA1
challenge-response, touch required`, exit 0; `names` then asks for the FIDO2 PIN and opens. **Record how many retry
lines showed**: none (the first write took), one or two (the retry is what fixed it: the issue's cause is timing), or
three refusals (still failing; then expect the "tswap treats slot 2 as unchanged" message, and `names` must still
open through the OTP slot without the PIN, as the message says to check: that is the fail-safe outcome, not a pass;
if `names` asks for the FIDO2 PIN instead, slot 2 was changed after all, which is the last-attempt limit in "What is
wrong", and is a finding to report).

**Optional: the FIDO2 slot on another key** (B8 step 3 in the doc). Fresh folders (`$W/t66-cross-config`,
`$W/vault-t66-cross`): `init --yubikey` on the spare as above, then with the Token2 plugged in too,
`sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --no-password` and pick the Token2 (needs libfido2, as in
C1), then unplug nothing and run the setup command above (the Token2's PIN and touch for the check). The spare still gets the SDK's silent holder probe (step (1) only, no PIN, no session opened on it) before the write,
so this run is not "no FIDO2 traffic". Between that probe and the write come libfido2's probe of the Token2 and the
Token2's PIN and touch, seconds in all. Record whether retry lines show: this only tells whether a probe followed by
seconds of other work still leaves the key refusing. It does **not** separate the probe from the PIN-authenticated
assertion: "no retry lines" is as well explained by the window having passed, so write no conclusion about which
traffic matters. Same pass lines either way; record them.

**Optional: macOS** (B8 step 4). Steps 1-2 on macOS with a macOS build of this branch (`libtswapse.dylib` next to
`tswap`); same pass criteria; record the retry count.

**Optional: Windows** (B8 step 5). Steps 1-2 on Windows with a Windows build of this branch, in PowerShell with the
doc's `$T` and `$W`: `$env:TSWAP_CONFIG_DIR = "$W\t66-config"`; `& $T init --yubikey --no-password --no-recovery
--folder "$W\vault-t66"`; from an elevated prompt (with `$T` and `$env:TSWAP_CONFIG_DIR` set again) `& $T slot add
--fido2 --no-password` and pick the spare in Windows' dialog; then, from a normal prompt, `& $T slots`, `& $T yubikey
setup --replace --touch --serial 40107596` and `& $T names`. On Windows the FIDO2 check goes through Windows' own
security key dialog, not the SDK's FIDO HID connection, so the interface switch before the OTP write differs from
Linux and macOS; same pass criteria; record the retry count.

The firmware question (does the key refuse an OTP write right after a same-key FIDO2 assertion, and does the retry
fix it?) stays open for each OS until its run is recorded: Linux by the main run, macOS and Windows by the optional
ones. The follow-up issue, if one is needed, names the OSes still unrun.

**Afterwards:** set the spare's slot 2 to the touch setting you keep it at, for example
`TSWAP_CONFIG_DIR="$W/no-vault" "$T" yubikey setup --replace --touch --serial 40107596` to leave it as B6 does, or `--no-touch` if that is the setting you keep (a folder with no vault:
setup warns that it couldn't check and goes on). The hardware suite needs no start state: B6
(`SpareKey_ProgrammedSlotMatchesYkmanSemantics`) reprograms slot 2 itself and leaves it touch-required. Then remove
`$W` (the sudo'd `slot add` may leave root-owned files in it: remove those with `sudo`). The runs leave FIDO2 credentials on the spare (and on the Token2 after the optional run), as the doc's C checks
do; they are harmless on test keys, and tswap never resets a key (a FIDO2 reset with `ykman` removes them if wanted). Paste back: the commit built, the OS, all output, and
what was touched or typed.

## Report

The implementer is a Claude subagent working outside the sandbox, so writing outside the clone is allowed here. Write
`../t66-report.md`: per task the commit sha, the failing-test quotes, the break-it-once lines and results, and
the final `./runtests.sh` summary line.

## Out of scope

- Proving the firmware's reason (a timing window after a FIDO2 assertion, or something else): the owner's check
  records the retry count; a follow-up issue only if three tries still fail.
- A pause before the first write after a same-key FIDO2 check: not added; the retry pays the wait only when the key
  refuses. Revisit if the owner's check shows a retry every time (controller default; owner may change).
- Setting the SDK's `UseOldReclaimTimeoutBehavior` switch: it would slow every interface switch of every command.
- Reading the sequence number ourselves to tell a wrap to 0 from a refusal: the retry with a fresh, verified
  secret covers it.
- Windows code: the same SDK path (`YubicoOtpKeys` on every OS) and the same unit tests; no Windows-only code here.
  Whether the firmware behaves the same after a Windows FIDO2 check is the optional Windows run's question.
- The OTP session's own keyboard connection not being closed on dispose (SDK behaviour, round-4 GLM M-6;
  `ApplicationSession.Dispose` skips `Connection.Dispose()` when its select throws, which it always does over the keyboard
  interface; every `OtpSession` leaves its HID connection to the finaliser): informational, pre-existing, harmless for
  the retry; no code change here. The one clause in "What precedes the write" is all this brief says about it.
- `SimulatedYubiKeyService`: unchanged (its `ProgramOutcome` already throws any kind; it does not retry).

## Amendment history

- Round 2 (MiMo r1): I-1, the notices writer's `NewLine = "\n"`; I-2, the "nothing written" wording now says what 0x6200
  shows (the sequence number did not advance) with both limits (wrap, another writer) and tells the user to check with
  `tswap names` and what to do if the vault no longer opens with the key, retry unchanged; M-1 restore note; M-2 helper
  claim narrowed; M-3 `YubiKeyProgramException` summary reworded; M-4 leftover credentials; M-5 kept (reason in Task 1);
  the xUnit `short` row note.
- Round 3 (MiMo r2 minors): the messages lead with the observation (the sequence number did not advance; the SDK
  reports the configuration as not taken) instead of "refused"; every exact-text notices writer has `NewLine = "\n"`;
  "If it still opens with this key, nothing is broken; ..." replaces "Otherwise"; optional Windows run, and the
  firmware question stays open per OS until run; the parenthetical on `OtpErrorTransform`'s second 0x6200 branch; the
  report path is fine for an implementer outside the sandbox.
- Round 4 (GLM r3, each finding checked against f2e3a5a; none rebutted): I-1 the narrative now lists what precedes the
  write on Linux and macOS (the silent holder probe at `Fido2Service.cs:111` via `VaultUnlocker.cs:463`, which visits every
  plugged-in YubiKey, then the PIN assertion, then the SDK's dispose-time select), the cross-key run no longer predicts "no
  retry lines" and says what each result means, B8 step 3 says so; M-1 "three" optional runs; M-2
  `IYubiKeyService.ProgramSlot2` summary; M-3 the other direct-construction sites; M-4 `Configure`'s detail is
  neutral ("the key's answer to the configure command"); M-5 "any wrap to 0 while a slot is configured (255 → 0 as the SDK
  reads it)"; M-6 pause assertions use `ProgramRetryPause`, one deliberate literal; M-7
  `ProgramSlot2_NothingWrittenThenBusy_StopsThere`; M-8 the filter break-it-once, the `:208` catch named as owner-check
  covered, and a three-refusals CLI test with `Detail`; M-9 "touch the key again if it flashes" in the notice; M-10 the
  final message is conditional on a vault using the slot; M-11 a "Start from" line and the sudo note; M-12 the public
  constructor forwards `notices`.
- Round 5 (GLM r4 + MiMo r4, each checked against f2e3a5a; none rebutted): I-1 (both reviewers found it) `FakeOtpKeys`'
  `NothingWrittenFirst` is checked first, before `Busy` and `ProgramOutcome` (`FakeOtpKeys.cs:86-94` checks `Busy`
  first), so `ProgramSlot2_NothingWrittenThenBusy_StopsThere` can pass; GLM M-1/M-2 and MiMo M-1 one reconciled
  statement: the probe visits the listed keys up to and including the holder (`SdkFido2Session.cs:68-84`), the dispose-time
  select follows only `Fido2Session`s, so a spare with no FIDO2 slot gets step (1) only, and the cross-key run only records
  whether a probe plus seconds of other work still leaves the key refusing (it does not separate the probe from the PIN
  assertion); GLM M-3 the "Start from" command is `yubikey setup --replace --touch --serial 40107596`; M-4 the leftover
  credentials note goes into the doc's "Clean up" section; M-5 the Task 1 filter break-it-once no longer relies on the
  retry loop, and Task 2 names its own break; M-6 recorded as a clause in the narrative and in Out of scope.
- Round 6 (GLM r5 minors + MiMo r5 minors and nits; both reviewers: "Ready to implement: yes" on bd7dca9; each finding
  checked against f2e3a5a): GLM M1 the retry notice's number is `nextAttempt`, counted from 1; M2 the text of B8 steps
  3-5 and the Clean up sentence is given in full, in the doc's style; M3 the owner check's start state is
  touch-required (so "Afterwards" offers `--touch` or `--no-touch`), step 0 moved before the main run, the serial needs a
  terminal, an unknown FIDO2 PIN needs B4's reset first; M4 the final message tells the user to check for an access
  code set with another tool (`YubicoOtpKeys.cs:303-304` sends an all-zero access code, so such a slot refuses every
  write with the sequence number unchanged); M5 the duplicate `NewLine` rationale removed, the "reclaim" search note
  corrected (#93, #203), the `_` arm note says the exceptions come from inside `Configure`, `ProgramSlot2WithKey`'s
  summary added to Task 1, "to finish programming", the four FIDO2 files' directory, `SimulatedYubiKeyService`
  `:123-134`; MiMo M1 the four `YubiKeyHardwareSdkTests` sites listed; M2 both setup tests named in the
  `ProgramAttempts` break; M3 the grep claim corrected (a plan and release notes, no brief); nits: `DefaultMessage` drops
  "slot 2" to match the other two surfaces, "at least 100 ms", the Task 1 break note says what `Describe` throws.
  Not folded, with reasons: GLM M6 (the overlapping tests each pin a different arm or a negative assertion; harmless),
  M7 (the reviewer says no change; the owner check's three-refusals expectation covers it), M8 (only matters if the
  pause becomes fractional; the `"0"` format is specified for the 3 s constant); MiMo nits on `--no-touch` notice
  wording and the second "another writer" shape (the existing sentence and remedy cover both).
