# FIDO2 slots: the owner's hardware checks (v0.3.0)

The checks of the FIDO2 slot work (branch `feat/fido2-slot`) that only real keys can answer. No
automated test creates a credential or asks for a PIN on a real key, so everything below is the
owner's, run by hand. **Record what happens; nothing here is a prediction to confirm.** Where the
expected line differs from what you see, paste what you see: that is the finding.

What a user sees is in [setup.md, FIDO2 slots](../setup.md#fido2-slots); the format and the seam are
in [hardware-backends.md](../design/hardware-backends.md#yubikey-fido2-slots-v030-issue-193).

- **(A) Safe checks** run on the daily key. A FIDO2 slot's credential is non-discoverable: it
  takes no space on the key and touches nothing else on it (no passkey, no slot 2). A wrong PIN
  costs a try, so type the PIN carefully in (A); tswap never retries it. A6 and A7 also use a
  second key (the spare, or the Token2 for A6) in ways that change nothing destructive; A7 may set
  a first FIDO2 PIN on the spare.
- **(B) Destructive checks** run on the **spare YubiKey 5C NFC only**: wrong-PIN counts, a key
  without a PIN, a FIDO2 reset, programming slot 2. Unplug the daily key for all of (B), except B6
  (below).
- **(C)** The Token2 PIN+ Dual (not a YubiKey) holds a FIDO2 slot through libfido2 (Linux, macOS) and
  Windows' dialog (brief T19): C1 to C6.
- **(D)** Optional: a Security Key or Bio, if one is to hand.
- **(E)** Brief T31: typeahead discarded at prompts, and the FIDO2 messages (H1 to H6).

## Setup on each machine

Use a Release build of the branch head on each OS (the build commands are in the repo's
`AGENTS.md`, "Building and Running"; on macOS keep `libtswapse.dylib` next to `tswap`). Never point
these checks at a real vault: every check sets `TSWAP_CONFIG_DIR` to a throwaway folder.

Linux and macOS (bash or zsh):

```bash
T=/path/to/publish/tswap                    # this branch's build
W="$HOME/fido2-check"                       # throwaway; remove it at the end
mkdir -p "$W"
git -C /path/to/the/worktree rev-parse --short HEAD   # record which commit you built
```

Windows (PowerShell, a normal prompt unless a step says elevated):

```powershell
$T = "C:\path\to\publish\tswap.exe"
$W = "$env:USERPROFILE\fido2-check"
New-Item -ItemType Directory -Force $W | Out-Null
```

Commands that need sudo keep `TSWAP_CONFIG_DIR` with
`sudo --preserve-env=TSWAP_CONFIG_DIR "$T" ...`. On Windows they run from an elevated PowerShell
where `$T` and `$env:TSWAP_CONFIG_DIR` are set again.

To move a vault between machines, copy its vault folder (the `--folder` one, never a config
folder) by scp or USB, keeping its name, and join it there with `init --vault-dir` (A3).

**Paste back for every check:** the OS and version, the key (serial), the commands as run, and the
whole output, plus what you typed or touched where it differed from the steps.

## (A) Safe checks on the daily key

### A0. The read-only hardware tests

Linux, with the daily key plugged in, in the branch's worktree:

```bash
TSWAP_TEST_FIDO2=1 ./runtests.sh --yubikey
```

Expect `RealKey_ListsAYubicoFido2Key`, `RealKey_ListingTwiceGivesTheSameHandles` and
`RealKey_SilentProbeForAnUnknownCredentialFindsNoHolder` to pass (the OTP `RealKey_*` tests skip
without `TSWAP_TEST_YUBIKEY_SERIAL`). Watch the key during the probe test: it should not blink and
nothing should ask for a touch.

Then the same on the Mac, **with Input Monitoring turned off** for the terminal app (System
Settings → Privacy & Security → Input Monitoring): the FIDO2 listing must work without it.

Paste back: the summary line, and whether the key blinked.

### A1. Enrol and unlock on Linux

If you still have the helper script `fido2-check.sh` from the session that prepared this check,
it runs steps 1 to 5 (it was written for an earlier build of the branch; point its `T=` at the
current build). By hand:

```bash
export TSWAP_CONFIG_DIR="$W/linux-config"
"$T" init --fido2 --no-password --no-recovery --folder "$W/vault-linux"   # 1: PIN + touch, twice
"$T" slots                                                               # 2
"$T" create fido2-check 16                                               # 3: PIN + touch
echo hello > "$W/check.txt"; "$T" redact "$W/check.txt"; echo "exit $?"  # 4: PIN + touch
```

Expect:

1. `Enrolling a FIDO2 credential on YubiKey <serial> (its PIN and a touch, twice)...`, then twice:
   `FIDO2 PIN for YubiKey <serial>: ` (nothing echoed while you type), and only after Enter,
   `Touch your security key when it blinks (it blinks only if the PIN is right).` Then the
   completion box with `FIDO2 key:      YubiKey
   <serial>`, `Backend: FIDO2 keyring (k = 1, 1 slot: this key only)`, the
   `--no-recovery` warning, and `A FIDO2 reset of YubiKey <serial> deletes this slot's credential
   and kills the slot: ...`.
2. One `machine` row ending `YubiKey <serial>, FIDO2: PIN + touch, no password`.
3. and 4. One PIN prompt each, the touch line on stderr after the PIN, then success; `redact`
   prints `hello` and `exit 0`.

Then, with the key **unplugged**:

```bash
"$T" names; echo "exit $?"
```

Expect no PIN prompt at all, and `The FIDO2 slot of YubiKey <serial>: plug it in.` in the error.

Keep `$W/vault-linux` for A3.

### A2. The PIN prompt at the terminal (Linux, then macOS)

The PIN is read from `/dev/tty` with echo off; these checks are what no automated test covers.
Use A1's vault on Linux and A3's macOS vault on the Mac. After each step, type a few characters at
the shell prompt to see whether the echo is back.

| Step | Do | Expect |
|---|---|---|
| a | `"$T" names`, type the PIN, Enter | nothing echoed while typing; the shell echoes again afterwards |
| b | `"$T" names`, type two characters, `Ctrl+C` | the command ends (exit 130); the shell echoes |
| c | `"$T" names`, type two characters, `Ctrl+Z`; at the shell type `echo visible`; then `fg`; type the whole PIN, Enter | `echo visible` shows as you type (echo back while stopped); after `fg` tswap shows `(resumed: anything typed before Ctrl+Z was discarded; type it again from the start)`, the PIN is not echoed, and the unlock works with no wrong-PIN try (#295); the shell echoes afterwards |
| d | `"$T" names`, `Ctrl+\` (on a German keyboard `Ctrl+4`) | the command ends (the shell may print `Quit`); the shell echoes; no core is kept (#297): `coredumpctl list --since -5min` shows the `tswap` crash with COREFILE `none` (systemd-coredump: "Resource limits disable core dumping"), and no `core` file appears |
| e | `echo stdin-value \| "$T" ingest fido2-stdin` | the PIN is asked at the terminal although stdin is a pipe, then `✓ Secret 'fido2-stdin' ingested from stdin`; `"$T" names` (another PIN) lists it |

Add step f: a guided `init` (plain `"$T" init` in a new config folder) picking the key's FIDO2 entry: at the PIN prompt, PIN + **Enter** carries on (#296: Enter used to do nothing after the guided init's earlier answers); then once more with a typo fixed by Backspace, which must give the right PIN.

Step e is the `--recovery-key-stdin` case in small: stdin carries data and the PIN still comes from
the terminal.

Paste back: per step, the output and whether anything was echoed when it shouldn't be (or wasn't
when it should).

### A3. Cross-OS, in every direction

Each OS makes its own throwaway vault with the daily key, and the other two open it. Join a copied
folder with a fresh config folder:

```bash
# Linux / macOS (here: opening the Linux vault on the Mac)
export TSWAP_CONFIG_DIR="$W/join-linux-config"
"$T" init --vault-dir "$W/vault-linux"
"$T" names                      # PIN + touch: lists fido2-check
```

```powershell
# Windows
$env:TSWAP_CONFIG_DIR = "$W\join-linux-config"
& $T init --vault-dir "$W\vault-linux"
& $T names                      # Windows' dialog: PIN, touch
```

`init --vault-dir` doesn't unlock. Expect `✓ This machine now uses the shared vault folder ...
(1 slot(s), 1 of them YubiKeys or other security keys).` Then `names` lists `fido2-check`: on the Mac after
`FIDO2 PIN for YubiKey <serial>: ` and the touch line; on Windows after
`Follow Windows' security key dialog: the key's PIN, then a touch.` and the dialog.

Make the other two vaults the same way as A1, on their own OS:

```bash
# macOS
export TSWAP_CONFIG_DIR="$W/mac-config"
"$T" init --fido2 --no-password --no-recovery --folder "$W/vault-mac"
"$T" create fido2-check 16
```

```powershell
# Windows
$env:TSWAP_CONFIG_DIR = "$W\win-config"
& $T init --fido2 --no-password --no-recovery --folder "$W\vault-win"
& $T create fido2-check 16
```

On Windows expect `Windows will ask for the key's PIN and a touch (twice). If the key has no FIDO2
PIN yet, Windows asks you to create one.`, then `Enrolling a FIDO2 credential on the key you pick
in Windows' dialog...`, the dialog line twice, and the dialog twice. `tswap slots` there shows the
slot by model (`YubiKey 5 NFC or 5C NFC, FIDO2: PIN + touch, no password`): Windows reports no
serial.

Then open each vault on the other two OSes:

| Made on | Open on Linux | Open on macOS | Open on Windows |
|---|---|---|---|
| Linux (`vault-linux`) | (made here, A1) | join + `names` | join + `names` |
| macOS (`vault-mac`) | join + `names` | (made here) | join + `names` |
| Windows (`vault-win`) | join + `names` | join + `names` | (made here) |

Paste back: the table filled in (opened / the error), and each `names` output.

**Re-check after the final-review change to the Windows salt.** Windows now hands `webauthn.dll` the
salt tswap computed, with the raw-salt flag set, instead of letting Windows hash the PRF input. A
Windows build from before that change proves nothing about it: run the Windows column (and the
Windows row) with a build that has it, and expect it to reproduce the Linux result, the vault made on
Linux opening on Windows and the other way round.

### A4. No terminal: refused without a PIN prompt or a dialog

With a FIDO2-only vault (A1's, A3's) and the key plugged in, run `names` with no terminal at all:

```bash
# Linux
setsid -w "$T" names < /dev/null > "$W/no-tty.txt" 2>&1; echo "exit $?"; cat "$W/no-tty.txt"
# macOS (no setsid there): a child that leaves the terminal's session
perl -MPOSIX -e 'if (fork) { wait; exit($? >> 8) } POSIX::setsid() or die "setsid: $!"; exec @ARGV' \
  "$T" names < /dev/null > "$W/no-tty.txt" 2>&1; echo "exit $?"; cat "$W/no-tty.txt"
```

```powershell
# Windows: stdin, stdout and stderr all redirected to files, so none of them is a console
New-Item -ItemType File -Force "$W\empty.txt" | Out-Null
$p = Start-Process -FilePath $T -ArgumentList names -NoNewWindow -Wait -PassThru `
  -RedirectStandardInput "$W\empty.txt" -RedirectStandardOutput "$W\no-tty.txt" -RedirectStandardError "$W\no-tty-err.txt"
"exit $($p.ExitCode)"; Get-Content "$W\no-tty.txt", "$W\no-tty-err.txt"
```

Expect a non-zero exit, no PIN prompt, no blink, no Windows dialog, and:
`A FIDO2 slot needs a person at a terminal to type the key's PIN and touch the key; there is no
terminal here, so the key was not used.`

Paste back: the exit code and the message, per OS, and whether anything appeared on screen.

### A5. Windows: an already-enrolled key at enrolment

Records which HRESULT Windows returns for the exclude list (mapped to `NTE_EXISTS` from the
header only). On Windows, in the joined Linux vault (A3), from an **elevated** PowerShell:

```powershell
$env:TSWAP_CONFIG_DIR = "$W\join-linux-config"
& $T -v slot add --fido2 --no-password
```

Run it with `-v` (before the command name, as above): a Windows failure then prints its own line,
`Windows HRESULT 0x........ (NAME)`, on stderr. The vault opens first (dialog: PIN, touch), then a
second dialog for the new credential, with
the same daily key. Expect, with nothing written: ``The key you picked: this key already has a
FIDO2 slot in this vault (one per key; `tswap slots` lists them). No slot was added.`` If you see
`The key you picked: the FIDO2 operation failed (HRESULT 0x........).` instead, the HRESULT is the
finding. Either way, paste the `Windows HRESULT` line. Note whether the dialog asked for a touch
before refusing.

### A6. Windows: a key with no slot of this vault

Records the HRESULT when the key picked holds none of the vault's credentials (mapped from
`NTE_NOT_FOUND`, medium confidence). Needs a second key that has no slot in the vault: the spare
(safe here: it only answers "not mine") or the Token2. With only that key plugged in:

```powershell
$env:TSWAP_CONFIG_DIR = "$W\join-linux-config"
& $T -v names
```

Run with `-v` and paste the `Windows HRESULT 0x........ (NAME)` line. Record which of these comes
back (each one tells which Windows result it was):

- ``The key you picked holds none of this vault's FIDO2 credentials: another key, or a FIDO2 reset
  deleted it (then enrol the key again with `tswap slot add --fido2`).`` (`NTE_NOT_FOUND`);
- ``The key you picked: the FIDO2 PIN or touch was cancelled. If Windows said the key doesn't look familiar, it holds none of this vault's FIDO2 credentials: use a key that has a slot (`tswap slots` lists them), or, after a FIDO2 reset, enrol the key again with `tswap slot add --fido2`.``
  (a cancel, since brief T31 with the "doesn't look familiar" hint: say whether you cancelled the
  dialog yourself, and what the dialog said before);
- `The key you picked: the FIDO2 operation failed (HRESULT 0x........).` (unmapped: paste the
  HRESULT).

The message names the HRESULT only in the last case; with `-v` the `Windows HRESULT` line shows it
in every case.

### A7. Windows: two FIDO2 slots in one dialog

The per-credential salt list (`pCredWithHmacSecretSaltList`) has never run. Needs a second key; the
spare is fine (an ordinary enrolment). On Linux, with both keys plugged in:

```bash
export TSWAP_CONFIG_DIR="$W/two-config"
"$T" init --fido2 --serial <daily serial> --no-password --no-recovery --folder "$W/vault-two"
"$T" create fido2-two 16
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --serial <spare serial> --no-password
"$T" slots                     # two machine rows, YubiKey <daily> and YubiKey <spare>, FIDO2: PIN + touch
```

`slot add` first opens the vault through the daily key's slot (its PIN and a touch), then enrols
the spare. If the spare has no FIDO2 PIN yet, tswap offers to set one (answer `yes` and type a new
PIN twice: an ordinary first PIN, nothing destructive). Copy `vault-two` to Windows, join it, then run `& $T names` three times:
only the daily key plugged in, only the spare, and both (pick each in the dialog in turn).

Expect each run to open the vault and list `fido2-two`, with one dialog per run. Paste back: per
run, the key used and the output.

### A8. NFC on Windows (only if a reader is available)

With A3's joined Linux vault: unplug every key, then `& $T names` and hold the daily key (a 5 NFC)
on the reader when the dialog asks. Credentials are offered for USB and NFC. Record whether the
dialog offers NFC, and the output.

### A9. Guided `init` on each OS

On each OS, with the daily key plugged in (OTP challenges on the daily key are read-only):

```bash
export TSWAP_CONFIG_DIR="$W/guided-config"
"$T" init --folder "$W/vault-guided"      # pick the key's OTP and FIDO2 entries; no password; recovery: your call; other machines: no
"$T" slots
"$T" names
```

Expect the list to read, per OS:

- Linux: `YubiKey <serial>, OTP slot (no PIN)`, `YubiKey <serial>, FIDO2 slot (PIN + touch)`, then
  `TPM`.
- macOS: `YubiKey <serial>, FIDO2 slot (PIN + touch; preferred on a Mac: no Input Monitoring
  needed)`, `YubiKey <serial>, OTP slot (no PIN; needs Input Monitoring for the terminal)`, then
  `Secure Enclave`.
- Windows: `TPM`, `YubiKey <serial>, OTP slot (no PIN)`, `a security key's FIDO2 slot (Windows' dialog:
  pick the key, PIN, touch)`.

Under the list, on every OS: `Using a key on other machines too? An OTP slot needs Input Monitoring
...`. Picking both gives two `machine` rows in `slots` (the OTP one and `..., FIDO2: PIN + touch,
...`), and the FIDO2 reset warning after the FIDO2 slot. Once a FIDO2 slot is enrolled it has one
name (brief T31): the reset warning, the closing summary and the "losing ..." / "total hardware
loss (...)" line all say the key's name, on Windows its model (for example `YubiKey 5 NFC or 5C
NFC, FIDO2: no password` in the summary, where it said `a security key's FIDO2 slot`); the pick list
keeps `a security key's FIDO2 slot (Windows' dialog: ...)`. `names` then opens through the OTP slot
with no PIN (with a touch if the key's slot 2 requires one). On the Mac with Input Monitoring off, `names` should fall through to the FIDO2 slot
and ask for the PIN.

Paste back: the list as printed, the `slots` output and how `names` opened, per OS.

## (B) Destructive checks on the spare 5C NFC only

Unplug the daily key first (B6 and B9 are the exceptions). Each check names what it changes on the
spare. `ykman` is useful here
for reading the PIN counter (`ykman --device <spare serial> fido info`) and for the reset; tswap
itself never resets a key.

### B1. A key without a FIDO2 PIN, on Linux

Start from a spare with no FIDO2 PIN (new, or after a reset in B4). Run it three times, answering
differently:

```bash
export TSWAP_CONFIG_DIR="$W/spare-config"
"$T" init --fido2 --no-password --no-recovery --folder "$W/vault-spare"
```

1. Answer `no` to `YubiKey <spare> has no FIDO2 PIN; a FIDO2 slot needs one. Set a FIDO2 PIN on it
   now? (yes/no): `. Expect `YubiKey <spare> has no FIDO2 PIN; a FIDO2 slot needs one. No PIN was
   set. No slot was added.` and no config written (`ls "$W/spare-config"`).
2. Answer `yes`, type `123` at `New FIDO2 PIN for YubiKey <spare>: `: expect `A FIDO2 PIN has at
   least 4 characters; type a longer one.` Then a 4-or-more PIN, and a different one at
   `Repeat the new FIDO2 PIN: `: expect `The two PINs differ; type the new PIN again.` Then press
   Enter on an empty prompt to cancel: expect (brief T31) `YubiKey <spare> has no FIDO2 PIN; a FIDO2
   slot needs one. No PIN was set. No slot was added.`, as for the `no` answer, with no "cancelled"
   or touch text, and no config written.
3. Answer `yes` and set the PIN properly: expect `✓ YubiKey <spare> has a FIDO2 PIN now.`, then the
   enrolment as in A1 (two PIN prompts with the new PIN).

Then `"$T" create spare-check 16` (one PIN) and keep the vault for B2.

### B2. Wrong-PIN counts and the re-insert after three

With B1's vault, run `"$T" names` and type a **wrong** PIN, three times in a row, then once more
without re-inserting. After each run: `ykman --device <spare serial> fido info`.

Expect after the first: ``YubiKey <spare>: wrong FIDO2 PIN; 7 tries left before this key's FIDO2 is
blocked (a key allows 8 wrong PINs in all). After three wrong PINs in a row, unplug the key and plug
it in again before the next try.`` and the counter at 7; after the second, 6 tries. The third
should say `YubiKey <spare>: three wrong FIDO2 PINs in a row. Unplug the key and plug it in again
before the next try; 5 tries left ...` (or another "wrong PIN" line: record which; CTAP keys differ
on whether the third wrong PIN or the next attempt reports the block). The fourth, without
re-inserting, should refuse **before the PIN prompt** (brief T31: the 5C reports that it needs
re-inserting when tswap reads it), with the same "three wrong FIDO2 PINs in a row" text: record its
text, whether it still asked for the PIN (then the key doesn't report powerCycleState) and whether
the counter moved. Every run asks for the PIN once and never retries.

Then unplug and re-insert the spare, run `"$T" names` with the right PIN: expect it to open, and
`fido info` to show the counter back at 8.

### B3. A blocked PIN (optional; ends in a reset)

Continue B2 to eight wrong PINs, re-inserting after every three. Expect the last to say
`YubiKey <spare>: its FIDO2 PIN is blocked (8 wrong PINs). Only a FIDO2 reset unblocks it, ...
tswap never resets a key. ...`, and a further `names` the same with **no PIN prompt** (brief T31:
a blocked key is refused before the prompt; record if it still asks). Go on to B4.

### B4. A FIDO2 reset, reported as a dead slot (Linux, macOS, Windows)

Before the reset, copy `vault-spare` to the Mac and to Windows and join it there (A3). Then reset
the spare's FIDO2 application (this deletes every FIDO2 credential and the PIN on it):
`ykman --device <spare serial> fido reset` (within a few seconds of plugging it in), or Yubico
Authenticator.

- Linux and macOS: `"$T" names`. Expect no PIN prompt, and ``YubiKey <spare> is plugged in but no
  longer holds this slot's credential: a FIDO2 reset deleted it, and the slot can't be opened
  again. Enrol the key again with `tswap slot add --fido2`.``
- Windows: `& $T names`. Expect the "holds none" text of A6, or, when Windows' dialog says the key
  doesn't look familiar and you close it, the cancel text with its hint (A6's second bullet); record
  which. The key now
  has no PIN: if the dialog asks to create one, cancel it and record that it asked (B5 needs the
  key without a PIN).

Paste back: each OS's output.

### B5. A key without a FIDO2 PIN, on macOS and on Windows

macOS, the spare after B4 (no PIN): run B1's three answers (`no`, the short and mismatched PINs,
then `yes`) with `"$W/spare-mac-config"` and `--folder "$W/vault-spare-mac"`. Expect the same texts
as B1.

Then reset the spare again (B4), and on Windows:

```powershell
$env:TSWAP_CONFIG_DIR = "$W\spare-win-config"
& $T init --fido2 --no-password --no-recovery --folder "$W\vault-spare-win"
```

tswap asks nothing itself there; expect Windows' dialog to ask you to create a PIN, then the
enrolment. Record exactly what the dialog asked, how many times, and the output; then
`& $T names` (one dialog) should open it.

### B6. Stage 1: programming slot 2 (`SpareKey_ProgrammedSlotMatchesYkmanSemantics`)

Overwrites the spare's slot 2 with a known test key (and leaves it so). **The one exception to
(B)'s rule: plug the daily key in too.** `runtests.sh --yubikey` also runs the read-only
`RealKey_*` tests, which use the key `TSWAP_TEST_YUBIKEY_SERIAL` names and fail if it isn't
plugged in. The spare-key test names the daily key only to refuse to program it: it programs only
the key with the spare's serial, and refuses to run while any key other than these two is
attached. Needs `ykman`:

```bash
TSWAP_TEST_YUBIKEY_SERIAL=<daily serial> TSWAP_TEST_SPARE_YUBIKEY_SERIAL=<spare serial> ./runtests.sh --yubikey
```

Expect the spare test to pass, and to ask for a touch at its last step (the touch-required
programming). Paste back the test output lines and the summary.

### B7. Stage 1: the busy message, and the FIDO2 one

1. The OTP one. Make an OTP vault on the spare (its slot 2 is touch-required after B6):

   ```bash
   export TSWAP_CONFIG_DIR="$W/busy-config"
   "$T" init --yubikey --no-password --no-recovery --folder "$W/vault-busy"   # entropy: 1; touch the spare
   ```

   Terminal 1: `"$T" names`, and don't touch the key. Terminal 2, with the same `T` and
   `TSWAP_CONFIG_DIR`: `"$T" names`. Expect (brief T29) terminal 2 to print `Waiting for another
   tswap to finish with the YubiKey or security key (it may be waiting for a touch or a PIN)...` and
   nothing else. Touch the key for terminal 1: its `names` completes. Terminal 2 then prints `The
   other tswap is done; going on (touch the key again if it flashes).`, the key flashes again; touch
   it, and terminal 2's `names` completes. The busy text this check expected before T29, `YubiKey
   <spare> is busy (another tswap or app is waiting for a touch); try again when it's done.`, is now
   what an app other than tswap holding the key gives (when the key is hidden from the listing; an
   app caught mid-command gives `YubiKey <spare> is busy (another tswap or app is using it); try
   again.`). Record the text you get.
2. The FIDO2 one. A FIDO2-only vault on the spare:

   ```bash
   export TSWAP_CONFIG_DIR="$W/busy-fido2-config"
   "$T" init --fido2 --no-password --no-recovery --folder "$W/vault-busy-fido2"
   ```

   Terminal 1: `"$T" names`, type the PIN, and don't touch the key. Terminal 2 (same settings):
   `"$T" names`. Expect (brief T29) terminal 2 to print the waiting line and no PIN prompt. Once
   terminal 1 is done (PIN, touch), terminal 2 prints the going-on line and asks for its PIN; give
   it and a touch, and its `names` completes. With an app other than tswap holding the key, the
   busy text is still `YubiKey <spare> is busy: another program is using it. Try again when it's
   done.` (record what you get).

### B8. `yubikey setup --replace` with a FIDO2 slot

Reprograms the spare's slot 2. Give B7's OTP vault a FIDO2 slot of the same key, so its ways in
are the spare's OTP slot and its FIDO2 slot:

```bash
export TSWAP_CONFIG_DIR="$W/busy-config"
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --no-password   # a touch to open, then PIN + touch twice
```

1. Refusal: `"$T" yubikey setup --replace --touch --serial <spare>`, type the serial to confirm.
   Expect `Checking that the vault's FIDO2 slot still opens it (the key's FIDO2 PIN and a touch)...`
   and the PIN prompt. Press Enter on an empty PIN (a cancel). Expect `Refusing: apart from YubiKey
   <spare>, only the vault's FIDO2 slot (YubiKey <spare>) can open the vault in <config dir>, and it
   didn't open now: YubiKey <spare>: the FIDO2 PIN or touch was cancelled. Nothing was changed.`
   (`"$T" names` still opens through the OTP slot with a touch.)
2. Proceed: run it again and give the PIN and a touch. Expect setup to go on and program slot 2
   (touch for its check). Since brief T66 (#302): before that, zero to two lines `YubiKey <spare>'s
   programming sequence number did not advance after the configure command (the SDK reports the
   configuration as not taken); trying again in 3 seconds (attempt N of 3); touch the key again if
   it flashes...` may show; record how many. If all three tries are refused, expect `Programming
   failed (the key's answer to the configure command: Warning, state of non-volatile memory is
   unchanged.): YubiKey <spare>'s programming sequence number did not advance after the configure
   command (the SDK reports the configuration as not taken), so tswap treats slot 2 as unchanged.`
   and the rest of that message, and check it as it says: `"$T" names` should still open through
   the OTP slot with a touch and no PIN. When setup succeeds (the usual case), `"$T" names` instead
   shows the OTP slot is dead now (`slots` still lists it), so the unlock falls through to the FIDO2
   slot and asks for the PIN.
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

### B9. `slot add --fido2` with a fresh spare (no PIN yet), on Linux

Exercises `slot add`'s set-PIN path and the re-listing after it (the key is found again by its
listing handle once it has a PIN). Reset the spare once more (B4) so it has no FIDO2 PIN. This is
the second exception to "unplug the daily key": plug in both, and use A1's vault, which the daily
key opens:

```bash
export TSWAP_CONFIG_DIR="$W/linux-config"
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --no-password --serial <spare>
```

Expect no PIN prompt or touch for the spare before the vault opens with the daily key (the daily
key's PIN and touch), then `YubiKey <spare> has no FIDO2 PIN; a FIDO2 slot needs one. Set a FIDO2 PIN on it now?
(yes/no): `. Answer `yes`, set a PIN, and expect `✓ YubiKey <spare> has a FIDO2 PIN now.`, then the
enrolment with two PIN prompts for the spare and `✓ YubiKey <spare> added as a FIDO2 slot`. Then
unplug the daily key and run `"$T" names`: it opens with the spare (its new PIN and a touch).

Paste back: the whole output, and whether anything asked for the spare's PIN before the vault
opened.

### B10. Windows: press Esc in the dialog

With A3's joined Linux vault on Windows (`$env:TSWAP_CONFIG_DIR = "$W\join-linux-config"`), run
`& $T -v names` and press **Esc** in Windows' security key dialog (don't touch the key). Expect
``The key you picked: the FIDO2 PIN or touch was cancelled. If Windows said the key doesn't look familiar, it holds none of this vault's FIDO2 credentials: use a key that has a slot (`tswap slots` lists them), or, after a FIDO2 reset, enrol the key again with `tswap slot add --fido2`.`` (the hint
since brief T31: an unlock's cancel can be the "doesn't look familiar" screen) and a `Windows HRESULT`
line; then run it
again with `& $T -v slot add --fido2 --no-password` from an elevated prompt. `slot add` runs three
**operations**, each a set of Windows screens (choose the key, PIN, touch): 1 opens the vault, 2 makes
the new credential, 3 checks it. Esc in operation 2 gives the same cancel text and `tswap slots`
unchanged (operation 2's cancel has no "doesn't look familiar" hint; operation 1's, an unlock, has
it). `No slot was added and nothing was written. … running this again is safe` belongs to a
cancel in operation **3**, after a credential exists: that needs a key with no slot in the vault for
operation 2 (open with a key that has one, swap to the new key at "Create a passkey", cancel the next
"Sign in"). Checked 2026-11-14: Esc in operation 2 as described; operation 3's cancel was not reached
on Windows (the macOS M5 wrong-PIN run showed the text).

Paste back: both outputs, with their `Windows HRESULT` lines.

## (C) Other brands: the Token2, through libfido2 (brief T19)

Since brief T19 a FIDO2 slot works on a key of any brand: on Linux and macOS through libfido2
(loaded at run time, only if installed), on Windows through Windows' own dialog. These checks use
the Token2 PIN+ Dual Ace R3.4 (AAGUID `eabb46cc-e241-80bf-ae9e-96fa6d2975cf`) with its own FIDO2
PIN set; only C4 uses a YubiKey instead. As everywhere here, no automated test or agent runs any of
them: each makes a credential or asks for a PIN on a real key. Build the branch head (Release,
except C5) on each machine and use the setup above (`$T`, `$W`, a throwaway `TSWAP_CONFIG_DIR`).

### C1. The Token2 on Linux: enrol, unlock, a wrong PIN, the silent probe

With libfido2 installed (Fedora: `libfido2`) and only the Token2 plugged in, logged in at the
machine (not over SSH):

```bash
export TSWAP_CONFIG_DIR="$W/token2-config"
"$T" init --fido2 --no-password --no-recovery --folder "$W/vault-token2"   # PIN + touch, twice
"$T" slots
"$T" create token2-check 16                                                # PIN + touch
"$T" names                                                                 # PIN + touch
```

Expect `Enrolling a FIDO2 credential on Token2 PIN+ Dual (its PIN and a touch, twice)...` (or the
product name the key's USB descriptor gives; record it), `FIDO2 PIN for <that name>: `, then
`Touch your security key when it blinks (it blinks only if the PIN is right).`, and the completion
box with `Backend: FIDO2 keyring (k = 1, 1 slot: this key only)`. `slots` shows the machine row as `the security key this slot was made
with, FIDO2: PIN + touch, no password`. `names` (an unlock that can only use that slot) lists
`token2-check`.

Then `"$T" names` once more with a **wrong** PIN. Expect `<name>: wrong FIDO2 PIN; 7 tries left
before this key's FIDO2 is blocked (...)` (record the number shown), and type the right PIN on the
next run. Watch the key during each unlock before the PIN prompt: the silent probe that finds the
key must not make it blink or wait for a touch; it should blink only after the PIN.

Then the brief's own form, `slot add --fido2`: the Token2 as a **second** slot of A1's vault (opened
by the daily YubiKey). Plug in both keys:

```bash
export TSWAP_CONFIG_DIR="$W/linux-config"
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" slot add --fido2 --no-password
```

Expect `Several security keys are plugged in:` listing `YubiKey <serial>` and the Token2's name; pick
the Token2. The vault opens with the daily key (its PIN and a touch), then the Token2 is enrolled
(its PIN and a touch, twice) and `✓ <the Token2's name> added as a FIDO2 slot — it now opens this
vault alone, with its PIN and a touch.` with the name the PIN prompts used (brief T31; before it said
`the security key this slot was made with`), and the reset warning with the same name. `"$T" slots` shows a second `machine` row, `the security key this slot was made with, FIDO2: PIN
+ touch, no password`. Then **unplug the YubiKey** and run `"$T" names`: an unlock that can only use
the Token2's slot. Make the same two observations as above: once with a wrong PIN (the tries shown;
since brief T31 the message starts with the Token2's `<name>: wrong FIDO2 PIN; ...` text and has no
`The FIDO2 slot of YubiKey <serial>: plug it in.`: the absent key is named only when nothing plugged
in could be tried), then with the right one, and whether the Token2 blinks before its PIN prompt (it must not).

Paste back: the whole output of each command, the name tswap used, the tries shown, and whether the
key blinked before the PIN prompt, for both the `init` vault and the `slot add` slot.

### C2. A slot made on Linux opens on Windows (and macOS)

Copy `$W/vault-token2` from C1 to Windows, join it and open it:

```powershell
$env:TSWAP_CONFIG_DIR = "$W\token2-join"
& $T init --vault-dir "$W\vault-token2"
& $T names                       # Windows' dialog: the Token2's PIN, a touch
```

Expect `names` to list `token2-check`. On macOS, only if you choose to install libfido2 there
(`sudo port install libfido2`, or Homebrew for this check without sudo): the same join and `names`,
with tswap's own PIN prompt.

Paste back: each OS's output.

### C3. A slot made on Windows opens on Linux

On Windows, `& $T init --fido2 --no-password --no-recovery --folder "$W\vault-token2-win"` with the
Token2, then `& $T create token2-win 16`. Copy the vault folder to Linux, `init --vault-dir` it with a
fresh `TSWAP_CONFIG_DIR`, and run `"$T" names` there (PIN, touch). Expect `token2-win` listed.

Paste back: both outputs.

### C4. The salt cross-check without a Token2 (a YubiKey, both backends)

The opt-in hardware test `Libfido2CrossCheckHardwareTests` makes a FIDO2 credential on a YubiKey
through Yubico's SDK, asserts it through the SDK, then through the libfido2 backend (with Yubico
devices included, a test-only flag), and checks both give the same hmac-secret output: the two
backends send the key the same salt, so a slot made by one opens on the other. It asks for the
YubiKey's FIDO2 PIN three times at the terminal (`/dev/tty`, no echo), each followed by a touch, and
leaves one unused non-discoverable credential on the key. On Linux, with only the daily YubiKey
plugged in and libfido2 installed:

```bash
TSWAP_HW_LIBFIDO2_CROSS=1 ./runtests.sh --yubikey
```

Without the variable the test skips; CI never sets it. Expect it to pass (the other `RealKey_*`
tests skip without their own variables).

Paste back: the test's output lines and the summary.

### C5. libfido2 unavailable: the "needs libfido2" text, and YubiKeys still work

Use a **Debug** build of the branch (`dotnet build TswapCli/TswapCli.csproj`, then
`T=TswapCli/bin/Debug/net11.0/tswap`): only Debug builds honour `TSWAP_TEST_LIBFIDO2_ABSENT=1`,
which makes tswap behave as if libfido2 weren't installed. On Linux:

```bash
export TSWAP_TEST_LIBFIDO2_ABSENT=1
# only the Token2 plugged in:
TSWAP_CONFIG_DIR="$W/absent-config" "$T" init --fido2 --no-password --no-recovery --folder "$W/vault-absent"
# C1's vault, the Token2 plugged in:
TSWAP_CONFIG_DIR="$W/token2-config" "$T" names
# only a YubiKey plugged in, A1's vault:
TSWAP_CONFIG_DIR="$W/linux-config" "$T" names
unset TSWAP_TEST_LIBFIDO2_ABSENT
```

Expect, for the first, no PIN prompt, nothing written, and:

```
No FIDO2 security key detected. Please insert one.
Security keys other than YubiKeys need libfido2, which isn't installed here or is too old (see docs/install.md).
```

For the second, no PIN prompt and `The FIDO2 slot of the security key this slot was made with
can't be opened here. Security keys other than YubiKeys need libfido2, ...` instead of "plug it
in". The third opens as in A1 (the YubiKey's PIN and a touch).

Paste back: the three outputs.

### C6. Under sudo on Linux: only a root-owned libfido2

`slot add --fido2` lists the keys before it opens the vault, so for this check the vault opens with
its recovery key and **only the Token2 is plugged in** (a plugged-in YubiKey would be listed through
Yubico's SDK and offered instead). First make a throwaway vault on the daily YubiKey with a recovery
key in a file, then unplug the YubiKey and plug in the Token2:

```bash
export TSWAP_CONFIG_DIR="$W/c6-config"
"$T" init --fido2 --no-password --recovery-key-out "$W/c6-recovery.txt" --folder "$W/vault-c6"   # the daily key
# unplug the YubiKey, plug in the Token2
sudo --preserve-env=TSWAP_CONFIG_DIR "$T" -v slot add --fido2 --no-password --recovery-key-stdin < "$W/c6-recovery.txt"
```

Expect, under `-v`, `libfido2: loaded /usr/lib64/libfido2.so.1.16.0` (or the real path your
`/usr/lib64/libfido2.so.1` points to), then the Token2 enrolled (its PIN and a touch, twice) and
`✓ ... added as a FIDO2 slot`. Then, if sudoers lets the variable through:

```bash
sudo --preserve-env=TSWAP_CONFIG_DIR LD_LIBRARY_PATH=/tmp "$T" -v slot add --fido2 --no-password --recovery-key-stdin < "$W/c6-recovery.txt"
```

Expect `libfido2: RefusedUnderSudo: LD_LIBRARY_PATH is set, so under sudo no libfido2 is loaded`
under `-v`, no PIN prompt, nothing written, and:

```
No FIDO2 security key detected. Please insert one.
Security keys other than YubiKeys need libfido2, and under sudo tswap loads it only from a root-owned install (the library and everything it loads), with no LD_ or DYLD_ variable set; none was found, so those keys are left out. Install your distribution's libfido2 package (Fedora: libfido2; Debian, Ubuntu: libfido2-1). Or add the slot on another machine that has a root-owned libfido2, or on Windows; in a shared vault folder the slot then opens here without sudo.
```

If sudo drops the variable instead (its default `env_reset`), record that: the first result then
repeats (the Token2 already has its slot, so expect `... this key already has a FIDO2 slot in this
vault ...`). Remove `$W/c6-recovery.txt` afterwards (it opens the throwaway vault).

Paste back: both outputs, and whether sudo passed `LD_LIBRARY_PATH` through.

## (D) Optional: a Security Key or Bio (no serial)

If one is to hand: A1 and A3 with it. Expect it listed and named by model (for example
`Security Key NFC by Yubico, FIDO2 slot (PIN + touch)` in guided `init`,
`Security Key NFC by Yubico, FIDO2: PIN + touch, no password` in `slots`), enrolment and unlock as
for the daily key, and `slot add --fido2` with the same key refused as a second slot. On a Bio,
Linux and macOS ask for the PIN, not the fingerprint; record what Windows' dialog offers.

## (E) Brief T31: typeahead and the FIDO2 messages (H1 to H6)

What the unit tests can't show (brief T31, #293, #289, #290, #291, #294): a real console discarding
typeahead, what a 5C and the Token2 report after wrong PINs, the udev timing behind `HidrawFailed`,
and Windows' dialog. Record each run in its table.

### H1. Typeahead is discarded (Linux, macOS)

`sleep 3; "$T" names` on a vault with a vault password; during the sleep type `xx` (no Enter), then
type the right password at the prompt: the vault opens. Then a FIDO2 vault: during the sleep, touch a
YubiKey's OTP slot (a short press, which types a one-time code); at the PIN prompt type the right
PIN: it opens, and `ykman fido info` still shows 8 tries.

| Machine | Date | Result |
|---|---|---|
| | | |

### H2. Typeahead is discarded (Windows PowerShell)

`Start-Sleep 3; & $T names` on a vault with a vault password, `xx` typed during the sleep, then the
right password: it opens.

| Machine | Date | Result |
|---|---|---|
| | | |

### H3. A key tswap couldn't reach (Linux, #289)

Unplug and replug the spare and run `"$T" names` at once: either it works, or it shows
`YubiKey <spare>: tswap couldn't talk to the key (HidrawFailed). If it was just plugged in, wait a
second and run the command again. If that keeps failing: ...`; then run it again a second later.

| Machine | Date | Result |
|---|---|---|
| | | |

### H4. No PIN prompt for a key that can't take one (#290; the spare 5C and the Token2)

Three wrong PINs, then `names` without a re-insert: on the 5C, no PIN prompt and the re-insert text
(record if the key still asks: then it doesn't report powerCycleState); on the Token2 the PIN is
asked as before (libfido2 reports no such state). A blocked 5C (B3): no PIN prompt. Every wrong-PIN
run shows `Touch your security key when it blinks (it blinks only if the PIN is right).`

| Machine | Date | Result |
|---|---|---|
| | | |

### H5. The Token2's name and failure first (Linux, C1's set-up, #291)

A wrong Token2 PIN with the 5C unplugged: the message starts with the Token2's wrong-PIN text and has
no "plug it in". `slot add --fido2` picking the Token2 ends with `✓ <the Token2's name> added as a
FIDO2 slot ...`; `init --fido2` with the Token2 names it in the closing box (`FIDO2 key:`), the reset
warning and the "losing ..." line.

| Machine | Date | Result |
|---|---|---|
| | | |

### H6. Windows' texts (A6, A9, B4, #294)

The unfamiliar key's cancel text with its hint (A6, B4: `... was cancelled. If Windows said the key
doesn't look familiar, ...`); the `init --fido2` header (`... alone: tswap slot add --fido2 (with
sudo, or from an elevated prompt on Windows)`); the guided `init` summary and closing line naming the
model (A9); the touch warning's third line (`` `tswap slot add --yubikey` (from an elevated command
prompt) to enrol the reprogrammed key again, then tswap names``, from `yubikey setup --no-touch`
and an enrolment of that key).

| Machine | Date | Result |
|---|---|---|
| | | |

## Clean up

```bash
rm -rf "$W"        # Linux, macOS
```

```powershell
Remove-Item -Recurse -Force $W     # Windows
```

The daily key keeps a few unused non-discoverable credentials, which take no space on it. The spare
ends with whatever B left on it (a reset, a PIN, slot 2 programmed). The B8 runs leave FIDO2 credentials on the
spare (and on the Token2 after step 3); they are harmless on test keys, and tswap never resets a key (a FIDO2 reset
with `ykman` removes them if wanted).
