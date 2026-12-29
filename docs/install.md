# Installing tswap

This page is for anyone putting tswap on a machine. It covers what you need first, downloading a
release, building from source on each OS, installing with `installscript`, and notes for Windows.
When tswap is installed, set up a vault: [setup.md](setup.md).

To use tswap without installing it (no admin rights), see [portable.md](portable.md).

## Prerequisites

You need one hardware backend:

- **YubiKeys:** see [YubiKey prerequisites](#yubikey-prerequisites) below.
- **Security keys of other brands** (FIDO2 slots only): see
  [libfido2](#libfido2-security-keys-other-than-yubikeys) below.
- **TPM 2.0:** Windows, or Linux with `tpm2-tools` (see
  [hardware-backends.md](design/hardware-backends.md)). On Linux your user also needs access to
  the TPM: see [portable.md](portable.md#linux-tpm).
- **Secure Enclave:** a Mac (Apple Silicon tested).

You need exactly the .NET SDK version that `global.json` names (.NET 11; `rollForward: disable`, since the lock files
pin the SDK's own ILCompiler packages) at build time only. Distribution and Homebrew packages follow the newest
patch, so install the exact one with Microsoft's install script: `./dotnet-install.sh --version <version>` (Windows:
`./dotnet-install.ps1 -Version <version>`), the version being `sdk.version` in `global.json`. Without it, any
`dotnet` command in the repository stops with a message that includes these lines:

```text
A compatible .NET SDK was not found.

Requested SDK version: <version>
global.json file: <clone>/global.json

Install the [<version>] .NET SDK or update [<clone>/global.json] to match an installed SDK.
```

The compiled binary needs no .NET runtime. On x64 (Linux, Windows, Intel Macs) it needs an x86-64-v2 CPU (SSE4.2 and
POPCNT: Intel Nehalem or AMD Bulldozer and later). .NET 11 raised this floor from x86-64-v1; on an
older CPU the binary stops at start with "The current CPU is missing one or more of the following
instruction sets". Arm64 (Linux, Apple Silicon) is unchanged.

On Linux the binary also needs ICU (`libicu`), which .NET uses for text handling. Desktop and server
distributions install it; minimal images (containers, some cloud images) may not, and then tswap stops at
start, before doing anything, with "tswap can't start: it needs ICU" and the package to install (#463):

| Distribution | Command |
|---|---|
| Debian 12 | `sudo apt install libicu72` |
| Ubuntu 24.04 | `sudo apt install libicu74` |
| Fedora, RHEL | `sudo dnf install libicu` |
| Alpine | `apk add icu-libs` |

On Debian and Ubuntu the number follows the release: `apt search ^libicu[0-9]` shows it.

On every OS, tswap refuses to run in .NET's globalisation-invariant mode (#495), because that switches Unicode
normalisation off: `run` and `redact` could then print a secret whose accented letters are spelled another way. Some
container images switch the mode on for .NET programs with `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`; start tswap
without that variable there (`env -u DOTNET_SYSTEM_GLOBALIZATION_INVARIANT tswap …`), and install ICU.

### YubiKey prerequisites

- **No YubiKey tool to install.** tswap talks to the key itself, through Yubico's .NET SDK built into
  the binary, and prepares its slot 2 with `tswap yubikey setup`: see
  [Preparing a YubiKey](setup.md#preparing-a-yubikey).
- **Linux: the YubiKey udev rule.** tswap reaches the key's OTP interface through its hidraw
  device, which a normal user can open only with Yubico's udev rule (often installed by the
  `ykpers` or `yubikey-personalization` package; installing it needs an administrator). Without
  it, tswap says the key's OTP interface can't be reached; there is no smart-card fallback for this
  slot type. tswap loads `libudev.so.1` itself, so no `libudev.so` link is needed.
- **Linux: `libpcsclite` is used if it is installed, and not needed.** Without it, tswap starts as
  usual and finds the key over its OTP interface; only the key's smart-card interface is not
  listed, and tswap uses no smart-card feature.
- **macOS:** for a key's OTP slot, the app that runs tswap (your terminal) needs Input Monitoring,
  in System Settings → Privacy & Security → Input Monitoring: [portable.md](portable.md#yubikeys).
  A [FIDO2 slot](setup.md#fido2-slots) needs no Input Monitoring: the key's FIDO interface isn't a
  keyboard.
- **FIDO2 slots** reach the key through its FIDO interface instead: on Linux, through its hidraw
  device, which current distributions open to the logged-in user with systemd's own rule
  (`60-fido-id.rules`), and Yubico's udev rule covers the device too. On Windows, through Windows'
  own WebAuthn API (no administrator needed, version 4 or later). Not yet checked on a Linux machine without
  Yubico's rule, or on a Mac with a release build.

### libfido2 (security keys other than YubiKeys)

A FIDO2 slot works on a security key of any brand that supports `hmac-secret` and has a FIDO2 PIN
(Token2, Nitrokey 3, SoloKey, Feitian, Titan and others). YubiKeys need nothing more than the above.
For the other brands, Linux and macOS use **libfido2**, which tswap loads at run time only if it is
installed; tswap starts, runs and opens every other kind of slot without it. Windows needs nothing:
Windows' own security key dialog talks to every brand.

- **Fedora:** `libfido2` (usually installed already: `sudo dnf install libfido2`).
- **Debian, Ubuntu:** `sudo apt install libfido2-1`.
- **macOS:** from MacPorts, `sudo port install libfido2`, for everything, the sudo commands included.
  Homebrew's (`brew install libfido2`) works for use without sudo only (unlocking, `run`, `init
  --fido2`, `create`, ...), not for `sudo tswap slot add --fido2` or other sudo commands.
- **Windows:** nothing.

Why not Homebrew under sudo: tswap's safety rests on the split between you and root (agents and
everything else run as you, and may use secrets but never read them). A library you can replace,
loaded into `sudo tswap` while the vault is open, would hand code running as you root and every
secret. So under sudo tswap loads libfido2 only from a folder whose whole tree is root's, the
library and the libraries it loads (libcbor, libcrypto) alike: `/usr/lib64`, `/usr/lib` and the
multiarch folder on Linux, `/opt/local/lib` (MacPorts) on macOS. Homebrew's libfido2 loads its
libcbor and libcrypto from `/opt/homebrew`, which is yours, and a copy of it in `/usr/local/lib`
still does; copying the library into a root-owned folder doesn't help. Without sudo, any libfido2
you have is used (a copy next to the tswap binary first): a process running as you that swapped it
gains nothing it doesn't already have. Details: [security-model.md](security-model.md#libfido2-under-sudo-root-owned-only).

Under sudo with only an unusable libfido2, tswap leaves those keys out and says `Security keys other
than YubiKeys need libfido2, and under sudo tswap loads it only from a root-owned install (the
library and everything it loads), with no LD_ or DYLD_ variable set; ...`, with the root-owned way to
install it, or: add the slot on another machine that has a root-owned libfido2, or on Windows; in a
shared vault folder the slot then opens here without sudo.

**Linux device access.** No extra udev rule is needed on a desktop. systemd's `60-fido-id.rules`
runs `fido_id` on every hidraw device (`SUBSYSTEM=="hidraw", IMPORT{program}="fido_id"`), which marks
FIDO devices of any brand with `ID_SECURITY_TOKEN=1` (and `ID_FIDO_TOKEN=1`; both seen with `udevadm
info` on a YubiKey's FIDO node, Fedora 44); `70-uaccess.rules` has `ENV{ID_SECURITY_TOKEN}=="?*",
TAG+="uaccess"`; and `73-seat-late.rules` (`TAG=="uaccess", ENV{MAJOR}!="", RUN{builtin}+="uaccess"`)
gives the user of the **active local seat** an ACL on the device (seen on Fedora 44:
`user:<name>:rw-` on a YubiKey's FIDO hidraw node). Over SSH, or with no active seat, a normal user
has no access, and tswap says so when it lists the keys:

```
A plugged-in key's FIDO2 interface couldn't be read (OpenFailed:FIDO_ERR_...), so it is left out of the list.
A security key is plugged in, but this user can't open it: Linux gives access to the user logged in at the machine (not over SSH).
```

Right after a key is plugged in, udev may not have given that access yet (or the key may not answer
yet), and a command that uses the key then fails with, for example:

```
YubiKey N: tswap couldn't talk to the key (HidrawFailed). If it was just plugged in, wait a second and run the command again. If that keeps failing: Linux lets only the user logged in at the machine open a security key (not over SSH); see docs/install.md.
```

Wait a second and run the command again. tswap doesn't retry by itself: the PIN may already have
been typed, and it asks for one PIN per key operation, never a retry.

## Download a release

Each [release](https://github.com/stevedcc/TokenSwap/releases) has an archive per platform:

- `tswap-linux-x64.tar.gz`
- `tswap-linux-arm64.tar.gz`
- `tswap-osx-arm64.tar.gz`
- `tswap-win-x64.zip`

and, from v0.3.0, the macOS installer package `tswap-osx-arm64.pkg` ([below](#macos-installer-package)).

Unpack it into a folder of your own and run `tswap` from there, or install it with
[`installscript`](#installing-with-installscript). tswap runs code from that folder, so keep it writable only by you.

**macOS: two files.** The macOS archive holds `tswap` and `libtswapse.dylib` (the Secure Enclave
support). Both need macOS 14 (Sonoma) or later: from the .NET 11 build on, tswap itself targets macOS 14
(before it, macOS 12; #265: before v0.3.0 the library said macOS 26).

- Keep them in the same folder: tswap loads the library from next to itself.
- A symlink to `tswap` (say from `~/bin`) works, since the folder is the real file's.
- tswap runs code from that folder, so keep it writable only by you.

### Check a download

From v0.3.1, every release file has a build provenance attestation: a signed statement, kept by GitHub,
that the file was built by this repository's release workflow, and from which commit and tag.

```bash
gh attestation verify tswap-linux-x64.tar.gz --repo stevedcc/TokenSwap
```

The command works the same for each release file. It needs the GitHub CLI (`gh`, logged in), and it
checks the file's SHA-256, so a changed or substituted file fails. On macOS and (from 0.3.1)
Windows it comes on top of the platform signature: the signature says who published the file, the
attestation says which build made it.

Without `gh`: on Linux, compare `sha256sum <file>` with the SHA-256 digest GitHub shows next to the file on the
release page; on Windows, check the signature with `Get-AuthenticodeSignature` ([Signed binaries
(Windows)](#signed-binaries-windows)). On a Mac, the built-in tools check the platform signature without `gh`:

```bash
pkgutil --check-signature tswap-osx-arm64.pkg
codesign -dv --verbose=2 tswap                   # the binary from the .tar.gz
```

`pkgutil` prints "signed by a developer certificate issued by Apple for distribution",
"Notarization: trusted by the Apple notary service",
and a chain that starts with `Developer ID Installer: …`; `codesign` prints `Authority=Developer ID Application: …`
and the `TeamIdentifier`.

### macOS installer package

From v0.3.0 each release also has `tswap-osx-arm64.pkg`, a signed, notarised and stapled installer. It
installs `tswap` and `libtswapse.dylib` into `/usr/local/bin` for every user of the Mac (owned by root,
mode 0755) and runs no scripts. It works offline: the notarisation ticket is stapled to it. Files an
installer writes carry no quarantine mark, so nothing has to be cleared.

After installing, the per-user parts (the agent skill, the Claude Code symlink, shell completions):

```bash
tswap installscript > installTswap.sh
# Review installTswap.sh, then:
bash installTswap.sh
```

Run from the installed copy, `installscript` writes only those per-user steps: no binary step and no
`sudo`. If `/usr/local/bin/libtswapse.dylib` is missing, unreadable or isn't the one that copy was built
with, it says so on stderr: install the package again, or run `installscript` from the unpacked release
folder instead.

**Upgrading:** open the new package; a running `tswap agent` keeps running and the new `tswap` uses it
(checked on a Mac on 2026-11-08, installing the package over itself with the agent running). Between two
releases the agent's protocol may change: if the new `tswap` can't reach the agent, or the release notes say
so, run `tswap agent stop` and start it again. Restart a broker (however you started it, see
[BROKER.md](BROKER.md)) after an upgrade, so it runs the new release.

#### Uninstall

```bash
sudo rm /usr/local/bin/tswap /usr/local/bin/libtswapse.dylib
sudo pkgutil --forget dev.crawford.tswap.pkg
```

Neither installing nor uninstalling touches your vault. The per-user files `installscript` wrote are
yours to remove: `~/.agents/skills/tswap`, the `~/.claude/skills/tswap` symlink, and the completion files
it listed when it ran.

### Signed binaries (macOS)

From v0.3.0 the macOS release is signed with a Developer ID (hardened runtime, secure timestamp) and
notarised by Apple, the archive's two files and the package alike. Run `tswap` from Terminal: a
double-click in Finder on a downloaded command-line tool is refused however it is signed. The first run
of a browser download needs a network connection, since Gatekeeper fetches the notarisation ticket
(the package has it stapled and works offline).

Keep `tswap` and `libtswapse.dylib` from the same release. With the hardened runtime, library
validation lets tswap load only a library signed with the same Team ID (or Apple's own): a v0.2.x copy, a
build of your own or anyone else's dylib is refused, and tswap says so. It checks the signer, not the
release: a `libtswapse.dylib` from another signed v0.3+ release still loads, so keep both files from one
archive. A build of your own (`dotnet publish`) stays ad-hoc signed, without the hardened runtime and so
without library validation, as before.

### Signed binaries (Windows)

From v0.3.1 the Windows `tswap.exe` is Authenticode-signed by "Open Source Developer Steven Crawford" (a
certificate from Certum Code Signing 2021 CA), with a Certum timestamp, which Smart App Control accepts. To
check a download, in PowerShell:

```powershell
Get-AuthenticodeSignature .\tswap.exe
```

`Status` is `Valid` and the signer certificate is "Open Source Developer Steven Crawford"; or open the
file's Properties → Digital Signatures in Explorer. v0.3.1 is the first signed release (its pre-release
v0.3.1-rc.2 was signed too); v0.3.0 and v0.3.1-rc.1 are not signed. How a release is signed: [windows-signing.md](windows-signing.md).

<a id="unsigned-binaries"></a>

#### Older releases (unsigned)

v0.2.x and earlier are not signed. macOS refuses a browser download ("Apple cannot verify…"). Clear
the quarantine mark on the unpacked folder, as yourself (no admin needed):

```bash
xattr -dr com.apple.quarantine <folder>
```

`curl -LO <archive URL>` downloads carry no quarantine mark. The Windows binaries before v0.3.1-rc.2 are not signed either.

## Building from source

The compiled binary is a native executable with ~20ms startup. No .NET runtime is needed at run
time. You need exactly the .NET SDK version that `global.json` names (.NET 11) to build it
([Prerequisites](#prerequisites)), and a git clone with its submodule (GitHub's source archives leave it out):

```bash
git clone --recurse-submodules https://github.com/stevedcc/TokenSwap.git
# in a clone you already have: git submodule update --init
```

### Linux (x64)

```bash
dotnet publish TswapCli/TswapCli.csproj -c Release -r linux-x64
cp TswapCli/bin/Release/net11.0/linux-x64/publish/tswap ~/.local/bin/
sudo cp ~/.local/bin/tswap /usr/local/bin/   # for privileged commands
```

### macOS (Apple Silicon)

```bash
dotnet publish TswapCli/TswapCli.csproj -c Release -r osx-arm64
# tswap and its Secure Enclave library (libtswapse.dylib) go in the same folder
sudo cp TswapCli/bin/Release/net11.0/osx-arm64/publish/{tswap,libtswapse.dylib} /usr/local/bin/
```

### macOS (Intel)

Intel Mac prebuilt binaries are not included in releases: GitHub's Intel macOS runners have been
retired and NativeAOT cannot cross-compile. Build locally:

```bash
dotnet publish TswapCli/TswapCli.csproj -c Release -r osx-x64
sudo cp TswapCli/bin/Release/net11.0/osx-x64/publish/{tswap,libtswapse.dylib} /usr/local/bin/
```

osx-x64 is not a shipped runtime, so this restore adds a `net11.0/osx-x64` section to `TswapCli/packages.lock.json`:
discard that change (`git checkout -- '*packages.lock.json'`) and never commit it (AGENTS.md, "Building and Running").

### Windows (x64)

In a command prompt (`cmd`):

```bat
dotnet publish TswapCli/TswapCli.csproj -c Release -r win-x64
REM Copy tswap.exe to a directory on your PATH, e.g.:
copy TswapCli\bin\Release\net11.0\win-x64\publish\tswap.exe %USERPROFILE%\AppData\Local\Microsoft\WindowsApps\
```

## Installing with installscript

`installscript` writes a ready-to-run install script for your current platform. Run it from the
unpacked folder (as `./tswap`, or `.\tswap` in PowerShell), or as `tswap` once it is on your PATH. Review the
script before you run it.

**Linux / macOS**

```bash
./tswap installscript > installTswap.sh
# Review installTswap.sh, then:
bash installTswap.sh
```

`sh installTswap.sh` works too: where `sh` isn't bash (Debian, Ubuntu, Alpine), the script runs itself again with
bash, and without bash it says so. Logged in as root on a machine without `sudo` (Proxmox VE, minimal Debian), the
system steps run directly and the script says "Installing as root". The per-user parts (`~/.local/bin`, the skill,
the completions) go wherever `$HOME` points, and run as root the script names that folder in its "Installing as root"
line: root's home on a root login and under plain `su`, but a caller's home under `sudo -E`, `env_keep`, `su -m` or
`su -p`, where they would be written root-owned: run the script as yourself instead. Where `sh` isn't bash (Debian,
Ubuntu, Alpine), `sh < installTswap.sh`, `cat installTswap.sh | sh` and `curl … | sh` are refused: save the script to a
file and run that.

**Windows.** Write and run the script in the same shell, as below (the script is ASCII, so either shell can read
the file the other wrote; the advice keeps each shell's two commands together). The script is plain ASCII and holds no
path: it installs the `tswap.exe` in its own folder, or else the first `tswap.exe` on your `PATH` (it prints which), so
write it in the unpacked folder as below. Run from the installed copy, it does only the per-user steps. On `PATH` it
takes the first `tswap.exe` it finds, which may be a package manager's shim (scoop, Chocolatey): run it from the
unpacked folder instead.

In Windows PowerShell (5.1, on every Windows):

```powershell
.\tswap installscript > installTswap.ps1
# Review installTswap.ps1, then:
powershell -ExecutionPolicy Bypass -File .\installTswap.ps1
```

In PowerShell 7:

```powershell
.\tswap installscript > installTswap.ps1
# Review installTswap.ps1, then:
pwsh -ExecutionPolicy Bypass -File .\installTswap.ps1
```

The script needs Windows PowerShell 5.1 or later. On Windows, the default execution policy of both shells refuses
to run any script file; `-ExecutionPolicy Bypass` lifts that for this one run and changes no setting.

## Windows notes

- **PowerShell and `{{tokens}}`.** In PowerShell (Windows PowerShell 5.1 and PowerShell 7) quote every
  argument that holds a token: `tswap run psql -h db -U app '--password={{db-pw}}'`, `-f '{{@values.yaml}}'`.
  Unquoted, PowerShell reads `{...}` as a script block: Windows PowerShell 5.1 and PowerShell 7 pass it on as
  `-encodedCommand <Base64>` (and an unquoted `{{@file}}` doesn't parse at all); `run` then finds no token and
  shows the quoted form. cmd needs no quotes.
- **Batch files.** `tswap run` refuses to pass a secret whose value holds `"` `&` `|` `<` `>` `^` `%` `!` `(` `)` or a
  line break to a `.cmd` or `.bat` file, because cmd.exe parses a batch file's arguments again. Use a PowerShell
  script with `-File`, or `--env` and delayed expansion: [Passing secrets to scripts](scripts.md#cmd-and-batch-files).
- **Privileged commands** (`add`, `get`, `list`, `delete`, `export`, `import`, and the others that
  need sudo, listed in [commands.md](commands.md#which-commands-need-sudo)) run from an **elevated
  command prompt** (right-click → "Run as administrator") instead of `sudo`.
- **Process substitution** (`<(…)`) is a bash feature and is not available in cmd or PowerShell,
  and `apply` needs an elevated prompt. For a file with `# tswap:` markers use
  `tswap run helm upgrade --install app ./chart -f {{@values.yaml}}` (in PowerShell
  `-f '{{@values.yaml}}'`), which works in cmd and PowerShell: see the [Helm deployment patterns](examples.md#helm-deployment-patterns).
- **Console output is UTF-8.** While tswap runs in a console window it sets the window's output code page
  to UTF-8 (65001), so its symbols and box lines show, and puts the old code page back when it exits;
  after a Ctrl+C or a killed tswap the window can stay at UTF-8 (`chcp` shows and sets it). A
  long-running `tswap agent serve` in a console window keeps it at UTF-8 until it exits. When stdout or
  stderr is redirected to a file or pipe, nothing changes: tswap and the programs `tswap run` starts
  write in the window's code page, as before. Except `get` and `apply`: they write UTF-8 to a redirected stdout (see
  the Commands section of `commands.md`). A program `tswap run` starts inherits the UTF-8 code
  page. If a symbol shows as an empty box in the classic console window, its font lacks it; Windows
  Terminal shows it.
- **`tswap run` in a console window.** The command runs in a pseudo console (ConPTY). tswap lets the
  window interpret its escape sequences while the command runs and drops the title changes, so the
  window keeps its title. The pseudo console clears the window before the command's output, as in
  Windows Terminal. After a Ctrl+C or a killed tswap the window may keep interpreting escape
  sequences; that is harmless.
- **A Windows machine as an SSH host.** OpenSSH for Windows runs each `ssh -t` session in its own
  pseudo console, which sets the title of the terminal window you connect from (for example to
  `C:\WINDOWS\system32\conhost.exe`) and leaves it after the session, as after `slot enrol --via
  <windows-host>`'s approve and merge steps. That is OpenSSH's behaviour, not tswap's; the title comes
  back the next time your shell or terminal sets one.
