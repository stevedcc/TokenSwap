# tswap broker: threat model

This page is for readers who want to know what `tswap broker` protects against and where it
doesn't. It covers redaction, timing, the identity check and its limits, SELinux, the vault user,
the TPM's lockout counter and memory. It also covers the password broker's control socket, the ssh
agent and command templates. How to set the broker up is in [the broker guide](BROKER.md).

"The router" below is the host the broker was tested on: Fedora CoreOS with an Intel PTT TPM (see
[Platforms](BROKER.md#platforms)).

## Redaction is best-effort

Every response body passes through a streaming redactor and every response header is checked
before it reaches the container. **That is best-effort:** a hostile upstream can obfuscate a
value past any window (reverse it, split it over two responses, encode it some other way).

**The guarantee** is narrower and holds regardless:

- the broker never emits a *known form* of the value (the list below);
- it only ever sends the value to that route's upstream, over TLS (a route's upstream must be an
  `https://` URL; any other is refused when the config loads), inside the route's path and method
  envelope.

**The forms redacted**, each replaced by `[REDACTED]` (matches are leftmost, longest form
first):

- the raw value;
- base64 with padding, without padding, and base64url (with and without padding);
- the value's base64 at the two other byte alignments (as found inside a longer base64 stream),
  when that core is 8 characters or more;
- for `basic` routes: the exact `base64(user:secret)` the broker sent, its other base64 forms,
  and `user:secret` itself;
- hex, upper and lower case;
- percent-encoded: upper- and lower-case hex escapes, and form encoding (`+` for space);
- JSON-escaped: the default .NET escaping, relaxed escaping and minimal escaping, each also with
  `/` written as `\/`;
- since 0.4.1, any JSON or YAML double-quoted escaping of it (`\u0041`, `\x41`, `\U00000041`, surrogate pairs, `\n`, a
  backslash at a line's end), and `\'` and `\u{41}` of programming languages' own strings, in any mix with plain
  characters, decoded once; a value escaped twice (a JSON string inside a JSON string) or written with YAML's line
  folding or doubled single quotes passes;
- the shapes common tools print the value alone in: its base64 wrapped at 76 columns (GNU
  `base64`; LF and CRLF) and at 64 (`openssl base64`), hex with a space between bytes (`od -An
  -tx1`, `xxd -g1`, within one line, upper and lower case) and plain hex wrapped at 60 (`xxd -p`).
- since 0.3.3, each line break in any of these (`\r\n`, `\n` or a lone `\r`) matches any line break
  in the output, in any mix.

**The encoded forms (percent, JSON) are built from the value as UTF-8 text.** A secret that isn't
valid UTF-8 is redacted in its raw, hex and base64 forms; a byte-accurate percent or JSON escape
of it, or a YAML one, may pass.

**Not covered** (a fixed list of byte forms can't express them): the value inside a *longer*
wrapped base64 or hex stream (the line breaks fall at unknown places), and dumps that split it over
lines with offsets and an ASCII column between (`xxd`, `hexdump -C`, `od` with its default 16 bytes
a line). Anything else that re-encodes the value (compression, encryption, reversal) is out of reach
too; that is what "best-effort" means.

**Only the served secret.** The redactor holds the forms of the value the broker serves on that request (the secret's
current value) and nothing else: unlike `tswap run`, which masks every fingerprinted value in the vault, it masks no
other secret, no previous value and no value a merge set aside (0.3.3; the broker never serves one: it serves names,
not `{{name:previous}}` or `{{name:discarded}}` tokens). An upstream or a template's tool that prints such a value
prints it as it is.

The redactor holds back a sliding window of (longest form − 1) bytes between chunks and flushes
it at the end; it never buffers a body. That window is roughly 100 to 200 bytes (the spaced-hex
form of a long value is the longest; each form's spelling with every line break as `\r\n` is listed
as a form), so a stream of small
pieces (server-sent events from a model API, a progress feed) reaches the client up to that many
bytes late: each piece arrives once more data follows it, or at the end. Where the output holds backslash escapes near
its end, more is held back: as many characters as the value has in its longest Unicode spelling (a line break counting
as two), up to ten bytes each, and up to 4 KiB more for YAML's escaped line breaks and their indentation. How much
depends on the output and that length only, never on whether the output matches the value so far, so a delay confirms no
part of a guess. An escaped line break that runs on further than that can't be redacted, so the output stops there,
whatever it holds: the connection is cut (`reason=unredactable`), and a template's output is reported as truncated
(the log gives the same reason). Where it stops shows the length in the value's longest Unicode spelling, as the delay
does, and nothing else about it. No JSON or YAML emitter writes one. Response headers are
never held back. A response with any `Content-Encoding` other than
`identity` can't be redacted, so it fails closed: `502`, the body is not forwarded, and it is
logged (the broker asks every upstream for `Accept-Encoding: identity`).

## Redaction confirms whole guesses

Redaction is also an oracle. A caller whose input comes back in a response (a template that
echoes an argument, an upstream that reflects the request) can send a guess and see whether it
comes back as `[REDACTED]`.

- **What it learns:** whether one complete guess equals the secret (or one of its redacted forms).
  **What it can't learn:** anything from a partial match. Half a secret, or a guess that is right
  but for one byte, comes back unchanged, exactly like a wrong guess, so there is no
  byte-at-a-time search.
- **The rate:** every request unlocks afresh, and unlocks are limited to **20 a minute per socket
  and 30 a minute in total** (see "The TPM's dictionary-attack counter"). How many guesses one
  request carries depends on how much of the caller's input comes back: every occurrence of a
  redacted form is replaced, so a reflected input that holds many candidates tests them all at
  once. A template that reads several secrets allows guesses at each in a call.
- **What that means:** a value generated by `tswap create` never falls this way; the space is far
  too large. A short password or a PIN someone chose can: at one guess per request a 4-digit PIN
  falls in hours and a short password in days to months, and an input that carries many guesses
  at once is faster.
- **The warning:** when `serve` reads a secret shorter than 16 bytes for a route or a template, it
  names it once per secret per `serve` process in its own log (`broker.log` and the journal), for
  example

  ```
  ... tswap-broker event secret 'registry-pin' is shorter than 16 bytes: a caller whose input comes back in a response can test guesses against it (a match is redacted); see BROKER.md \"Redaction confirms whole guesses\"
  ```

  It never logs the length or the value, and nothing reaches the caller: the request is answered
  exactly as before. A short secret works; the broker only says so. ssh-agent keys load
  through their own source and are not checked.
- **Text-shaped secrets** give the cleanest oracle, since all their encoded forms are redacted;
  see the UTF-8 note under "Redaction is best-effort" for a secret that isn't text.
- **Advice:** use generated values (`tswap create`) for broker routes and templates. A short value
  someone else chose (a vendor's PIN, a legacy password) still works; know that a caller who can
  make it echo back can guess at it.

**`HEAD` keeps the upstream's `Content-Length`.** Every other response is re-chunked without it,
but a `HEAD` answer has no body to redact, so the length header passes as the upstream sent it.
If the upstream echoes a secret into the body it would have sent, that length reveals the
secret's length.

## Timing

- Every refusal (route, method, path, rate, lockout, and a locked password broker) is byte-identical
  for its status and is answered before any unlock.
- An allowed request takes an unlock longer (about 2 s on a TPM). That tells a caller only what its
  own allow-list already says: this route or template is allowed here.
- There is no minimum-duration decryption: no caller supplies ciphertext, and AES-GCM leaks nothing
  about the key on a failed tag.

## What a compromised container can and can't do

**It can**, while it runs:

- use its own socket's routes, within each route's path regex and methods;
- for example, push to any repository the route's path regex allows, or spend the model API key
  the route carries.

**It can't:**

- read a credential (the value never enters the container; known forms are redacted on the way
  back);
- use another socket's routes, or a route its socket doesn't list (the same `404` as a route that
  doesn't exist);
- use another container's socket (only its own is bind-mounted, the peer uid must be on that
  socket's list, and on a socket bound to a container the connecting process must be in that
  container's cgroup);
- push or fetch where the path regex excludes, or step outside the upstream's base path with
  `..`, `%2e%2e`, `%2f`, `..;`, `//host` or double encoding (each a uniform `404`: every refusal
  of a route, socket, method or path gets the same bytes, headers included, except the `Date`
  header, which says when it was sent);
- send the credential anywhere but the route's upstream (the broker builds the outbound URL
  itself and asserts the scheme, host, port and base path before sending; redirects are passed
  back, never followed, and a client that follows one elsewhere carries no credential).

## Limits of the identity check

Since v0.2.0 every socket names the container it serves (`container` in `broker.json`, set with
`sudo tswap broker socket bind`, see [step 7 of the setup](BROKER.md#7-bind-the-socket-to-its-container)) or says explicitly that it is `uid_only`. A
connection to a bound socket is admitted only when **both** checks pass:

- the peer uid the kernel reports (`SO_PEERCRED` on Linux, `getpeereid` on macOS) is on the socket's
  `uids` list, as before; and
- the peer's cgroup, read from the kernel through a pidfd (`SO_PEERPIDFD`, then
  `/proc/<pid>/cgroup` through a directory fd pinned by that pidfd, then a check that the pidfd is
  still alive), is the bound unit's cgroup or lies under it. With `selinux_label` set, the label
  `SO_PEERSEC` reports must also be exactly that label.

Every other outcome refuses: no pidfd, a hidden or unreadable `/proc` entry, a peer that exited
during the check, a cgroup path that can't be parsed, a mismatch. The connection is closed before
anything is parsed, unanswered, and logged as `refused-connection` with the reason
(`no-pidfd`, `proc-hidden`, `identity-unreadable`, `peer-exited`, `cgroup-mismatch`,
`label-mismatch`) and the observed `cgroup="..."` and `label="..."` (quoted, escaped, at most 256
characters), for example
`refused-connection socket=lane1 uid=100999 pid=4242 reason=cgroup-mismatch cgroup="/user.slice/.../other.service"`. The
facts read at accept are kept for the connection: every request and every ssh-agent message is
checked again against the current `broker.json`, so a reload that rebinds a socket refuses the next
request or message of a connection that was already open.

**What the binding closes:** another container of the same host user (rootless Podman gives all
containers of one user the same subuid range, so the uid alone can't tell them apart; the socket
file mounted into the wrong container, a shared volume or a copied socket no longer helps), another
user's container, and host processes that happen to have a listed uid.

**What it doesn't close** (one line each):

- **An admitted container can relay for others.** Credentials and identity are fixed at `connect()`;
  an allowed process can pass the connected fd on or proxy bytes.
- **Everything inside the admitted container is that container:** `podman exec`, sidecars, and every
  process in its network namespace that reaches `forward`'s loopback port.
- **The binding separates containers from each other, not from their owner.** The uid is
  unforgeable, but the cgroup is writable by whoever systemd delegated it to: the host user who runs
  the containers can move any of their processes (even one thread, through `cgroup.threads`) into
  the bound cgroup, or start a replacement with the same unit name.
- **Binding a pod's unit admits every container in the pod.**
- **An MCS label is corroboration, not identity:** any container of the same host user can ask Podman
  for another container's level, and the level changes on every start unless the unit pins it
  (`SecurityLabelLevel=` in Quadlet).
- **Root and the vault user are above the model** (see "The vault user is root-equivalent for its
  secrets").
- **Out of scope:** containers run with `--privileged`, `--userns=host`, `--userns=keep-id`, or
  `--cgroupns=host` with a writable cgroupfs.
- **Platforms:** macOS and Linux kernels without `SO_PEERPIDFD` (before 6.5) can't bind a socket;
  there every socket is `uid_only`, and the bind-mount is the only boundary between containers of
  one user, as in v0.1. (On Windows `tswap broker` doesn't run: see
  [Platforms](BROKER.md#platforms).)
- **`hidepid`:** a `/proc` mounted with `hidepid=1` or `2` hides the containers' processes from the
  broker, and every bound socket refuses (`proc-hidden`, with a one-time hint in the log). Mount
  `/proc` with `gid=<group>` and add the vault user to that group.
- **`serve` must run in the host's root cgroup namespace** (a systemd user unit does). In a nested
  one, peers outside its root show `..` in their path and are refused.

What stays from v0.1, for every socket:

- **Any process in the container's network namespace can use the forwarded port.** `forward`
  listens on a literal `127.0.0.1` or `::1` only (never `0.0.0.0`, a host name or a LAN
  address), but inside the container every process can connect to it.
- The socket files are `0666` (a rootless container's uid is not the vault user's), so any
  process on the host that can reach the path could connect. **The peer checks are the real
  gate:** a uid not on the socket's list, or (for a bound socket) a process outside its container,
  is closed before anything is parsed, unanswered, and logged. `socket_dir` must be owned by the
  vault user, not group- or world-writable, and not a symlink, and every folder above its real path
  must be root's (or the vault user's) and not group- or world-writable; `serve` refuses to start
  otherwise.
- **A `uid_only` socket** (chosen on purpose, `"uid_only": true`) behaves as every socket did in
  v0.1: the bind-mount is the boundary between containers of the same host user. A `uids` entry
  that includes 0 is accepted with a warning in the log (every root process and rootful container
  on the host has uid 0).

## SELinux

With the `tswap-broker` module (`contrib/selinux/tswap-broker.cil`), the broker runs in its own
domain, `tswap_broker_t`, and **containers may connect to the broker's sockets and to nothing
else of the vault user's**: the module's only rule for containers is `container_t` →
`tswap_broker_t` `unix_stream_socket connectto`. Only a dedicated copy of the binary
(`/usr/local/libexec/tswap-broker`) is labelled to enter it; the `tswap` everyone runs stays
`unconfined_t`.

**Since v0.2.0 the module also lets the broker look at container processes**, which a socket bound
to a container needs:

- `tswap_broker_t` → `container_t` `dir { open read search getattr }` and `file { open read
  getattr }`, for reading `/proc/<pid>/status` and `cgroup`. These grant containers nothing.
  Without them every container on a bound socket is refused.
- The liveness check polls the peer's pidfd, which needs no permission; a poll error refuses the
  peer.
- **Upgrade the module and the binary together:** a tswap older than v0.2.0 checks liveness with
  signal 0, which this module no longer allows and which never worked for a client of another uid,
  so it refuses every container client as `peer-exited`.
- Whether an MCS constraint also applies (the broker runs at `s0`, containers at `s0:cX,cY`) is
  checked on the real host; `container_t` is MCS-constrained as a subject, the broker is not, so
  none is expected.

The module does **not** try to confine the broker much. `tswap_broker_t` gets a deliberate
subset of `unconfined_service_t`'s attributes, the ones `serve` needs (in Fedora's policy,
`unconfined_domain_type` alone is not enough: the router test denied `/proc/meminfo`, `getattr` on
cgroup2 and search on the vault user's home):

| Included | Why |
|---|---|
| `domain`, `unconfined_domain_type` | a process type; the base unconfined rules |
| `files_unconfined_type` | the vault user's home and vault folder, `broker.json`, `broker.log`, the socket folder, the runtime's files |
| `filesystem_unconfined_type` | cgroup2 `getattr` (the .NET runtime reads its limits), proc, tmpfs |
| `devices_unconfined_type` | the TPM (`/dev/tpmrm0`), `/dev/urandom` |
| `corenet_unconfined_type`, `corenet_unlabeled_type` | outbound HTTPS and DNS; unlabelled packets |
| `kern_unconfined` | `/proc` and `/sys` (meminfo, self) |
| `userdom_filetrans_type`, `named_filetrans_domain` | files it creates get the usual labels |
| `mcssetcats` | any MCS category, like the vault user's own processes |
| `process_uncond_exempt` | the process constraints unconfined processes are exempt from |

**Excluded on purpose** (the rest of `unconfined_service_t`'s attributes):

| Excluded | Why the broker never needs it |
|---|---|
| `can_load_policy`, `can_setenforce`, `can_setbool`, `can_setsecparam`, `selinux_unconfined_type` | administering SELinux itself |
| `can_relabelto_binary_policy`, `can_change_object_identity` | relabelling policy files, changing files' SELinux users |
| `can_load_kernmodule` | loading kernel modules |
| `can_read_shadow_passwords`, `can_write_shadow_passwords`, `can_relabelto_shadow_passwords` | the password database |
| `storage_unconfined_type` | raw disks |
| `rpm_transition_domain` | running the package manager's domains |
| `x_domain`, `xserver_unconfined_type`, `dbusd_unconfined`, `sepgsql_unconfined_type` | X, D-Bus and PostgreSQL policy it has nothing to do with |
| `mmap_low_domain_type`, `set_curr_context`, `ubacproc` | mapping low memory, changing its own context, user-based access control exemptions |

The setup steps (installing the module, the labelled copy, the socket folder's label) are in
[SELinux in the broker guide](BROKER.md#selinux).

## The vault user is root-equivalent for its secrets

The vault user can unlock the vault (it is in group `tss` for the TPM) and can edit
`broker.json`. The `sudo` gate on the commands that change `broker.json` (`broker route`,
`socket` and `template` add and remove, `socket bind`; see
[commands.md](commands.md#which-commands-need-sudo)) protects against the containers (other uids),
**not** against the vault user. So the vault user must run nothing but
`tswap broker serve`: no agents, no shells for other work, no other services.

`serve` refuses to run as root, and makes itself non-dumpable at start
(`prctl(PR_SET_DUMPABLE, 0)` on Linux): no same-uid `ptrace`, and no core dumps holding secrets.
A broker whose slot has the vault password is the exception while it is locked and holds nothing
(see [Memory and dumpability of a password broker](#memory-and-dumpability-of-a-password-broker)).

## The load-bearing assumption: no container runs with the vault user's uid

Everything on this page, and the [template sandbox](BROKER.md#what-the-sandbox-gives), assumes that **no container runs with the vault
user's uid**:

- Containers run as another user (here `lane`), so files a container writes into a shared folder
  are owned by that user's uids. The template bind rule (owned by the vault user or root) refuses
  them, so a template never reads or runs in a folder a container can write.
- Under rootless Podman a container's root *is* its invoking user. A container started by the vault
  user would therefore have the vault user's uid: it could read `broker.json`, the vault folder and
  (in group `tss`) the TPM directly, and it would pass both the bind rule and the uid check.
- With `--userns=keep-id`, run by the vault user, every vault-owned folder would be writable from
  the container.

So never start containers as the vault user. The socket layer enforces the part it can see: **a
peer whose uid is the broker's own is closed before anything is parsed, unanswered, and logged
(`reason=own-uid`), even when that uid is on the socket's list.**

## The TPM's dictionary-attack counter

Every request unlocks the vault afresh. On the router's TPM that does not move the TPM's lockout
counter: the TPM's dictionary-attack protection counts only **failed authorisations**
(TCG, *TPM 2.0 Library, Part 1: Architecture*, "Dictionary Attack Protection"), and the
router's sealed key has no authValue (it unseals unattended), so an unseal can't fail an
authorisation. **A slot with a vault password (v0.2.0) has an authValue:** there a wrong
`broker unlock` password counts towards the TPM lockout; the requests of an unlocked broker use the
proven password, so they don't.

**A hung unlock** (a wedged TPM or `tpm2-tools` call) is abandoned after 30 s: that request gets
`503` and a log line (`reason=unlock-timeout`), and the next unlock may start. After 3 such
timeouts in a row `serve` exits non-zero, and the unit's `Restart=on-failure` makes systemd
start it again. A client that gives up while queued for the unlock is logged too
(`status=499 reason=client-closed`).

The broker limits unlocks anyway: after 3 failed unlocks in a row a socket is refused for
5 minutes (only failures count there), no socket makes more than 20 unlock attempts a minute, and
no more than 30 unlock attempts a minute are made in total, successful or not, so no client keeps
the TPM busy (refusals never count). Beyond either rate a request gets the uniform `503`; the log
says which (`reason=socket-unlock-rate` or `reason=unlock-rate`).

**The per-socket budget** means one socket alone can unlock 20 times a minute, not 30 (since
v0.1.0): a route
or template call beyond that gets `503`, and an ssh client sees `SSH_AGENT_FAILURE`. It bounds one
socket's share; it doesn't promise fairness: two sockets together can still use up the global 30.

**The busy bound:** unlocks are serialised and the TPM takes about 2 s each, so one hostile
socket can hold 4 of the 8 request slots and keep the TPM busy for its share of the time. The
other sockets still get the remaining slots; a request waits at most 30 s for one (a queue of
16), then gets `503`. (This 30 s is the wait for a request slot, not the 30 s after which a hung
unlock is abandoned.)

## Memory

As little is unlocked, for as short a time, as the request needs. Per request, in this order:

- the vault key (K_v) is unsealed;
- the names key derived from it gives the route's record file name, `records/HMAC(K_names, name)`,
  and is zeroed at once;
- **only that one record** (and its sync-conflict copies, folded by the merge rules) is
  decrypted; no other record is read. A record that can't be read or authenticated fails closed
  (the uniform `502`);
- the record key is zeroed inside the decoder, K_v right after the record is read, the record's
  other bytes (a previous value) at once;
- the secret's bytes are zeroed once the outbound headers are written, and the redaction forms
  when the response ends.

**.NET strings can't be zeroed:** the header value built from the secret (`Bearer …`,
`Basic …`) and the text the redactor builds its encoded forms from (base64, hex, percent, JSON)
are strings and stay in memory until the garbage collector reuses them. Only root and the vault user can reach them, and both can read the vault
anyway. (The byte buffers around them, such as a basic route's `user:secret` bytes, are zeroed.)

This needs a **record-store vault** (one file per secret). `serve` refuses a classic single-file
vault, since that would be decrypted whole for every request; convert it as in
[step 1 of the setup](BROKER.md#1-the-vault-user).

## A broker with a vault password

How it starts locked and how to unlock it: [A broker with a vault password](BROKER.md#a-broker-with-a-vault-password)
in the guide. The vault password itself, and the agent's own socket checks:
[vault-password-and-agent.md](vault-password-and-agent.md).

### The control socket and its trust model

`broker unlock|lock|status` reach `serve` through its own control socket. Run them as the vault
user, without sudo: the server refuses root (below). The socket is
`<run folder>/broker-<first 16 hex of the vault id>/control.sock`; the run folder is the agent's:
`/run/user/<uid>/tswap` on Linux when `/run/user/<uid>` exists and belongs to the vault user (with
`loginctl enable-linger` it does), else `~/.cache/tswap/run`; `~/Library/Caches/tswap/run` on macOS.
`serve` creates the folders 0700 and refuses a folder that is a symlink, isn't the vault user's, isn't
0700, or has a parent writable by others. It holds `control.lock` for its lifetime and replaces a
stale socket only under that lock, so a second `serve` gets the usual "already running" refusal. The
container sockets are not used for this: they refuse the broker's own uid by design.

- **The server** accepts the vault user's uid only (**root is refused**, unlike the agent), plus, on
  Linux, the peer must be in the broker's own user namespace, and with SELinux its label must not be
  `container_t`, `spc_t` or `container_runtime_t`. Refusals close the connection, touch no hardware
  and are logged (`peer in another user namespace`, `peer label <type>`); `broker status` counts them.
  Without `/proc` the checks can't run, nothing may connect, and `serve` says so once.
- **The `broker unlock` client** checks the server in turn before it sends the password: the vault
  user's uid and, on Linux, the server's SELinux label and user namespace. A locked broker is dumpable
  (below), so its namespace link is readable; an **unreadable** link means it is already unlocked (a
  non-dumpable process) or isn't the real broker, and nothing is sent:
  `The broker is already unlocked or is not the real broker; run 'tswap broker status'.` So on
  Linux a container squatting `control.sock` never receives the password (macOS: below). `broker lock` and `broker status`
  send no secret and check the uid and, on Linux, the label.
- **What it doesn't stop:** anything that runs **as the vault user on the host itself**, outside a
  container, can bind a fake control socket first and capture the stretched password, exactly as with
  `ssh-agent`. That is why the vault user runs nothing but the broker (see
  [The vault user is root-equivalent for its secrets](#the-vault-user-is-root-equivalent-for-its-secrets)).
- **macOS:** the client checks the server's uid only (no user namespaces, no labels). Anything running
  as the vault user, including a VM or container that can see the run folder, can capture the
  password there. Never mount the run folder into a VM or container: on macOS that rule is all there
  is. (On macOS, `broker unlock` at an already-unlocked broker sends its payload and gets the server's
  `The broker is already unlocked.`)
- **Container isolation** of the control socket is SELinux plus user namespaces: the SELinux module
  gives the socket its own type and no container rule (next section), and the user-namespace check
  refuses every rootless container even without SELinux. The primary rule stays: never mount the run
  folder or `~/.cache` into a container.

### Memory and dumpability of a password broker

- **Dumpable while locked (Linux).** A same-uid unprivileged process gets `EACCES` from
  `readlink /proc/<pid>/ns/user` of a non-dumpable process (verified on kernel 7.2), and the
  `broker unlock` client must read that link. So if a password broker were non-dumpable from the
  start, it could never be unlocked. While locked it holds no secret (no vault key, no password, no ssh
  keys), so a core dump holds nothing.
- **Non-dumpable whenever any secret is in memory:** the unlock request sets `PR_SET_DUMPABLE 0`
  before it reads the password from the socket (until then the bytes sit in the kernel's socket
  buffer), and the broker becomes dumpable again only after a failed proof has zeroed the candidate,
  or after a return to locked has drained, zeroed and unloaded everything. Unlock requests are handled
  one at a time. A failed `PR_SET_DUMPABLE` at any of these transitions (0 before the read, 1 on the
  way back to locked) stops `serve`: a broker that stayed non-dumpable could never be unlocked again.
- **macOS:** `serve` sets `RLIMIT_CORE` to 0 at start (password or not), and applies `PT_DENY_ATTACH`
  before it reads the first unlock request's password, for the rest of its life (it can't be undone;
  nothing on macOS needs to read the process).
- The held copy is in locked memory (`mlock`, `MADV_DONTDUMP`); a failed lock is a warning.
- **The TPM's dictionary-attack counter:** a password slot's sealed object has an auth value, so a
  wrong `broker unlock` password is a failed authorisation and counts towards the TPM's lockout. Only
  `broker unlock` supplies a password the broker doesn't already hold: once unlocked, every request
  uses the proven copy.

### SELinux for the control socket

The module (`contrib/selinux/tswap-broker.cil`) adds the type `tswap_broker_control_t`
(`file_type`, `non_security_file_type`, `non_auth_file_type`), named type transitions
`(typetransition tswap_broker_t <dir type> sock_file "control.sock" tswap_broker_control_t)` for
`user_tmp_t`, `cache_home_t`, `user_home_t` and `data_home_t`, and explicit allows for the broker on
its own socket (`sock_file` create, write, getattr, setattr, unlink, open, read; `unix_stream_socket`
on `self`). It adds **no** rule that lets `container_t` write or connect through a
`tswap_broker_control_t` socket.

**No `user_runtime_t` rule.** The design asked for a sixth transition, for `user_runtime_t`, but Fedora 44's
targeted policy has no such type: `security_check_context("system_u:object_r:user_runtime_t:s0")`
fails with `EINVAL` there, while the other four types check, and `/run/user/<uid>` itself is labelled
`user_tmp_t` (`ls -Zd /run/user/1000`). A CIL rule naming an unknown type stops the whole module from
loading, so the `user_tmp_t` rule covers `/run/user/<uid>/tswap`. On a policy that does have
`user_runtime_t`, add its transition (inside an `optional` block). The owner checks the module on the
router (CoreOS, enforcing) before release: a rootless container given the run folder must fail to
connect to `control.sock` (an AVC denial), and `broker unlock` from the vault user's shell must work.

## The SSH agent

What the agent is and how to set it up: [SSH: an agent that signs with vault keys](BROKER.md#ssh-an-agent-that-signs-with-vault-keys)
in the guide.

### How a signature is allowed

Every sign request passes all of these, in this order, **before any unlock**; a refusal is
`SSH_AGENT_FAILURE`, costs no unlock and is logged:

1. the key blob byte-matches a key on **this socket's** list (in the config in force now);
2. the flags fit the key (Ed25519 and ECDSA none; RSA exactly one of the SHA-2 flags);
3. this connection has a verified `session-bind@openssh.com`;
4. that bind's host-key fingerprint is on **the requested key's** `allowed_host_keys` (a bind
   allowed for key A never lets key B sign);
5. the data to sign parses completely as an SSH publickey userauth request (RFC 4252 §7, or
   OpenSSH's host-bound variant) whose session identifier is the bound one, for service
   `ssh-connection`, with this key's blob and algorithm, and (host-bound) the bound host key;
   nothing may follow it. So the agent signs **logins only**: not SSHSIG documents (`git commit -S`
   with an ssh key), not arbitrary data.

The bind itself: the server host key's signature over the session identifier is verified
(Ed25519, ECDSA, RSA with SHA-256/512; a SHA-1 RSA signature or any other key type is refused and
logged); a bind with `is_forwarding` set, a second bind on the connection, or a host that no key
of this socket allows is refused. **A failed bind closes the connection.** Bind state belongs to
one connection; it is never shared with another connection or socket.

### What the restriction does and doesn't do

- **It limits where the key can sign in** (which servers, identified by their host keys), **not
  what the server then allows.** A key accepted by GitHub for all of an account's repositories
  can push to any of them. Scope the key on the server: a per-repository deploy key, read-only
  where possible; on your own servers an `authorized_keys` line with `restrict` and, where it
  fits, `command=` and `from=`.
- **`is_forwarding` is the client's own flag.** Standard clients mark binds for a forwarded agent
  and are refused, but a modified client, or a process relaying the socket, can't be stopped
  cryptographically from claiming otherwise. A relay still never extends the set of allowed hosts:
  every bind is anchored by a host-key signature over that session's identifier, so it can only
  get signatures for a session with a listed host.
- **Why:** a stolen or misused socket can sign only into the hosts the operator listed, not into
  any server.

### What a compromised container can and can't do (ssh)

**It can**, while it runs: log in, with its socket's keys, to the listed hosts, and do there
whatever those keys are allowed to do.

**It can't:**

- read a private key (it never enters the container; the agent returns signatures only);
- sign in to a host that isn't on that key's list, or use another socket's keys;
- use the agent as a general signing service (only this session's login request is signed);
- forward the agent: binds marked as forwarding are refused (see above for what that flag can't
  promise).

## Command templates

What a template is, the sandbox and the rules a template must pass: [Command templates](BROKER.md#command-templates)
in the guide.

### What a compromised container can do with a template

**It can** call the templates its socket lists, with arguments that pass validation, within the
rate limit, while it runs: for example, deploy to `staging` or `production`, or sign another file in
`/srv/release`.

**It can't** choose the program, add an argument the template doesn't declare, pass a value outside
its pattern, read the secret (it never leaves the sandbox except as output after best-effort
redaction, see [Redaction is best-effort](#redaction-is-best-effort)), call another
socket's templates, or make the template run in or read a folder it can write.

### What a template author must not do

- Bind a folder that others can write, or that holds entries others can write (the rule checks the
  path, not every file in it).
- Use a tool that writes the secret to disk or to a cache: `git -c credential.helper=store`,
  `docker login` (writes `config.json`), `npm login`, `aws configure`, anything that persists a
  token in a writable bind. Inside the private `/tmp` it vanishes with the sandbox; in a writable
  bind it doesn't.
- Print the secret or something derived from it (see [Output](BROKER.md#output)).
- Let the output or the exit code depend on the secret's content (`grep` for something in it, a
  comparison, a length check): such a template answers yes/no questions about the secret to every
  caller that may call it, and redaction can't hide a yes or a no.
- Loosen `allow_leading_dash` without a tight pattern.
- Put code-running options in the template's own literals: `find ... -exec`, `git -c alias.x=!...`,
  `git -c core.sshCommand=...`, `tar --checkpoint-action=exec=...`, `rsync -e ...`. The inline-code
  check (#105) looks at the shape of `argv`, not at every tool's options. It is `run`'s check, so it
  also refuses `wsl` without `-e` and `wslg` without `--shell-type none` (both run that command line
  through the Linux shell): write `wsl -e ./deploy.sh {arg}`. It refuses a `bash.exe` at a
  program position too (argv[0], a wrapper's command, `wsl -e`'s command): under WSL2 that is WSL's
  launcher, reached through interop, which runs its command line through `/bin/bash -c` (#445). A placeholder where a
  caller's value could choose the program or the code (a wrapper's command, an interpreter's script, an option that
  runs code, a word whose value could move them) is refused at load too, as far as the check knows the program
  ([BROKER.md](BROKER.md#the-argv-rules)). tswap refuses placeholders where a program it knows would run a
  caller-chosen program or code; it can't know every program that runs another program: review your templates.
