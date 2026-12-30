# Command reference

This page is for anyone who runs tswap by hand or from scripts. It lists every command with its usage,
which commands need sudo, the environment variables tswap reads, and the files it writes.

Setting up a vault step by step, with the guided `init`, is in [setup.md](setup.md).

The per-command part is generated from tswap's own help text. A test checks it and the list of
environment variables against the code; the Files section is not checked.

## Which commands need sudo

A command whose usage line below starts with `sudo` needs sudo. Six commands mix the two:

- `slot` is marked `sudo` as a whole, but only some of its subcommands check for it.
- `broker` is marked without `sudo`, but the subcommands that change `broker.json` need it.
- `vault` is marked `sudo` as a whole, but `vault move` needs none.
- `field` is marked without `sudo`: setting, removing and showing fields needs none; only `field adopt`, which turns
  a secret value into a visible field, needs it.
- `conflicts` is marked without `sudo`: listing values a merge set aside and `--ack` need none; only `--clear`, which
  drops such a value for good, needs it.
- `extract` is marked without `sudo`: a scan refuses sudo and elevation, and `extract rule list` needs none; only
  `extract rule add`, `extract rule remove` and `extract rule set`, which change the operator's rules file, need it.

This table lists each of their subcommands. "sudo" means it refuses to run without sudo.

| Subcommand | Sudo | Why |
|---|---|---|
| `slot request` | no | Runs on the new machine, which has no usable vault yet; it touches no existing vault's secrets |
| `slot approve` | sudo | Unlocks this vault and writes a file that lets whoever holds the request's private key open it: the same risk as `export` |
| `slot accept` | no | Finishes enrolment on the new machine. On a record-store vault, or with `--vault-dir`, it also writes the new slot into the vault folder's keyring; the human check for that slot was the earlier `sudo tswap slot approve` |
| `slot merge` | sudo | Adds the slots of a receipt: each one is a new way to open the vault |
| `slot enrol` | no | Runs request and accept here; approve and merge run on the other machine over SSH, under its sudo (human use only) |
| `slot stage` | no | Moves the enrolment files between the SSH session and the host's staging folder; refused under sudo on Unix |
| `slot add` | sudo | Adds a plugged-in YubiKey (its OTP challenge-response, or a FIDO2 credential) or another brand's security key (a FIDO2 credential), or this machine's TPM or Secure Enclave, as a new slot: a new way to open the vault |
| `broker serve` | no | Runs as the vault's own user; it refuses root |
| `broker check` | no | Runs as the vault user and changes nothing; it refuses sudo and any other user |
| `broker unlock` | no | Runs as the vault user; it refuses sudo |
| `broker lock` | no | Runs as the vault user; it refuses sudo |
| `broker status` | no | Runs as the vault user; it refuses sudo |
| `broker forward` | no | Runs inside the container; it needs no vault |
| `broker call` | no | Runs inside the container; it needs no vault |
| `broker route add` | sudo | Changes `broker.json`, which decides which credentials containers can use |
| `broker route remove` | sudo | Changes `broker.json`, as above |
| `broker socket add` | sudo | Changes `broker.json`, as above |
| `broker socket bind` | sudo | Changes `broker.json`, as above |
| `broker socket remove` | sudo | Changes `broker.json`, as above |
| `broker template add` | sudo | Changes `broker.json`: a template runs host-side commands with vault secrets |
| `broker template remove` | sudo | Changes `broker.json`, as above |
| `vault merge` | sudo | Decrypts every record of both copies, and may add the other copy's slots: each one a new way to open the vault |
| `vault reindex` | sudo | Decrypts every value once to rewrite each record with fingerprints |
| `vault accept-rollback` | sudo | Can bring back a deleted secret or drop a burn on this machine's view |
| `vault restore-slots` | sudo | Adds slots back to the keyring: each one a way to open the vault |
| `vault move` | no | Moves this machine's encrypted files and edits only its own config; it refuses sudo on Unix (an elevated Windows prompt is fine) |
| `field set` | no | Fields are plain, visible data, never secret; every value is checked against the stored secrets' fingerprints first |
| `field unset` | no | Removes plain fields; no secret value is read or changed |
| `field show` | no | Prints plain fields only; no secret value is decrypted |
| `field adopt` | sudo | Decrypts a secret's value and turns it into a visible field (deleting that secret): the one deliberate path from secret to visible, so the owner approves each |
| `conflicts --ack` | no | Marks a kept value as seen on this machine; it shows and drops no value |
| `conflicts --clear` | sudo | Drops a value a merge set aside, for good: the only way back to it is an older file put back from before the clear |
| `extract rule add` | sudo | Changes `/etc/tswap/detection-rules.json`, the operator's rules every user's `extract` applies |
| `extract rule remove` | sudo | Changes `/etc/tswap/detection-rules.json`, as above |
| `extract rule set` | sudo | Sets `attach_ptrace_check` in `/etc/tswap/detection-rules.json`, as above |
| `extract rule list` | no | Lists the rules and changes nothing; it never prints an attach entry's MAC |

A FIDO2 slot, on a YubiKey or a security key of another brand, needs tswap 0.3.0 or newer on every
machine that opens it: 0.2.x has no FIDO2 slots and can't open a vault through one.
Upgrade.

Three commands marked without `sudo` have one case that needs it, as their descriptions below say:
`rotate` and `ingest --rotate` need sudo unless the secret is burned, and `migrate --to-records` needs sudo.

On Windows there is no sudo: run a command that needs it from an elevated command prompt.

## Fingerprints, format 2 records and `vault reindex`

`redact` and `tocomment` recognise secrets by the keyed fingerprints in each record's encrypted
metadata and decrypt no value (since 0.3; what every command decrypts:
[security-model.md](security-model.md#what-each-command-decrypts)). A record without fingerprints
can't be recognised, so on a vault holding one they refuse, exit 1, print nothing on stdout and
don't open the file. The message (one line on stderr, after `❌ Error:`, wrapped here):

```
'redact' recognises secrets by their fingerprints, and 2 record(s) in this vault have none yet
(written by an older tswap, or the vault was never reindexed). Ask the user to run
`sudo tswap vault reindex`. The file was not read.
```

(`tocomment` adds "or changed".) Such records are format 2 ones (from tswap 0.1, or written since
by a 0.1 machine on a shared folder) and format 3 ones written without fingerprints. Run
`sudo tswap vault reindex` once ([what it does](multi-machine.md#record-format-3-and-vault-reindex)).
Records fingerprinted by an older tswap are still matched with the fingerprints they have; the
commands print a note naming the count and the reindex, which adds the newer variants. Since 0.3.3 the
note appears for records holding non-ASCII values written before 0.3.3, and the reindex adds their
other Unicode spellings (NFC and NFD); a record of an ASCII value needs nothing.

`redact` masks a value with line breaks whatever the line breaks of the value and of the file (`\r\n`, `\n` or,
since 0.3.3, a lone `\r`, in any mix); a value whose own breaks are mixed is found in its own spelling only.

Since 0.4.1 `redact` also masks a value spelled with JSON escapes or YAML's double-quoted ones (`\"`, `\n`, `\x61`,
`\u0061`, a surrogate pair, a backslash at a line's end), and with `\'` or `\u{61}`, in any file. It decodes once: a value inside a JSON string
inside another JSON string stays, and so does one YAML folds over lines or writes with doubled single quotes.

`redact` also masks a value that looks like a credential it doesn't know (a keyword such as
`password`, `token`, `secret` or `key`, then `:` or `=`, then 12 or more characters) as
`[POSSIBLE SECRET]`, with a warning on stderr naming the line and the keyword, never the value. A
quoted value of 12 or more characters after such a keyword is masked whole, spaces and escaped quotes
included (`password: "correct horse battery staple"`), also after a quoted key as in JSON
(`"password": "…"`), which also masks a quoted description (`secret: "see the README file"`). A
short or unusual value can still slip through, such as an unquoted one with spaces
(`password: correct horse battery staple` is neither flagged nor masked, though a value the vault
holds is still masked by its fingerprints), or one that follows a value
running straight into its keyword without a space (in `password=aaaaaaaaaaaatoken = bbbbbbbbbbbbbbbb`
the first match takes `token` as part of the first value, so the second value is not found), so
check the output before sharing it.

The other reading commands keep working on format 2 records: `names`, `list`, `burned`, and
`check`, `get` or `apply` on a record they name, decrypt such a record whole (the only way to read
format 2), wipe the values they don't use, and print one line on stderr after their output, with
the number of records and the same fix (when they fail, before the error). Exit codes don't change.
The write commands (`create`, `ingest`, `rotate`, `burn`, `restore`, `add`, `delete`, `import`; since
0.3 each reads only the records of the names it is given, `import` every exported name so it can skip
the ones the vault holds) do the same for a format 2 record they read: they decrypt it whole, wipe the
value versions they don't need, and print the warning after their output (when they fail, before the
error), also when they then write nothing (`create` of an existing name, `add` of the same value,
`import` skipping a name).
None of these texts (the refusal, the note, the warning) ever names a secret, a file or a value.
(The errors about one unreadable record name its hashed file, so it can be restored.)

Other changes in 0.3, from reading metadata only: `redact` masks a multi-line value (a PEM key) across
lines; neither command matches a secret inside or across a label or marker it inserted itself;
`tocomment --dry-run` redacts each changed line's "before" and "after" text on its own, and lists a
replaced multi-line value as `[value over N lines]`, never its text; `get` and `apply` no longer report
records they don't read; `check` no longer stops on an unreadable format 2 record that no marker
names; and conflicted copies that only their plaintext could show equal make `list` and `check` refuse
that record
([details](security-model.md#what-each-command-decrypts)).
`tocomment` also adopts a YAML literal block scalar (`key: |`, `|-` or `|+`) whose content is exactly
one stored value, a PEM key say: the key line becomes `key: ""  # tswap: <name>` and the block's lines
go (`--dry-run` shows them as `[removed block line]`, never their text). Inside a block scalar (`|` or
`>`, with any indicators, anchor or tag), a line holding an **encoded** form of a value (base64, base64url or
the value without its whitespace) is left as it is, with a warning naming the line number and the
secret, because a marker is always filled with the plain value. A plain value inside a block follows the
same whole-value rule as any other line (below): `export TOKEN=…` is replaced, and the marker's `#` becomes
part of the block's text, a shell comment; `run --user …` is not. JSON has a marker of its own, and formats without `#` comments are refused (below). Known gaps, handled as any other line: a document-root block
(`--- |`, `--- >`), a bare nested entry (`- - |`), an empty key (`: |`) and keys containing `#`
(`- - key: |` and `? key: |` are recognised). `check` warns (exit 2) about a
marker under `data:` in a `kind: Secret` manifest, where Kubernetes expects base64 but the marker gets
the raw value: use `stringData:` (JSON status `data-not-base64`).

Since 0.3.3 `tocomment` reads a literal block's value as YAML does: a blank line's spaces beyond the block's
indentation are part of the value, and a blank line no longer than the indentation is an empty line. It reads the
plain headers only (`key: |`, `|-`, `|+`). A block whose header uses another form (an indentation indicator such as
`|2`, a tag or an anchor, a comment after the header, a folded `>`, or a bare `- |`) is not read as a whole, and
`tocomment` warns on its header line: `Warning: line N: a YAML block there uses a header form tswap doesn't read (an
indentation indicator, a tag or an anchor, a comment, a folded '>' or a bare '- |'); values in it were not checked or
converted as a whole. Check it by hand.` A literal block that YAML itself refuses (a tab in its indentation, or a
first blank line longer than its indentation) is left with the same kind of warning (`a YAML literal block there has
a tab in its indentation, or a first blank line longer than its indentation, which YAML refuses; …`). Reading those
headers is [#470](https://github.com/stevedcc/TokenSwap/issues/470).
After every other check, `tocomment` also looks for each stored multi-line value in the file with all its white space
(spaces, tabs, line breaks) removed, so it finds one whatever the block's header, indentation, chomping or folding
(a folded `>` block included); a value shorter than 8 characters only where it stands alone. Such a value over
several lines that nothing replaced or reported is reported, never converted:
`Warning: lines N-M hold a value tswap has ('<token>') that it couldn't convert. Check it by hand.`
The same goes for one written with lone carriage returns as its line breaks (old Mac text): `tocomment` ends a line
at `\n` only, so it has no place for a marker there. This warning counts lines as `check` does, lone carriage returns included. For a block that holds a
reported value, the report takes the place of the block's header warning; a block holding no stored value keeps
its warning. Each occurrence is reported once, also where it lies inside another report's lines. The extra scan costs
about 7% of a run (a 10,000-line file, 500 stored values: 1.43 s against 1.33 s). With any of these warnings the run
never ends with `No secrets found.`

Since 0.4.1 `tocomment` also looks for values spelled with JSON escapes or YAML's double-quoted ones (`"\u0041bc"`), as
`redact` does, and warns about them, once per secret and line. It converts none: whether such text is the value depends on how the file is read.

Since 0.3.3 a value found in its other Unicode spelling (an accented letter composed, NFC, or
decomposed, NFD, the other way from how it is stored) is replaced too, by the whole-value rules below. `apply` and
`run` then fill in the **stored** spelling, so the file's bytes for that value change.

Since 0.3.3 `tocomment` replaces a value only where `apply` fills it back, double-quoted: after `key:`, or
after `KEY=` when the value holds no control character; with nothing but a `#` comment after it, and
whitespace before that `#`; with no `#` before it outside quotes; and with no other `# tswap:` text
anywhere on the line. So `namespace: authentik` is replaced, while `- authentik.sources…`, a command line,
a URL, a `#` comment and a flow collection (`{user: x}`, `[x]`) are not. For each occurrence it leaves, it
warns, naming the line and the secret, never the value ("…was left in place: …. If it is the secret
there, move it out by hand."); a file it doesn't change then ends with `File unchanged.`, exit code 0. A
value with a line break is found whatever the line endings of the value and of the file. It is replaced
when it is such a value after `key:` (one change, shown as `[value over N lines]`), and warned about
otherwise (`lines A-B`). `apply` writes the value double-quoted, so the YAML meaning can change: `user:authentik`
was one plain scalar, and a quoted scalar broken over lines folded its line break. On a `KEY=` line
`apply` writes `KEY="value"` and keeps the rest of the line. A reader that takes quotes and a ` # …`
literally (`docker run --env-file`) sees them as part of the value, as for any marker on such a line. A
value can't be told from a credential by its shape, so a username is replaced like a password.
For each replaced secret whose **name** contains `user`, `login`, `account` or `email` (never decided from
the value), `tocomment` prints one note pointing to `field adopt`
(`sudo tswap field adopt NAME username --from <secret>`): a field is not a secret, so `tocomment` leaves it
alone.

Since 0.4.1 `tocomment` works on the formats it knows, decided by the file's name (never its folders); it refuses any
other file, also with `--dry-run` (exit code 1), before the vault is unlocked, and the message lists what is supported. A filled file keeps its
marker comments (`password: "…"  # tswap: db-pw`), so a format is on the list only when its readers take a `#` comment
**after a value**:

| Files | What `tocomment` writes |
|---|---|
| YAML (`.yaml`, `.yml`), TOML (`.toml`), `.env` and `.env.*`, shell (`.sh`, `.bash`, `.zsh`, `.ksh`, and `.envrc`, `.profile`, `.bashrc` and the like), Terraform (`.tf`, `.tfvars`, `.hcl`) | `""  # tswap: NAME` |
| `.conf`, `.ini`, `.txt` | The same, and a note: whether a `#` after a value starts a comment is up to the program that reads the file. Git's config files take it; Python's `configparser` reads the quotes and the marker as part of the value. A file whose comment lines all start with `;` is refused |
| JSON (`.json`, `.jsonc`, `.json5`, `.jsonl`, `.ndjson`, `.json-seq`, as a name part anywhere after the first `.`, unless the name ends in `.yaml` or `.yml`) | `"# tswap: NAME:json"` in place of the string (below) |

Endings that say what a copy is for are left out first (`.tmpl`, `.tpl`, `.gotmpl`, `.template`, `.j2`, `.jinja`,
`.jinja2`, `.example`, `.sample`, `.dist`, `.default`, `.in`, `.bak`, `.backup`, `.old`, `.orig`, `.local`), so
`values.yaml.tmpl` is YAML. Refused although `#` starts a comment there, because it does so only at the start of a line:
a **Dockerfile** (`ENV X="…"  # tswap: x` is a syntax error) and Java's **`.properties`** (the quotes and the marker
become part of the value). Refused as well: XML and HTML by name (`.xml`, `.csproj`, `.props`, `.plist`, a name ending in
`.config` and others), source code, and a name that says nothing (`config`). There is no option to add a format or to
override a refusal. What to do instead, as the message says: keep the secret out of the file and pass the value with
`tswap run … {{name}}` (as an argument or an environment variable). Before 0.4.1 `tocomment` processed every file that
didn't look like JSON or XML.

**JSON files.** A string value that is, once decoded, exactly a stored value becomes a marker: `"password": "hunter2…"`
becomes `"password": "# tswap: db-pw:json"`, which `apply` and `run` fill ([marker words in JSON
files](#marker-words-in-json-files)). It is found however it is spelled (`"p\u0040ss"`), and filled in the fill's own
spelling. Nothing else in the file changes, its line ends and comments included. Everything else is left in place with a warning
naming the line and the secret: a value that is a property name, part of a longer string, a number, in a comment, or
encoded (the base64 in a Kubernetes Secret's `data`). The file must be one JSON text as the fill reads it (comments and
trailing commas allowed), and hold no other `# tswap:` text the fill refuses; otherwise it is refused, unchanged, with the
reason. `tocomment` fills its own result and compares it with the original before it writes anything.
[`extract`](#finding-secrets-in-config-files-extract) finds secrets the vault doesn't hold yet; `tocomment` only those it does.

**A supported name on other content.** A file with a name from the first two rows that looks like JSON or XML is refused
too, since no `#` comment fits there. It looks like that when it starts, after white space and `//` or `/* */` comments,
with a record separator U+001E (RFC 7464), with `{` (not a template tag `{{`, `{%`, `{#`), with `[` (not a template
tag `[%`, and unless its first line is a TOML or INI table header such as `[db]` and the file is not JSON), or with
`<` and an XML start (`<?xml` or another processing instruction other than `<?php`, a comment `<!-- … -->`,
`<!DOCTYPE` and the other `<!` declarations, `<![CDATA[`, or an element name). A file named `.yaml` or `.yml` that starts
like JSON is processed as YAML (which reads the marker as a comment); one that starts like XML is refused. This refusal
comes after the vault is unlocked (a key touch, PIN or password may be asked first), because `tocomment` reads the file
only then. For JSON content the message says to give the file a name ending in `.json`, or in `.yaml` if it is YAML.

Known gaps, processed as `#` comment files: JSON- or XML-family text under such a name whose first significant character
is none of these, such as a template starting with `{%- set … %}` or `{{`, or a `.txt` file of HTML with text before its
first tag. Known false refusals (no override; none is a usual place for a secret): an Apache `.conf` file that starts with
`<IfModule …>`, refused as XML; a `.conf` file in HOCON with root braces, refused as JSON; a TOML or INI file whose first
table header has a bracket or brace in its key (`[a."[b]"]`, `[a [b]]`), a backslash inside a quoted key (`[a."b\"c"]`),
`//` or `/*` in the key or a `//` comment after it (`[db] // note`), a lone quote (`[Bob's]`) or unbalanced brackets
(`[[x]`), and a shell file whose first line, before any comment, is a test (`[[ -f x ]] && …`, `[ -f x ] && …`), refused as
JSON.

Since 0.3.4 `tocomment` also takes exactly one file and `--dry-run` once or more, before or after it
(`tswap tocomment --dry-run values.yaml`); any other argument (a second file, `--dryrun`, `--json`) is refused with
its usage line, `Usage: tswap tocomment <file> [--dry-run]`. A file whose name starts with `--` is named `./--x.yaml`.

`run` (since 0.3) decrypts only the value versions it substitutes and masks every other value in the
vault that has fingerprints, in its stored forms (verbatim, whitespace-stripped, base64, base64url),
also a multi-line one, whatever the line endings it is printed with ([what `run` masks](security-model.md#what-run-masks)).
On a vault where some records can't be matched it keeps working and prints one line on stderr before
the command starts and the same line after it exits (wrapped here):

```
Warning: 2 record(s) are not fully fingerprinted, 1 can't be read: 'run' masks the secrets it
substitutes and the fingerprinted values, not these. Ask the user to run `sudo tswap vault reindex`.
```

(", … can't be read" only when a record can't be read.) A format 2 record a token or marker names is
decrypted whole, with the warning above after the command's output. Exit codes don't change; a
redaction failure ends `run` with exit 1 after the command, its output cut off at the failure.

## Marker words: `json`, `plain`, `single` and `env`

A `# tswap:` marker can carry **marker words** after the name and its suffix, each joined with `:`:
`# tswap: NAME[:previous|:totp|:discarded][:word]…`. The words are `json`, `plain`, `single` and `env`, lower
case; they may
come in any order, each once. The suffix, if any, comes right after the name.

| Marker | Result |
|---|---|
| `pin`, `pin:previous`, `pin:totp`, `pin:discarded` | no word: filled as before |
| `pin:plain`, `pin:single`, `pin:previous:plain`, `pin:totp:single`, `pin:json`, `pin:env`, `pin:previous:env` | worded |
| `pin:`, `pin::plain` | refused: every `:` must be followed by a suffix or a word |
| `pin:plain:previous`, `pin:totp:discarded` | refused: one suffix at most, right after the name |
| `pin:Plain`, `pin:bogus`, `pin:literal` | refused: an unknown part |
| `pin:plain:plain` | refused: a repeated word |
| `pin:plain:single`, `pin:json:single`, `pin:totp:plain` | refused: words that can't be combined |
| `pin:env:plain`, `pin:env:single`, `pin:env:json` | refused: `env` combines with no other word |

`:totp:plain` is refused every time: a TOTP code starting with `0` (one in ten) is a leading-zero number, which `plain`
refuses, so the marker would fail at random. `:totp:single` and a wordless `:totp` fill every code.

A word written after a space (`# tswap: pin plain`, `# tswap: pin : plain`) isn't read: the marker is filled as
without it, and a warning names the colon form (`# tswap: pin:plain`). Other text after a marker is a note, as before.

**What each word writes:**

- **`plain`** writes the value unquoted (`pin: 1234`), so a number stays a number. The value must read back as exactly
  one plain YAML scalar with the same text, of the secret's `plain-type` (below), in both YAML 1.2 and 1.1.
- **`single`** writes the value single-quoted (`key: 'it''s'`), which every YAML reader takes as a string. A value
  with a line break, a tab or another control character can't be written so and is refused.
- **`json`** marks a JSON file's marker (below).
- **`env`** appends the value after the `=` of a list entry (a Compose `environment` or `build.args` entry), in that
  entry's own quoting. The entry names the variable, the marker names the secret:

  ```yaml
  environment:
    - DB_PASSWORD=  # tswap: app-db-password:env
    - "API_TOKEN="  # tswap: app-api-token:env
    - 'SMTP_PASS='  # tswap: app-smtp-pass:env
  worker:
    environment: ["REDIS_PASSWORD="]  # tswap: worker-redis-password:env
  ```

  Each entry reads as its variable set to an empty value until it is filled. An unquoted entry refuses a value that
  is empty, holds a line break or control character, ends in white space or `:`, holds `" #"` or `": "` (or, in a
  flow list, `,[]{}`); quote the entry to fill such a value double-quoted. A single-quoted entry refuses what
  `single` refuses. `env` combines with no other word, and a JSON file's marker can't take it.

There is no fallback: a value a word can't write is refused, never written double-quoted instead. Drop the word to
fill it double-quoted, as a marker without words is.

**The file.** A file with at least one worded marker is read as YAML and filled as a whole, its wordless markers
included:

- the file must be valid YAML (no more than 64 levels deep, at most 4 MiB); a `KEY=""` line (`.env` style) takes no
  words, since YAML reads it as one plain value;
- each marker is a comment after an empty quoted value, `""` or `''`, after `key:` on its line (`key: ""  # tswap:
  pin:plain`, also `- key: ""` and `? key` with `: ""` on the next line); an unquoted placeholder, a value that is
  already filled, a sequence entry, an anchor or tag, or a flow collection is refused. An `env` marker's placeholder
  is instead a list entry ending in `=` on the marker's line, plain or quoted, block or flow (`- NAME=  # tswap:
  pin:env`); any other target for `env` is refused;
- marker-shaped text anywhere else (inside a value, on a comment-only line, a second marker in one comment) is
  refused;
- line endings (CRLF too) and a UTF-8 byte-order mark are kept, and everything outside the placeholders is left as it
  was;
- the filled file is read again and compared with the original (its structure, every other value and every
  comment); if anything differs, nothing is filled.

A file without marker words is filled line by line, as before.

### `plain-type`

A `plain` fill checks the value's type against the secret's well-known field `plain-type`, written
`<YAML 1.2 type>/<YAML 1.1 type>`: the two schemas a reader may use. The types are `str`, `int` and `float`, and
`timestamp` in the YAML 1.1 part. Set it with `tswap field set NAME plain-type=int/int`. A `:plain` marker naming a
secret without `plain-type`, or with one tswap can't read, is refused.

| Value | Its type | |
|---|---|---|
| `1234` | `int/int` | fits `int/int` |
| `0123`, `08` | a leading zero: YAML 1.2 reads a decimal, YAML 1.1 octal or a string | fits nothing |
| `0o17` | `int/str` | |
| `1e5` | `float/str` | |
| `1_000` | `str/int` | |
| `2001-12-14` | `str/timestamp` | |
| `yes`, `on` | a boolean in YAML 1.1 | can't be `plain` |
| `~`, `null` | null | can't be `plain` |

`single` always reads as a string, whatever the value looks like.

How far the type check reaches, in both directions: the resolvers follow YAML 1.2.2's core schema and the YAML 1.1
type pages at yaml.org, widened where those pages' own examples and definition need it (a float fraction with `_`, a
date with a one-digit month or day, a time zone after a space). A `str/str` value that looks like a number to a
common reader (`1_0e5`, `0_8`, `0x1p5`, `1,000`, `+inf`) is refused too. So tswap refuses some values a given parser
would read as a string, which is the safe direction. A parser that reads a number spelling none of these rules covers
can still see a number where `plain-type` says `str`: `single` is the form that reads as a string in every parser.

### Marker words in JSON files

A file whose name marks it JSON-family is never filled line by line: any part of the name after the first `.` that is
`json`, `jsonc`, `json5`, `jsonl`, `ndjson` or `json-seq`, ignoring case, unless the name ends in `.yaml` or `.yml`
(the rule `tocomment` uses), so `values.json`, `X.JSONC` and `values.json.tmpl` too. In such a file a marker is a whole
JSON string value whose text is `# tswap:` and a tail with the `json` word (`"password": "# tswap: db-pw:json"`).

`apply` and `run` with `{{@file}}` fill a JSON-family file holding `# tswap:` text when it is one JSON text as tswap
reads it, comments and trailing commas allowed under every name of the family: so `x.json5` holding plain JSON fills,
and an `.ndjson` file with two records is refused (`… isn't valid JSON …: make it JSON, or give it an extension tswap
fills line by line`). The fill changes only the marker strings; comments, trailing commas, line endings and every
other character stay as they were.

- **`NAME:json`** writes the value as a JSON string, in .NET's relaxed JSON spelling: `"` and `\` escaped, control
  characters as `\n`, `\t` or `\u001B`, U+2028 and U+2029 escaped, a character above U+FFFF as an escaped surrogate
  pair, other characters as they are. It writes the value, never another spelling of it (JSON has no string style for
  a marker to record): `p@ss` is written `"p@ss"`, never `"p\u0040ss"`. A value JSON can't hold exactly (a lone
  surrogate) is refused.
- **`NAME:json:plain`** writes the value raw, as a JSON number, when the secret's `plain-type` field equals the value's
  own type (read as for `:plain`, below): `"pin": "# tswap: pin:json:plain"` with `1234` and `plain-type=int/int`
  gives `"pin": 1234`. A value that isn't one JSON number (`0123`, `1_000`, `+1`, `.5`, `NaN`, a string or an array)
  or doesn't match its `plain-type` is refused (`… Drop ':plain' to fill it as a JSON string.`). The fill promises the
  token text, not a number's value in a given reader: `1E400` or a 20-digit integer is written as stored, and a reader
  that parses numbers as IEEE 754 doubles (JavaScript, among others) then sees `Infinity` or a rounded number.

Refused, and nothing in the file is filled until it is edited:

- a marker as a property name (`{"# tswap: pw:json": 1}`): a marker fills a value;
- any other `# tswap:` text in a JSON string or comment: text before or after the marker in the same string
  (`"use # tswap: pw:json"`, `"# tswap: pw:json and more"`), a marker in a comment, or one in a string that can't be
  decoded. A marker is a whole string value, so any other `# tswap:` text is either a mistake or text a later fill
  could take for a marker; a `settings.json` value holding a shell snippet with `# tswap:` in it stops the fill of that
  file;
- a marker without `json`, as before (the message says which word to add). Since 0.4.1 `extract` leaves such a string
  as it is and says so (`marker-without-json`, exit 2); before, it stored the marker's text as a secret. A name with a
  secret's known shape (a token pasted there) is still stored, and is reported as a secret left in place (exit 3).

A value that itself holds `# tswap:` text fills once; the filled file then holds marker-shaped text, so an `apply` or
`run` of that output is refused, and when the value starts with `# tswap: NAME:json` it is a marker there and a re-fill
fills that secret. `apply` and `run` never write the source file, so the source is unaffected; filling a filled output
again is not a supported use.

**What `run` masks for a JSON value.** A program given the filled file may read it and print the value again in its
own spelling. `run` masks a JSON value as these re-serialisers print it with their default options: .NET's
`System.Text.Json` (default and relaxed encoders), Python's `json.dumps` (`ensure_ascii` on), Go's `encoding/json` (so
Helm's `toJson` and kubectl), PHP's `json_encode`, JavaScript's `JSON.stringify`, and tswap's own YAML double-quoted
spelling. Since 0.3.5 `run` also decodes JSON and YAML escapes in the output before matching, so another library's
or option's escaping is masked too, applied once or twice, and so are a value YAML
folds over lines or indents and its doubled single quotes; see [the security model](security-model.md#what-run-masks). The spellings above stay as a fast path.

Older versions refuse every JSON marker: tswap 0.3.x reads `json` as an unknown marker word (`Unknown marker …`), in
every form `"key": "# tswap: NAME:json"` takes (`:json:plain`, `:previous:json`, one marker or several on a minified
line), so a JSON file with markers fails loudly there instead of being filled wrong.

### What `check` reports about marker words

`check` reads the same grammar. A marker it refuses (a bad tail, a dotted field marker, `json` outside a JSON file, a
JSON file's marker without `json`, a JSON-family file that isn't JSON) is a `BAD MARKER` line (`"status":
"bad-marker"` with `"problem"` in `--json`) and counts with the missing ones (exit 1). It is shown by its line and
problem only, with an empty `"name"` in `--json`: its text can hold a stored value. A worded marker's words are in
`"words"`. `check` decrypts nothing: it doesn't test a `:plain` secret's `plain-type`, and it doesn't check where a
marker stands. So `apply` and `run` also refuse a marker in a JSON property name and stray `# tswap:` text in a JSON
string or comment, which `check` doesn't report.

### Marker words in older versions

tswap 0.3.x refuses every worded marker (`Unknown marker …`), so a file using words fails loudly there instead of
being filled the old way; an older `check` reads `pin:plain` as `pin` and reports it OK. A tswap without
`plain-type` keeps it as an ordinary field: its `rotate` generates from the 76-character set, and the next `:plain`
fill refuses the value; rotate again with this version.

## Stored values left in files: `check --plaintext`

`tswap check --plaintext <path> [--json]` reports, besides the markers plain `check` reports, every place in the files
under `<path>` where a value the vault holds is written out in plain text. Use it after moving secrets out of a file
(`extract`, `tocomment`) to find what was left behind.

**What counts.** A span `redact` would label: the same fingerprint matcher, every variant it knows (the value as is,
with its white space removed, its base64 and base64url, its line-ending forms and, since 0.4.1, its spellings with
JSON or YAML backslash escapes, in any file), longest match first. Every value
version counts: the current value (`NAME`), the previous one (`NAME:previous`) and a value a merge set aside
(`NAME:discarded`), burned ones included (a burned value is still a stored value in plain text). The finding names
that token and the line, as `redact`'s labels already do; it never prints a value.

**Where it looks.** Every regular file below the path, at any depth: hidden files and folders, `bin`, `obj` and
`node_modules` too (plain `check` skips them, and `.git`, for markers, and still does under `--plaintext`: a marker
under `.git` is never reported). A git directory's own
files (`.git/config`, `COMMIT_EDITMSG`, `logs/`, hooks) are scanned, but its `objects` and `lfs` folders (git's object
store and LFS content) are skipped and counted; a git directory is a folder holding a file `HEAD` and a folder `refs`,
so a bare repository and a submodule's `.git/modules/<name>` count too. The raw text of every file is scanned. YAML
files and the JSON family are also decoded, so an escaped spelling (`"\x61"`, `"\u0061"`, `'it''s'`, a folded or
block scalar) is found too. Links are never followed: a link to something inside the path is counted (the walk reaches
its target on its own), a link to something outside it, a link that can't be resolved and a link into a git `objects`
or `lfs` folder are reported. On Windows, reading a file that is only online (a OneDrive placeholder) may make the
sync client download it.

**Statuses.** Two are added to `check`'s:

| Text | `--json` `status` | Meaning | Exit |
|---|---|---|---|
| `✗ NAME (line N) — PLAINTEXT value of a stored secret` | `plaintext` (`name` the token) | a stored value in plain text | 1 |
| `⚠ UNREADABLE: <problem>` | `unreadable` (`name` `""`, `problem` the text) | the entry couldn't be read, examined or fully checked | 2 |

The problems: `couldn't be read; not scanned`, `a folder that couldn't be listed; not scanned`, `couldn't be examined;
not scanned`, `disappeared during the scan; not scanned`, `not a regular file; not read` (a FIFO, socket or device),
`a link to a path outside the folder; not followed`, `a link whose target couldn't be resolved or doesn't exist; not
followed`, `a link into a .git objects or lfs folder; not followed`, `larger than 16 MiB; not scanned`, `larger than 4
MiB; some spellings not checked`, and `not valid YAML as tswap reads it` or `not valid JSON as tswap reads it`
(`; some spellings not checked`). The last three are YAML or JSON files whose raw text was scanned, backslash escapes
included (its findings are reported), but in which doubled single quotes and folded or block scalars couldn't be read.

The exit code, over the whole run:

| Condition | Exit |
|---|---|
| a usage error, a path not found or refused, a vault refusal | 1, nothing scanned |
| any `missing`, `bad-marker` or `plaintext` | 1 |
| otherwise any `burned`, `data-not-base64` or `unreadable` | 2 |
| otherwise | 0 |

The text output ends with `Summary: … ok, … warning(s), … missing, … plaintext, … unreadable` and a line `Scanned N
file(s) for stored values in plain text; N link(s) inside the folder not followed; N git object or LFS folder(s) not
walked.`; `--json` adds the members `plaintext`, `unreadable`, `scanned`, `skippedLinks` and `skippedGit` (plain
`check`'s JSON has none of them). A consumer that switches on `status` meets two values it may not know.

**The vault.** `--plaintext` unlocks the vault and reads metadata only: no value is decrypted. A vault with records
that have no fingerprints yet refuses (`… recognises secrets by their fingerprints …`, exit 1) before any file is read:
ask the user to run `vault reindex`. Under `--plaintext`, every name and marker text printed goes through the same
redaction first (a secret's name can itself be a stored value), a bad marker is shown without its text (its line and
problem only), and the vault's own notices are printed redacted at the end; when the matcher can't be built they are
withheld behind one line. The run updates the vault's own bookkeeping, as every command that loads the vault does: the
seen state, a missing vault id in `config.json`, the seen keyring, and file modes it tightens. It writes nothing else.

**Limits.**

- It finds only values the vault holds: not a secret that was never stored, and not one already deleted (a deleted
  secret's values aren't fingerprinted any more, as for `redact`), so check before deleting a leaked secret.
- A stored value under 8 characters is found only as a whole word or number (`pin: 7139` yes, `ab7139cd` no).
- Backslash escapes are decoded in every file, once. Doubled single quotes and folded or block scalars are read only in
  YAML files (`.yaml`, `.yml`), and strings are decoded by a parser there and in the JSON family `check` already knows
  (`.json`, `.jsonc`, `.json5`, `.jsonl`, `.ndjson`, `.json-seq` anywhere in the name; JSON Lines line by line). Such a
  file that doesn't parse (JSON5 syntax, templates) or is over 4 MiB is reported `unreadable`, so a Helm chart's
  templates never pass: check the rendered output, or the values files alone. `.env`, `.toml`, XML and other formats
  are scanned as text, so their own escapes (XML's `&#97;`) aren't read.
- A file (Linux, macOS) whose name holds U+FFFD is reported `unreadable` (`couldn't be examined`), whatever its bytes,
  because tswap can't tell it from a name that isn't valid UTF-8.
- Git history isn't checked: a value committed once and removed later lives only in `objects`, where every committed
  version is kept compressed, and is found only by a history scanner. A value in an LFS-tracked file is found in its
  working-tree copy, not in `.git/lfs`.
- Base64 split over several lines (a wrapped certificate) is found inside a YAML or JSON string, but elsewhere only on
  one line (the base64 variant is a single string).
- A value whose white space differs from the file's (a one-line value wrapped over lines, a multi-line value written on
  one line) is found in YAML and JSON scalars, but elsewhere only where the file's text equals the stored value's
  white-space-stripped form exactly.
- No URL (percent) encoding, hex or other encoding beyond the matcher's variants (base64, base64url, white space
  stripped, NFC/NFD, line-ending forms).
- Records fingerprinted by an older variant set are matched with the variants they have (a note says so, and the run
  can still exit 0): `sudo tswap vault reindex` adds the rest.
- Archives, databases and other binary files are read as text: a value stored compressed or in a binary encoding isn't
  found.
- Comments in YAML and JSON are scanned as raw text (they have no escapes).
- A file over 16 MiB is reported, never searched. A file in a legacy encoding (UTF-16 or UTF-32 without a byte order
  mark, Latin-1) is read as UTF-8, so a non-ASCII value, or any value in a UTF-16 file without a byte order mark, isn't
  found. A file swapped for a FIFO between the listing and the read makes the run wait; one swapped for a link is read
  through it.
- File names aren't searched, and are printed as they are.
- A marker or secret name that is only part of a stored value (one word of a passphrase, a piece of a longer value)
  isn't a stored value, so it prints as it is; a whole stored value inside a name is redacted.
- A large tree (`node_modules`) takes time: name a narrower path when you can.

Passing it is **necessary, not sufficient**, before an agent reads files that `extract` left plaintext in.

### `check --plaintext` in older versions

tswap 0.3.x, and every build before this one, ignores `--plaintext` and any other argument after the path. Put
`--plaintext` before the path, as the usage line does: an older build then fails with `Path not found: --plaintext`
(exit 1). Written after the path (`check <path> --plaintext`), an older build runs plain `check` and can exit 0 over a
file full of plaintext (it prints `No # tswap: markers found.`). A caller must confirm it ran the new check: the text
output ends with a `Scanned N file(s) …` line, and the `--json` output has a `scanned` member; without them, the check
didn't run.

## Fields: plain data next to a secret

Fields are bundled storage for convenience: everything about a credential is kept in one place next to its
secret (the username, the URL, where the value is used, where its master copy lives, how to rotate it). They are
plain, visible data, not a second kind of secret and not a way into commands. `field show` prints them, nothing
redacts them, nothing burns them, and no command substitutes them: `run` refuses any `{{NAME.anything}}` token,
and `run … {{@file}}` and `apply` refuse any `# tswap: NAME.anything` marker, instead of filling in NAME's value
(`'{{db.url}}' is a field: fields aren't substituted into commands. Read it with 'tswap field show db' and write
the value into the command.`). Setting, removing and showing fields needs no sudo; `field adopt` needs it
([the sudo table](#which-commands-need-sudo)).

```bash
# key=value, repeatable: for people, quick changes and voice through an agent
tswap create grafana-admin 32 --field username=admin --field source=generated:tswap
tswap field set opnsense-root url=https://192.168.1.1 kind=password --by owner
tswap field unset opnsense-root url

# JSON: for agents, files and longer or multi-line values
tswap create grafana-admin 32 --fields '{"username": "admin", "source": "generated:tswap"}'
printf '%s' "$TOKEN" | tswap ingest cloudflare-ddns --fields '{"kind": "api-key", "source": "external:cloudflare"}'
tswap field set opnsense-root @fields.json

tswap field show opnsense-root              # one line per field, each value a JSON string
tswap field show opnsense-root --json       # one JSON object of the fields: the form for agents
tswap field show opnsense-root --history    # each field's last changes, removed fields included
```

- **Only the fields given change**, like an object initialiser; every other field keeps its value. A `field set` of
  the value a field already holds changes nothing, unless it gives a `--by` label other than the field's: then the
  label changes, with one history entry (since 0.4.1, #545). In JSON,
  `null` removes a field (`{"url": null}`); in the key=value form only `field unset` removes one, and an empty
  `FIELD=` is refused. key=value splits at the first `=`, so a value may contain `=`; a value with a line break
  needs JSON. JSON is one flat object whose values are strings or `null` (anything else, or a key given twice, is
  refused naming the key); `@FILE` reads it from a file, never from stdin. One form per call: `--field` and
  `--fields` (or key=value and JSON in `field set`) together are refused.
- **The value commands** `create`, `ingest`, `ingest --rotate`, `rotate` and `sudo tswap add` take
  `--field FIELD=VALUE` (repeatable) or `--fields JSON|@FILE`, and `--by LABEL`: the value and the fields land in
  one record write. All or nothing: every name, value, format, cap and the check below is done first, and if
  anything is refused nothing is written, the value included. Without `--field`/`--fields` they write the value
  alone and keep the fields as they are (`burn` and `restore` keep them too).
- **Names** are `[a-z0-9_-]`, 1-64 characters. **Values** are stored in Unicode NFC form, at most 4096
  characters; line feeds are allowed, other control characters, format characters (bidi overrides, zero-width
  characters), surrogates and private-use characters are refused naming the field and the code point. A secret
  holds at most 64 live fields and 64 KiB of encoded fields (removed-field markers count towards the bytes). A
  merged copy may be over a cap ([multi-machine.md](multi-machine.md#the-merge-rules)); then only a write that
  shrinks it (`field unset`, or shorter values) is accepted. `field unset` brings a secret back under the 64-field
  cap, but frees few bytes: a removed field's marker keeps its history, so over 64 KiB only shorter values help.
- **Well-known fields**, checked when set:

  | Field | Meaning | Format |
  |---|---|---|
  | `consumers` | where the value is used | one entry per line, free text; conventions `k8s:<ns>/<secret>#<key>`, `file:<repo>/<path>`, `chargehand:<setting>`, `external:<system>` |
  | `source` | where the master copy lives, or who manages it | free text; conventions `generated:tswap`, `bitwarden[:<item>]`, `managed:<system>`, `external:<system>[/<id>]` |
  | `kind` | what the value is | one of `password`, `token`, `api-key`, `private-key`, `certificate`, `connection-string`, `other` |
  | `expires` | when the value stops working | `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` (UTC with `Z`), nothing else |
  | `rotate` | how to rotate it | free text, may be several lines |
  | `plain-type` | the value's YAML scalar type, for `:plain` markers ([Marker words](#plain-type)) | `<YAML 1.2 type>/<YAML 1.1 type>`: `str`, `int`, `float`, and `timestamp` in the 1.1 part, such as `int/int` or `str/str`. `create` and `rotate` generate by it: `int/int` digits never led by `0`, 1-15 long (default 15); `str/str` a letter, then letters and digits, 8-4096 long (default 32; `rotate` without a length keeps the current value's length); any other type is refused. `ingest --rotate`, `add`, `import` and `restore` store a value that can't be written unquoted as that type, with a warning; `ingest` of a new secret and `field set` check only the field's form; `vault merge` copies it unchecked |

  `username`, `url`, `host` and `port` are conventions, not checked.
- **No secret in a field.** Every value is checked against the fingerprints of every stored value (every retained
  version of every live secret, burned ones included, and every value a merge set aside; no value is decrypted), and with a value command also against
  the value of that call. A value that contains one is refused without naming which secret (`field adopt`, under
  sudo, names them):
  `Refused: the value for 'NAME.FIELD' contains a stored secret value. Fields are visible; a secret never goes in
  one.` A value of 20 or more characters from the base64 or hex alphabet with no space is written with a warning
  on stderr asking whether it is a secret. The check's limits:
  [security-model.md](security-model.md#fields-plain-visible-data).
- **A new value already in a field.** `add`, `ingest`, `ingest --rotate` and `rotate` warn on stderr, naming each
  `NAME.FIELD` (never the value) that contains the value they just wrote, **only when the same call gives
  `--field` or `--fields`**: without them a value write reads only its own record, no other record's fields, so it
  can't look. (`field set` refuses the other direction, a field holding a stored value, in every case.)
- **Not before the reindex.** A field write that sets a value (`field set`, `field adopt`, or a value command with
  `--field`/`--fields`) on a vault where records have no fingerprints yet (format 2) is refused before anything is
  written, as `redact` is: the check above can't see a value without fingerprints. `field unset` sets no value, so
  it works there. Run `sudo tswap vault reindex`
  once ([above](#fingerprints-format-2-records-and-vault-reindex)). `field show` keeps working. A classic vault's
  field commands refuse, like every other command there, and point to `sudo tswap migrate --to-records`.
- **`field show`** prints the live fields, each value as a JSON string (quoted, escaped), so a value can't pass as
  tswap's own text; `--json` prints one JSON object of the same shape `field set` takes, so show, edit and set
  round-trip. `--history` adds each field's current state and the 5 states before it, newest first, each with
  the UTC time, the operating-system user (the invoking user under sudo; `DOMAIN\user` on Windows), whether it
  ran elevated and with a terminal, the
  `--by` label and the machine (origin id). It lists **removed fields too**, marked `(removed)`, with who removed
  them and when; plain `show` lists live fields only. The user name is what that machine reports and `--by` is
  self-asserted: a history, not an authentication. `--json --history` adds the same under `history`.
- **`sudo tswap field adopt NAME FIELD --from SECRET [NAME FIELD --from SECRET]…`** copies SECRET's current value
  (burned or not: the main case is a username once stored as a secret) into the field `NAME.FIELD`, then deletes
  SECRET, in one commit. Several `NAME FIELD --from SECRET` groups are adopted and deleted in the same commit: the
  way to adopt one value held by several secrets (one username for two services), which one group at a time would
  refuse. It refuses when SECRET is NAME, when either doesn't exist, when `NAME.FIELD` has a value already (unset it
  first), when SECRET has fields of its own (move them first), when a SECRET or a `NAME.FIELD` is named twice or a
  SECRET is another group's NAME, and when a live secret the command doesn't adopt holds the same value; that
  refusal names those secrets (it runs under sudo, where `get` shows any value). Every check runs before anything
  is written. It is the one deliberate path from secret to visible; no refusal prints the value.
- `field set`, `unset` and `show` on a name that doesn't exist, or was deleted, refuse (`No secret 'NAME'.`).
  Deleting a secret drops its fields; a secret created again under that name starts with none.
- `export` carries each secret's current fields (no history, no removed fields); see the
  [export note](security-model.md#a-shared-vault-folder-what-a-sync-provider-sees-and-what-isnt-detected) on a
  field removed after an export. `import` applies no caps, as a merge doesn't: a secret a merge left over 64 fields
  or 64 KiB is restored with every field, and afterwards accepts only writes that shrink it.

## Values a merge set aside

Since 0.3.3 a merge keeps a value it would have thrown away (#312). When two machines change one secret before
their copies meet (both rotate `db-pw` offline, say), the later write wins, as before; the other value is no longer
lost but **set aside** in the record, sealed under its own version and never decrypted by a merge, so a service
already updated with it can still be reached. Every merge does this: a sync-conflict copy folded on load and
`sudo tswap vault merge` alike ([the merge rules](multi-machine.md#the-merge-rules)).

**When a value is kept.** A copy's current value is set aside when the merged record neither holds it (as its current
or previous value) nor knows that it was replaced on purpose: each record now carries a short list of the versions
its writers knowingly replaced or dropped, so a copy that is simply behind (a laptop off for a week, an old USB copy)
is not a conflict. A value someone dropped (`--clear`, `restore --discarded` or `delete`, below) doesn't come back
from a copy that still holds it; only an older file put back from before the drop, a stale copy after 64 later drops
on that secret, or a merge done by an older tswap can bring it back, and then tswap warns about it again. Three cases
are still missed, with no warning, as before this release:

- a record whose list an older tswap wrote (or none at all): a concurrent value stamped before the winner's
  previous value is dropped;
- a record this release first wrote over such an older one: a concurrent value stamped before that first write is
  dropped;
- past the list's 64 stamps (a secret rotated or dropped more than 64 times since): a copy more than 64 rotations
  stale may be kept or dropped, depending on the order its copies merge in.

**The warning.** A command that uses or changes a secret with a set-aside value prints one line per such value on
stderr, naming the machines and times, never a value:

```
⚠ sync-conflict-test: two machines changed its value at the same time. The value machine 5d918462 (this machine) wrote at 2026-11-14T16:20:16Z was replaced by the one machine c7cad1d5 wrote at 2026-11-14T16:20:20Z. tswap kept the replaced value. If a service was updated with it, see 'tswap conflicts sync-conflict-test'.
```

(Other forms: the value was "set aside by a merge; the current value is …" when the record moved on since; "it was
deleted while machine … changed its value" for a deleted secret; "may be from before 'x' was deleted or created again
elsewhere" for an earlier-life value, below.) `run`, `totp`, `get`, `apply`, `field show`, `rotate`, `ingest`, `add`,
`import`, `restore`, `burn` and `field set`/`unset` print it for the secrets they name (`{{x:discarded}}` counts as
naming `x`); `names`, `burned`, `list`, `check`, `redact` and `tocomment` print one summary line instead
(`⚠ 1 secret has a value a merge set aside: x. See 'tswap conflicts'.`); a load that sets a value aside warns on
every command. `names` marks such a secret `[CONFLICT]` (`names --json`: `"conflict": true`).

**Until the next write, the merge is in memory only.** A command that only reads (`get`, `run`, `names`, `conflicts` and
the like) folds a sync-conflict copy in memory: until a write of that secret puts the merge in the record, the
set-aside value is still in whichever of the record's files lost, the main file or a `<hash>.sync-conflict-…` copy, and
another holds the current value (or the delete, for a deleted secret). Its warning then ends with `(the merge is in
memory only until 'x' is next written; don't delete any of its files)`. Keep the main file and every conflicted copy,
and don't let a sync tool clean up the copies, until that write: any
rotation, `sudo tswap vault reindex`, or `tswap conflicts --ack x` when it has an open value to acknowledge (with none it
writes nothing; then rotate or reindex).

**`tswap conflicts`** (no sudo) lists them, without the values, one block per secret:

```
sync-conflict-test
  current    2026-11-14T16:20:20Z  machine c7cad1d5
  discarded  2026-11-14T16:20:16Z  machine 5d918462 (this machine)  stamp 1794673216219.0@5d918462  (open)

1 open conflict.
  Use it once:  tswap run … '{{sync-conflict-test:discarded}}'
  Put it back:  sudo tswap restore sync-conflict-test --discarded
  Keep it, stop the warning:  tswap conflicts --ack sync-conflict-test
  Drop it:      sudo tswap conflicts --clear sync-conflict-test
```

With more than one secret listed the hint lines say `NAME`. A deleted secret's block is headed `x (deleted)`, with no
`current` line. The status is `(open)`, `(open on this machine; acknowledged on machine … at …)`,
`(acknowledged …, machine …[, by LABEL])` or `(open: its retirement may have been forgotten)` (below); a burned value
shows `[BURNED <time>: <reason>]`, one without fingerprints `[not fingerprinted]`. **Silent values** are listed but
never warned about or counted as open, and get no status: one equal to the current value
(` (same value as the current value)`), one that is (or equals) the previous value
(` (same value as the previous value)`), and one a writer that held it replaced on purpose
(` (replaced knowingly by a later value)`). `tswap conflicts NAME` lists one secret (`Secret 'x' not found`, exit 1,
when it has no record, or is deleted and holds none); `--json` gives the same as one object (stamps in full, `"open"`
false for a silent value). `conflicts` exits 1 whenever it had to leave a record out (one it can't read, or one
whose list a newer tswap wrote, below), with `No value conflicts in the records this tswap could read; see the warnings
above.` when nothing else is listed, so a script can rely on exit 0 meaning every record was listed. None of its
modes decrypts a value section; a record with a format 2 file is decoded whole to read its names and states, its values
wiped unused, as `names` does.

- **`tswap conflicts --ack NAME [--stamp S] [--by LABEL]`** (no sudo) keeps the values and stops their warning on
  every machine but the one that wrote the value, which needs its own acknowledgement (until then it shows
  `(open on this machine; …)`): `✓ Acknowledged 1 value of 'x' that a merge set aside. It is kept
  until 'sudo tswap conflicts --clear x' or 'sudo tswap restore x --discarded'.` A record keeps the 8 newest
  acknowledgements. `--by` is a label as for fields (at most 64 characters, and 255 bytes in UTF-8).
- **`sudo tswap conflicts --clear NAME [--stamp S]`** drops them, for good. Its output ends: "A machine that still
  holds this value as its current value (it hasn't merged yet) loses it too, with no warning there: check
  'tswap conflicts x --json' on each machine before clearing. If that machine rotates first, it keeps the value as
  its previous value until its next rotation after that."
- **`sudo tswap restore NAME --discarded [--stamp S]`** makes the set-aside value the current value again (a new
  version; the value it replaced becomes the previous one), also for a deleted secret, which is then back.
- **`--stamp S`** names one value when a secret holds several: `<ms>.<logical>@<8 hex digits>` as `conflicts`
  prints it, or `@<32 hex digits>` as `--json` shows it. A value whose stamp prints with a minus sign (only a damaged
  or planted record has one) can't be named with `--stamp`: acknowledge or drop it without `--stamp` (every value of
  that secret), or put it back with `restore --discarded` when it is the only one.

**Using one: `{{name:discarded}}`.** In `run` (an argument, `--env` or a `{{@file}}`'s `# tswap: name:discarded`
marker) and `sudo tswap apply`, it gives the one value a merge set aside for that secret, treated as `{{name}}` treats
a value: an otpauth URI gives its current code; there is no `{{name:discarded:totp}}`, so a discarded bare Base32
seed is handed out as its text (store TOTP seeds as otpauth URIs). It is refused, naming the reason, when the secret
holds no such value, several (put one back with `restore --discarded --stamp`), or only an earlier-life one, and on a
deleted secret. `run` also prints the secret's warning above. `check` reports `Missing` for a `# tswap:
name:discarded` marker when the secret holds no such value, but doesn't test which one a token would use, so a secret
holding several, or only an earlier-life one, passes it. `tocomment` never writes a `:discarded` marker (below).

**Masking.** `run` and `redact` mask a set-aside value like any other stored value, as `[REDACTED: x:discarded]`; a
value another secret `y` also holds is masked as `[REDACTED: y]`. The broker masks only the secret it serves
([broker threat model](broker-threat-model.md#redaction-is-best-effort)). A value set aside without fingerprints (from a
copy that had none) makes its record "not fingerprinted": `redact` and `tocomment` refuse, `run`
warns, and `field set` with a value, a value write with `--field`/`--fields` and `field adopt` refuse vault-wide,
until `sudo tswap vault reindex` fills them (or, for a section that won't open, until
`sudo tswap conflicts --clear x` drops it). A value write of that secret fills its own. `field set` refuses a field
holding a set-aside value, as for any stored value; `field adopt` names the holder `x:discarded`, and refuses a
SECRET that holds set-aside values (`see 'tswap conflicts <secret>', then clear or restore them before adopting it`).

**`tocomment`** leaves a set-aside value in a file as it is, writes no marker for it, and warns:
`Warning: line N: the value of 'x:discarded' (or an encoded form of it) was left in place: it is a value a merge set
aside, and tocomment writes no marker for one. If it is the secret there, move it out by hand; see 'tswap conflicts
x'.` Move it out by hand. Its exit code stays 0, and a file holding only such a value ends with `File unchanged.`
(no longer `No secrets found.`), so the stderr warning, not the exit code, is the signal: a script must not read
success as "the file holds nothing from the vault".

**Caps.** A record keeps at most 64 set-aside values and 256 KiB of them (enough for one value of the longest length
tswap ingests, 65,536 characters). A write that would store more is refused with a text that says so, writing
nothing. `--clear` and `restore --discarded` are exempt from both caps, since each only shrinks the list, so a record
a merge grew past a cap can stay past it after them until enough values are dropped; meanwhile a `burn` of it is
refused by the 256 KiB cap (`burn` is exempt from the count only), and value, field and `--ack` writes by either cap,
while `--clear`, `restore --discarded` and `delete` still write. The warning that a value version "was kept as it is
without fingerprints" can print before a write is refused, by a cap or because a newer tswap wrote the record's list
(below); nothing is written then.

**Burning a set-aside value.** There is no burn of one in place: put it back, burn it, then put the other value back
(`sudo tswap restore x --discarded`, `tswap burn x "<reason>"`, `sudo tswap restore x`). `run` and `apply` warn when
`{{x:discarded}}` names a burned one and say to drop it with `sudo tswap conflicts --clear x` once nothing uses it.

**Deleting.** `delete` drops a secret's set-aside values with it and says so (`It also dropped 1 value set aside by a
merge; it can no longer be restored.`). A record keeps its last 64 drops; past that, a stale copy still holding an
older one can bring it back, shown as open (`(open: its retirement may have been forgotten)`), and an acknowledgement
can't quieten it: drop it again or put it back.

**Earlier lives.** A value set aside from before the secret was deleted and created again elsewhere is an
earlier-life value: only `sudo tswap restore x --discarded` brings it back, `{{x:discarded}}` refuses it, and the
texts say it "may be from before 'x' was deleted or created again elsewhere": tswap can't tell a delete from two
machines creating the name at once, so both are refused. A record with no fields list (re-created by v0.3.0, or
written in a format 2 folder by a build before 0.3.3) can't tell them apart: every value set aside on it counts as
current-life, so there `{{x:discarded}}` can hand out a value from the deleted life without sudo.

**A newer tswap's list.** On a record whose list a newer tswap wrote, this one keeps it as it is but can't list, use
or mask its set-aside values (a load warning says so): `conflicts` says so and exits 1, `{{x:discarded}}` refuses,
`check` reports `Missing`, and `redact` and `run` don't mask them; a write that would have to change that list (a
value write, `delete`, `--ack`, `--clear`, `restore --discarded`) is refused (`… Upgrade tswap on this machine.
Nothing was written.`), and so is a `burn` or field write that would lose it.

**`export`** leaves set-aside values out, and warns, naming the secrets (`x (deleted)` for a deleted one): `Warning: 1
secret has a value a merge set aside (x); this export doesn't include it, nor the record's lineage of dropped values,
so after an import a value dropped earlier can come back from a stale copy. Restore or clear it first if it matters.`
It doesn't name a record whose list a newer tswap wrote (the load warning above covers it). An export made by v0.3.2
or older leaves them out too, with no warning (it has no such code).

Older machines: a 0.3.x tswap still drops such values in its own merges, and an older `check` reads a `:discarded`
marker as the plain name: [mixed versions](multi-machine.md#the-merge-rules).

## Rolled-back records and slots

Each machine remembers, in its own config folder, the newest state of every record and every keyring slot it has
read (`seen-records-<16 hex>.json`, `seen-keyring-<16 hex>`). When a record file goes back to an older copy (a sync
tool's "restore previous version", a backup put back, a stale copy, or someone with access to the vault folder), the
next command that reads it warns: `⚠ Record 3f2a…c9 (secret 'x') is older than the copy this machine saw on …`, or, for
a record file that is gone, `⚠ Record <64 hex>, which this machine saw on …, is missing from the vault folder`. Two or
more such records in one listing give one summary line. A value a merge set aside that went missing, lost its burn, or
came back after it was dropped is a `⚠ x: …` line of its own. If a sync is in progress, wait for it to finish and run
the command again.

Changes to a rolled-back record are refused (`Refused: the record of 'x' is older than the copy this machine saw …`)
until it is repaired, except `burn` (a compromised value is always marked) and `vault merge` (it is the repair). The
three repairs:

- `sudo tswap vault merge <a newer copy>`: fold in a copy of the vault folder that still has the newer file;
- `sudo tswap vault accept-rollback x` (or `--file <64 hex>` for a missing record, `--all` for every one): keep the
  record as it now is, on this machine only;
- `sudo tswap vault restore-slots`: put back keyring slots this machine saw that the vault folder's keyring lost (it
  shows each slot's fingerprint first and needs no unlock).

A rolled-back record that also holds as many values a merge set aside as a record can store is repaired in this order:
`sudo tswap vault accept-rollback x`, then `sudo tswap conflicts --clear x`, then `sudo tswap vault merge <a newer
copy>` if one exists. See [When a file goes back](multi-machine.md#when-a-file-goes-back) for what is detected and what
isn't.

## Commands

`sudo tswap add <name>` stores the value exactly as it was typed or piped. When the value ends in
whitespace (or is only whitespace) it prints one warning line on stderr after its success line, also
when the value was already stored: such a value is usually a paste mistake, and `run` can't always
mask it ([what `run` masks](security-model.md#what-run-masks)). The line names the secret and the
reason only, never the value, its length or which whitespace, and the exit code doesn't change.
(`ingest` trims trailing whitespace, and refuses an input of whitespace only.)

`ingest` (and every other command that reads piped text) reads stdin as UTF-8 on every OS; a leading UTF-8 BOM is
ignored, and a UTF-16 or UTF-32 BOM switches to that encoding (Windows PowerShell 5.1 sends UTF-16 when
`$OutputEncoding` is Unicode); input that isn't valid in the encoding in force is refused and nothing is stored.
Windows PowerShell 5.1 pipes text to programs as ASCII by default (é arrives as `?`, which tswap can't detect): set
`$OutputEncoding = [System.Text.UTF8Encoding]::new($false)` first, or use PowerShell 7, which pipes UTF-8.

On Windows, `get` and `apply` write UTF-8 (without a BOM, except that `apply` keeps the file's UTF-8 one) when their output is redirected to a file or pipe, whatever the
console code page; their messages on stderr stay in the console's code page. In cmd, `tswap get n > f` and
`tswap get n | other-program` carry the value's exact UTF-8 bytes (the receiving program must read UTF-8; `clip` and
tools that assume the OEM code page don't). PowerShell (Windows PowerShell 5.1 and PowerShell 7) decodes a program's
output with `[Console]::OutputEncoding`, the OEM code page by default: before capturing it (`$v = tswap get n`) or
piping `get` or `apply` into a cmdlet, run `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)`.
Piping into another program in Windows PowerShell 5.1 (and PowerShell 7.0 to 7.3) re-encodes with `$OutputEncoding`,
ASCII in 5.1: also set `$OutputEncoding = [System.Text.UTF8Encoding]::new($false)`, or use `cmd /c "tswap get n | …"`,
or PowerShell 7.4 or later, which passes a program's bytes unchanged through `|` to another program and through `>`
to a file. Windows PowerShell 5.1's `>` re-encodes what it decoded as UTF-16: use `cmd /c "tswap get n > f"` or
PowerShell 7.4 or later to write the file as tswap wrote it, and read a written file back in 5.1 with
`Get-Content -Encoding UTF8 f` (5.1 reads a file without a BOM as ANSI).

`add`, `ingest`, `ingest --rotate`, `create` and `rotate` also print one warning line on stderr after
their success line (in `add`, after the whitespace warning) when the value they store is shorter than
8 characters: for `add` the typed or piped value (also when it was already stored), for `ingest` the
value after trimming, for `create` and `rotate` the generated value (exactly the length asked for; the
default 32 never warns). `run`, `redact` and `tocomment` hide a value this short only where it stands
as a whole word or number, not inside a longer one, so a secret this short can show unmasked there
([what `run` masks](security-model.md#what-run-masks)); a username, a port or a setting belongs in a
field of the secret it belongs to. The line names the secret and the reason only, never the value or its length; the command
still succeeds and its exit code doesn't change. `restore`, `import`, `vault merge` and `migrate` write
values that were already stored and don't warn.

`import` skips a name in the file that isn't a secret name (1 to 64 letters, digits, `_` and `-`), with a line saying so.
Before 0.4.1 it didn't check names. If your vault holds such a name, `names --json` shows it exactly (other listings print
`?` for its odd characters) and `delete` still takes it.

<!-- BEGIN GENERATED: commands (TswapTests/Docs/CommandReference.cs) -->

### init

```
tswap init [--yubikey|--fido2 [--serial <n>]|--tpm|--secure-enclave --with-touch|--no-touch] [--password|--no-password] [--no-recovery|--recovery-key-out <file>] [--folder <dir>] | init --vault-dir <shared folder>
```

Create a record vault (one file per secret, shareable by sync tools) in \<config dir\>/vault, or in --folder \<dir\> (absent or empty, e.g. a sync folder). At a terminal, plain init is a guided setup: it lists this machine's YubiKeys and other security keys, and TPM or Secure Enclave, makes a slot for each one you pick, and shows how to add other machines. Without a terminal, name the slot: --yubikey (one YubiKey; add keys with 'slot add --yubikey'), --tpm (Windows/Linux) or --secure-enclave (macOS; needs --with-touch, Touch ID or password on every unlock, or --no-touch: no prompt, read its warning). --fido2 names the slot too but still needs a terminal: one security key's FIDO2 credential (any brand with hmac-secret and a FIDO2 PIN; on Linux and macOS other brands than YubiKeys need libfido2), its PIN typed at the terminal and a touch on every unlock (--serial picks a YubiKey by its serial on Linux and macOS). Plus a recovery slot unless --no-recovery; its key is printed once, and when stdout is not a terminal init refuses unless --recovery-key-out \<file\> names a new file for it (readable by you only; never overwritten). --password gives the slot a vault password (asked for on a terminal when neither --password nor --no-password is given). --vault-dir joins a folder another machine shares

### slot

```
sudo tswap slot request [--tpm|--secure-enclave --with-touch|--no-touch] [--password|--no-password] [--vault-dir <folder>] <file> | slot approve <request-file> <approve-file> | slot approve - - | slot approve --staged <id> --expect <sha256-hex> | slot accept <file> [--receipt <file>] [--vault-dir <shared folder>] | slot merge <receipt> [--yes] | slot merge - | slot merge --staged <id> --expect <sha256-hex> | slot enrol --via <user@host> [--tpm|--secure-enclave --with-touch|--no-touch] [--password|--no-password] [--vault-dir <folder>] [--remote-tswap <path>] [--no-remote-sudo] [--fresh] [--batch] | slot stage <id> put request|receipt | slot stage <id> get approve | slot stage <id> clean | slot add --tpm [--password|--no-password] | slot add --secure-enclave --with-touch|--no-touch [--password|--no-password] | slot add --fido2 [--serial <n>] | slot add --yubikey (approve, merge and add take --recovery-key-stdin)
```

Enrol another machine into a keyring vault via hand-carried files (request, approve, accept, merge), or in one command run on the new machine over SSH (slot enrol --via \<user@host\>: request and accept there, approve and merge on the machine that opens the vault, under its sudo on a terminal of their own, so sudo and the vault may ask for a password there; it needs a terminal here, and --batch runs it without one, under sudo -n with no prompt on the host; --remote-tswap names tswap's path there, --no-remote-sudo drops sudo, --fresh starts a new enrolment instead of continuing a kept one; for a person, never an agent), or add this machine's TPM or Secure Enclave (--tpm, --secure-enclave with --with-touch or --no-touch; it then opens the vault on this machine) or a plugged-in YubiKey or other security key to this machine's keyring as its own slot (--yubikey: a YubiKey's OTP challenge-response; --fido2: a FIDO2 credential on a key of any brand, its PIN and a touch on every unlock, read at the terminal; --serial picks a YubiKey by its serial on Linux and macOS); slot request --secure-enclave and slot add --secure-enclave need --with-touch (Touch ID or password on every unlock) or --no-touch (no prompt; read its warning). A '-' file is stdin or stdout: slot approve - - reads the request from stdin and writes the approve file to stdout (every other line goes to stderr), as do slot approve - \<approve-file\> and slot approve \<request-file\> - for one of the two, and slot merge - reads the receipt from stdin. slot stage \<id\> put|get|clean (no sudo, refused under sudo; run by slot enrol) moves the enrolment files between an SSH session and the host's staging folder (\<config dir\>/enrol-staged/\<id\>), and slot approve --staged \<id\> --expect \<sha256-hex\> and slot merge --staged \<id\> --expect \<sha256-hex\> read the staged file, refusing one whose SHA-256 isn't the one given

### migrate

```
tswap migrate [--to-records [--vault-dir <dir>]]
```

Guide to upgrade slots for touch requirement; --to-records (sudo) converts the vault to one file per secret, shareable by sync tools

### create

```
tswap create <name> [len] [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]
```

Generate random secret (no display); --field (repeatable) or --fields sets plain fields in the same write, --by labels that change

### ingest

```
tswap ingest [--rotate] <name> [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]
```

Pipe secret from stdin (no display); --rotate replaces an existing one (sudo unless it is burned); --field (repeatable) or --fields sets plain fields in the same write, --by labels that change

### rotate

```
tswap rotate <name> [len] [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]
```

Replace a secret with a new random value (no display); sudo unless it is burned; --field (repeatable) or --fields sets plain fields in the same write, --by labels that change

### names

```
tswap names [<pattern>...] [--json]
```

List secret names (no values); with patterns, only the names matching one of them (\* any characters, ? one character, case ignored; quote them; a pattern can't start with '-', which tswap reads as an option: write '?-...' or '\*-...' for such names)

### slots

```
tswap slots [--ack]
```

List the vault's slots and what protects each one (--ack: acknowledge the YubiKeys' touch settings)

### yubikey

```
tswap yubikey setup (--touch|--no-touch) [--serial N] [--replace]
```

Prepare a YubiKey's slot 2 for challenge-response (a configured slot is overwritten only with --replace)

### agent

```
tswap agent <start [--timeout <d>]|serve [--foreground]|stop|status>
```

Hold the vault password in memory so commands need no prompt, like ssh-agent (run as the vault user, never with sudo)

### run

```
tswap run [--env NAME={{name}}]... [--] <cmd> [args...]
```

Execute with {{token}} and {{@file}} substitution; --env sets a secret in the command's environment instead of its arguments

### totp

```
tswap totp <name>
```

Print the current code of a TOTP secret (an otpauth://totp/ URI, or a Base32 seed) and how long it stays valid; the seed itself only with sudo get

### check

```
tswap check [--plaintext] <path> [--json]
```

Verify # tswap: markers in file/dir; --plaintext also finds stored values left in plain text

### redact

```
tswap redact <file>
```

Output file with secret values redacted

### tocomment

```
tswap tocomment <file> [--dry-run]
```

Replace inline secrets with # tswap: markers

### extract

```
tswap extract [--dry-run] [--json] [--prefix P] [--convert <ID,...|all|location> ...] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text> | extract rule set ptrace-check <setting> | extract rule move attach-setting <old> <new>
```

Find secrets in YAML and JSON files (never prints a value)

### apply

```
sudo tswap apply <file>
```

Print a file with # tswap: markers filled in (human use; agents: run … {{@file}})

### burn

```
tswap burn <name> [reason]
```

Mark a secret as burned

### burned

```
tswap burned [--json]
```

List all burned secrets

### conflicts

```
tswap conflicts [name] [--json] | conflicts --ack <name> [--stamp S] [--by LABEL] | conflicts --clear <name> [--stamp S]
```

List values a merge set aside, without the values; --ack quietens one, sudo --clear drops it

### field

```
tswap field set NAME <FIELD=VALUE…|JSON|@FILE> [--by LABEL] | field unset NAME FIELD… [--by LABEL] | field show NAME [--history] [--json] | field adopt NAME FIELD --from SECRET [NAME FIELD --from SECRET]…
```

Plain, visible fields on a secret (username, url, consumers, source, kind, expires, rotate, ...): never secret, never substituted into commands; sudo for adopt

### prompt

```
tswap prompt
```

Show AI agent instructions

### prompt-hash

```
tswap prompt-hash
```

Hash of agent instructions

### installscript

```
tswap installscript
```

Generate a platform install script (redirect to a file, review, then run)

### add

```
sudo tswap add <name> [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]
```

Add a secret (user-provided value); --field (repeatable) or --fields sets plain fields in the same write, --by labels that change

### get

```
sudo tswap get <name>
```

Get a secret value

### list

```
sudo tswap list
```

List all secrets (names and dates, no values)

### delete

```
sudo tswap delete <name>
```

Delete a secret

### restore

```
sudo tswap restore <name> [--discarded [--stamp S]]
```

Put back the value a rotation replaced, as a new version (record store)

### export

```
sudo tswap export <file>
```

Export all secrets to an encrypted backup

### import

```
sudo tswap import [--include-burned] <file>
```

Import secrets from an encrypted backup (burned secrets skipped by default)

### vault

```
sudo tswap vault merge <other-vault-dir> [--yes] (takes --recovery-key-stdin) | vault reindex | vault move <new-folder> [--yes] | vault accept-rollback <name>… [--file <64 hex>]… | vault accept-rollback --all | vault restore-slots [--yes]
```

Merge another copy of this record-store vault folder (scp/rsync/USB) into this one: keyring union, records by the merge rules; reindex: rewrite every record in record format 3 with fingerprints; move (no sudo): move this machine's vault folder (copied, checked, the old one kept renamed), e.g. out of the config folder before sharing it; accept-rollback: keep a rolled-back record as it now is, on this machine; restore-slots: put back keyring slots this machine saw that the vault folder's keyring lost

### recover

```
sudo tswap recover --yubikey|--tpm|--secure-enclave --with-touch|--no-touch [--password|--no-password] [--recovery-key-stdin]  (recovery key on stdin)
```

Break glass: open the vault with the recovery private key (piped on stdin) and enrol this machine's YubiKey, TPM or Secure Enclave as a new slot (--secure-enclave needs --with-touch or --no-touch)

### completion

```
tswap completion <bash|zsh|fish|powershell>
```

Print a shell completion script

### broker

```
tswap broker <serve|check|unlock|lock|status|forward|call|route|socket|template> ...
```

Credentials for containers that never hold them: HTTP routes, command templates and an ssh-agent (serve and check, and unlock|lock|status for a broker whose slot has the vault password, as the vault user; forward/call in the container; sudo for route|socket|template add|remove)

### version

```
tswap version
```

Print tswap's version (also: --version)

<!-- END GENERATED: commands -->

## `export` and `import` passphrases

Since 0.3.3 the passphrase is compared in Unicode normal form C (NFC), so an accented letter such as `é`
may be typed composed or decomposed, at `export` and at `import`, on any OS. An export made with an older
tswap imports whichever way such a letter is typed, unless its passphrase mixed both spellings when it
was made.

`export` refuses an empty passphrase. One shorter than 12 characters gets a warning on stderr (`Warning: this export
passphrase is shorter than 12 characters; a longer one is much harder to guess.`) and the export is still made: the
file holds every name and value, and the passphrase is all that protects it once it leaves the machine.

`import` refuses a file whose Argon2id settings are outside 19,456 to 262,144 KiB of memory, a time cost of 1 to 8
and a parallelism of 1 to 4, or whose salt isn't 16 to 64 bytes, before it derives anything: a crafted file can't
make it use memory or time without limit. Every export tswap has written is inside these. (A version 1 export
file, written by tswap 0.1, uses PBKDF2 with fixed settings and is not subject to these bounds.)

## Code that `run` refuses

Output redaction masks a value where it is printed as it is, or in a form tswap knows. Code can print it in any other form, so
`run` refuses a command that gives a shell or an interpreter code on its command line (`sh -c`, `python -c`, `tsx -e`) or
lets it read code from stdin. Put the code in a script and run that: `tswap run ./script.sh {{secret}}`. This guards against
accidents with the programs tswap knows; it is no sandbox. The list is in
[security-model.md](security-model.md), "Casual exfiltration via `run`".

What it refuses though it may be harmless, and what to write instead:

- **An option of a known interpreter that tswap doesn't list**, or an abbreviation of one. It may take the next word or run
  code. Spell it as the program's `--help` does. An option that prints or compiles the code, or runs it for every line of
  input (`coffee -p`, `groovy -n`), isn't listed.
- **A code or settings file named by an option** (`node --import`, `ts-node -P`, `bash --rcfile`, `R -f`) unless its path has only
  ASCII letters, digits, `.`, `_`, `/` and `-`. Rename the file, or load it from a script.
- **`php -d`** with a setting other than a few harmless ones (memory_limit, date.timezone, …). Put it in a php.ini and use
  `php -c`.
- **`irb`** in every form: it prints what each expression gives. Use `ruby script.rb`.
- **R:** a bare file name is no script to it: write `R -f x.R --args {{secret}}` or `Rscript x.R {{secret}}`. The script's own
  arguments go after `--args`, or after the script's name for `Rscript`: before that R splits a word at its spaces, so such a
  word is refused, and so is any option tswap doesn't list (`R -f x.R --mine`). `--debugger`, `--arch` and `R CMD` are refused, as they
  pick the program that runs. An option's value must be plain (`--encoding=latin1`).

## `run` and batch files

On Windows, `run` refuses to pass a secret to a batch file (`.cmd`, `.bat`) or to `cmd` when its value holds one of
`"` `&` `|` `<` `>` `^` `%` `!` `(` `)` or a line break: cmd.exe parses a batch file's arguments again, so such a value
can run as a command, and tswap's generated values often hold these characters. A batch file named anywhere in the
command counts, whatever program or position it is in (`timeout 5 deploy.cmd`, `pwsh deploy.cmd`, `wrapper.exe
deploy.cmd`, also a batch file's name passed as plain data), and so does a `{{@file}}` copy whose name or temporary
folder holds one. The message names the secret, never the value. Use a PowerShell script (`run powershell -File .\deploy.ps1 '{{name}}'`), or pass the value with `--env` (below) and read it in the
batch file with `setlocal EnableDelayedExpansion` as `!PW!`: [Passing secrets to scripts](scripts.md#cmd-and-batch-files).

## `run --env`

`tswap run --env PGPASSWORD={{db-pw}} -- psql -h db -U app` sets `PGPASSWORD` in the command's environment only
(not tswap's, not the calling shell's), so the value is not in its arguments; it is masked in the output like a
`{{name}}` in an argument. Give `--env NAME={{name}}` (or `--env=NAME={{name}}`) once per variable, at most 64, before
the command; an optional `--` ends them, and an `--env` after the command is the command's own argument. The value
is exactly one `{{name}}`, `{{name:previous}}`, `{{name:totp}}` or `{{name:discarded}}` token: a literal is refused (it isn't a secret, so set it in your
shell, where the command inherits it), and so is a `{{@file}}` (put that in the command). Refused names, compared
ignoring case: `PATH`, `PATHEXT`, `LC_ALL`, `PWD`, `LD_*`, `DYLD_*`, `ComSpec`, `PSModulePath`, and the names and
prefixes the broker's command templates refuse because they can make a program run code or load files they name
(`BASH_ENV`, `GIT_SSH_COMMAND`, `PAGER`, `HOME`, `PYTHON*`, `NODE_*`, `JAVA*`, `XDG_*`, …;
[BROKER.md](BROKER.md#secrets-reach-the-child-through-env-or-a-read-only-file-only)). That knowingly includes
harmless ones such as `NODE_ENV`, `JAVA_HOME` or the `XDG_*` folders: set those in your shell too.

What it protects against: other local users and command-line logging. On Linux every local user can read a
running process's arguments in `/proc/<pid>/cmdline` unless `/proc` is mounted with `hidepid`; its environment only
the same user and root ([who can read what](security-model.md#who-can-read-a-secret-run-hands-to-a-command)). It
gains nothing against the agent itself, which runs as the same user as the command. On a machine with several users,
mount `/proc` with `hidepid=invisible,gid=<group>`, which hides one user's processes from the others (also for tools
that take a secret only as an argument); the broker's vault user needs that group
([broker threat model](broker-threat-model.md#limits-of-the-identity-check)).

## TOTP secrets

Since 0.3.3 tswap hands out a TOTP secret's current code, never its seed, wherever it gives a value without sudo
(#374).

**Recognition.** A value that contains `otpauth:` anywhere (case ignored) is an otpauth record. So is a value that
contains `otpauth-migration:` (an authenticator's export link, such as Google Authenticator's "Transfer accounts" QR
code, which holds the seeds of several accounts): it is refused wherever tswap gives a value or a code (`run`, `apply`,
`totp`, the broker), with or without sudo; only `sudo tswap get` and `sudo tswap export` show it, and its payload is
never read. Store each account's `otpauth://totp/` URI on its own. An `otpauth://totp/` URI whose label or issuer
holds `otpauth-migration:` is refused too (percent-encode it). Recognition is
generous and the parse strict: an otpauth record that isn't a clean, usable `otpauth://totp/` URI is refused wherever
a code or a value would be given without sudo, and is never passed on as itself. That includes a value that only
mentions a URI among other text (a labelled paste, a note), and a URI followed by more: after trimming white space at
both ends, a value with a control character anywhere (a line break, a tab), a second `otpauth:` or raw white space outside
the `secret` value (a space, a no-break space, any Unicode space or line separator; RFC 3986 allows none) is refused, so a replacement URI or notes pasted after the first URI never
give the first URI's code. Percent-encode any white space in the label or issuer (a space as `%20`); a space in the secret gets its own refusal
(below). **Store the URI alone.** A bare Base32 seed is never
recognised, since any random value may be Base32.

**Tokens and markers.**

| Form | An otpauth URI | A bare Base32 seed | Any other value |
|---|---|---|---|
| `{{name}}`, `# tswap: name`, `--env N={{name}}` | its current code | the stored text, as any value | the value |
| `{{name:previous}}`, `# tswap: name:previous` | the code of the seed the last rotation replaced | the stored text | the value |
| `{{name:totp}}`, `# tswap: name:totp` | its current code | its current code (SHA1, 6 digits, 30 s) | refused |
| `{{name:discarded}}`, `# tswap: name:discarded` | its current code | the stored text | the value |

So a bare seed gives a code only through `{{name:totp}}` (and `tswap totp`), and `{{name}}` still hands it out: store
seeds as URIs. There is one suffix at most: `{{name:previous:totp}}` and `{{name:discarded:totp}}` are not tokens, so the previous
value of a secret stored as a bare seed, and a value a merge set aside of one
([`:discarded`](#values-a-merge-set-aside): the one value a merge set aside, treated as `{{name}}` treats a value),
can't give a code. One command reads the clock once, so `{{x}}`, `{{x:totp}}` and a marker of
`x` in one `run` get the same code. `sudo tswap apply` fills markers exactly as `run`'s `{{@file}}` does (codes);
the seed itself only ever comes from `sudo tswap get <name>`. A code filled into a `{{@file}}` copy expires within
one period: codes belong in arguments or `--env`, at the moment they are used. `check` reports `Ok` for a
`# tswap: name:totp` marker from metadata, without testing the seed.

**`tswap totp <name>`** (no sudo) prints the code alone on stdout, so `code=$(tswap totp x)` captures exactly the code,
and on stderr how long it stays valid: `Valid for 17 more seconds (a new code every 30 seconds).`, with the seed's own
period (`every second` for a period of 1). It works for a URI and for a bare seed, and refuses what `run` refuses.

**What the parse accepts.** From the [Key Uri Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format),
RFC 3986 and RFC 4648 (section 6), on the value trimmed of white space at both ends:

- the URI starts with `otpauth://` and its type is `totp` (both case ignored); `hotp` URIs are refused (counters are
  not supported), and so are userinfo, a port and a `#` fragment;
- the label is not used; the query's names `secret`, `algorithm`, `digits` and `period` are read, each at most once,
  each with a value, and every other name (`issuer`, `image`, vendor additions) is ignored; values are
  percent-decoded (`%3D` or `%3d`; `+` stays `+`), the result strict UTF-8;
- `algorithm` is `SHA1` (the default), `SHA256` or `SHA512`, or `SHA-1`, `SHA-256`, `SHA-512`, case ignored, and
  `digits` is `6` (the default) or `8`: these are the Key Uri Format's own rules;
- `secret` is Base32: letters `A-Z` in either case, digits `2-7`, `=` padding, a Base32 length.

tswap's own rules, stricter than the Key Uri Format, each with its reason:

| Rule | Why |
|---|---|
| Parameter names are lower case (`Secret=` is refused, naming `secret`) | the format names them in lower case; a differently cased name is more likely a typo than a meaning |
| `period` is a whole number of seconds from 1 to 300 | a longer period is no longer a short-lived code |
| no space in a URI's `secret` (also as `%20`) | merging words into a key gives silent wrong codes; a bare seed may be written in groups, and its spaces are removed |
| the `=` padding is either absent or exactly the run RFC 4648 gives that length | one key, one accepted spelling |
| the last character has no unused bits set (canonical Base32) | one key, one accepted spelling |
| at least 16 Base32 characters (80 bits) | a shorter seed is too weak; RFC 4226 asks 128 bits, but 80-bit seeds are common |

A refusal names the reason and the secret, never the value, and says how the user sees and fixes it:
`sudo tswap get x`, then `sudo tswap add x` with a corrected URI.

**`names` and `burned`.** `names` marks a usable TOTP record ` [TOTP]` and an otpauth record it can't use
` [OTPAUTH: unusable]`, from metadata written with each value (no value decrypted); `names --json` adds
`"kind": "totp"` or `"kind": "otpauth-unusable"`. A record written before 0.3.3 is marked after one
`sudo tswap vault reindex`, or its next write; `run`, `totp` and `rotate` are right at once, because they decide from
the value. `burned` adds a line for an outstanding TOTP seed: it can't be rotated. Using a burned TOTP secret in `run`, `apply` or
`totp` warns `… is a burned value — using it anyway; the seed was seen; ask the service for a new one and pipe its URI
to tswap ingest --rotate <name>.` instead of the usual "rotate it after use". A refused `{{name:previous}}` says only
that the previous value isn't a usable otpauth URI and can give no code (`get` and `add` act on the current value).

**Rotation.** `rotate` (a random value) refuses a TOTP seed, decided from the decrypted value, marked or not: a seed
comes from the issuer. Store the issuer's new seed with `<source> | tswap ingest --rotate <name>` (no sudo for a
burned secret); `{{name:previous}}` then gives the old seed's code.

**What `run` masks.** For a token or marker that gave a code, `run` masks the code and these spellings of the secret,
each also in base64 and base64url: the stored value as stored (the whole URI, or the bare seed text); the URI's
`secret` parameter as written (before percent-decoding) and percent-decoded; the seed upper case and lower case, each
without and with its `=` padding (for a bare seed: after removing spaces). No other spelling is masked: the seed
grouped with spaces, in another mixed case than stored, the key bytes in hex or base64, or the URI encoded
differently. A 6-digit code is masked only where it stands as a whole word or number; an 8-digit code anywhere.

The broker refuses TOTP records ([BROKER.md](BROKER.md)); [security-model.md](security-model.md#totp-secrets) has the
limits.

## Finding secrets in config files (extract)

`tswap extract [--dry-run] [--json] [--prefix P] [--convert <ID,...|all|location> ...] <file-or-folder ...>` reads YAML and JSON files, finds the secrets in
them and names each one. A **real run** stores each secret in the vault and rewrites each file: in YAML it replaces
every value it converts with `""` and a `# tswap:` marker (`key: ""  # tswap: NAME:plain`); in JSON and JSONC it
replaces the value's whole token with a marker string (`"key": "# tswap: NAME:json"`, `NAME:json:plain` for a
number). Either way the file fills back exactly with `tswap run … {{@file}}`. `--dry-run` reports what a real run
would do and changes nothing. Both open the vault first, metadata only (a dry run now unlocks it too, and refuses a
vault whose records have no fingerprints yet, pointing to `sudo tswap vault reindex`). It runs as the vault user and
refuses sudo and elevation.

**JSON files.** A real run rewrites `.json` and `.jsonc` files (in any letter case); `.json5`, `.jsonl`, `.ndjson`
and `.json-seq` files are listed as not read (another kind of config file), and a `.json` file holding several JSON
texts (JSON Lines) isn't valid JSON, so it isn't read either. Only the replaced tokens change: every other byte stays
as it was, comments, trailing commas, a byte order mark and CRLF line ends included, and a minified line stays one
line. A JSON number is stored as its text exactly (`1.50`, `1e5`) with its `plain-type`, so it fills back as the same
number. A string or comment holding `# tswap:` text that isn't a whole marker string doesn't stop the conversion
beside it, but `tswap run … {{@file}}` then refuses the file until that text is edited. A JSON string tswap can't
decode (an unpaired surrogate escape such as `\ud800`) and that nothing else reports is listed as **suspicious**: a
stored value spelled with escapes inside it couldn't be found there. A JSON number left in place is advised to be
moved out by hand (a string marker would fill it back as a string), and a Kubernetes `data` value stored decoded is
advised to move to `stringData` with a JSON marker (`"key": "# tswap: NAME:json"`).

**Reuse.** A value already in the vault keeps its secret's name: `-> NAME (already in the vault)`, or
`-> NAME:previous (already in the vault as the value before NAME's last rotation)` for the value a rotation replaced,
with `burned: rotate it` when that secret is burned. A value a merge set aside on a secret is left in place, not
stored (see `tswap conflicts NAME`). A new name never takes one the vault already holds, nor one that a
marker in the files read already names (`-2`, `-3`, …): a marker whose secret is missing stays missing. A value
anywhere in the files equal to one the vault holds or the run stores is converted even under a key with no secret
word, and a key holding one is printed as `[key]`. A value shorter than 8 characters or made only of digits (`-30`,
`3.5`, `5432`) is not converted on that match alone: a repeat of it with nothing else to convert it (no secret word,
shape or `--convert` of its own) is listed as an `elsewhere` item under the name its value got, left in place,
whichever of the occurrences comes first in the file (`tokenExpiration: 3600`
beside a stored `apiToken: "3600"` is listed, not converted, and so is `other: admin` when the vault holds `admin`).
A value stored only because `--convert` chose it (a suggestion by `all`, its ID or its location) converts no repeat of
it: each repeat, a comment holding it and a suggestion equal to it is listed as an `elsewhere` item, left in place,
unless something of its own converts it.

**Fields.** Each secret extract writes gets `consumers` (one line per place it was found: `file:<repository>/<path>#<key
path>`, or `file:<absolute path>#<key path>` outside a git work tree; a line that would hold a stored value, a character
a field can't hold, or take the field over its cap is skipped with a note), `kind` for a new secret when its shape or
key says so (`private-key`, `connection-string`, `token`, `password`), and `plain-type` for a value written unquoted
(`:plain`), so the fill writes it back exactly. Every change carries the label `extract` (`tswap field show NAME
--history` shows `by extract`). A Kubernetes `data:` value is stored decoded when it is base64 of text, and as written
otherwise; the report says which and what to do.

**What it reads.** `.yaml`, `.yml`, `.json` and `.jsonc` files, named or found in a folder. A walk reads hidden
folders too (`.github/`, `.circleci/`), never follows a symbolic link and skips `.git`. It lists, and does not read: a
symbolic link (name its target instead), a file inside a `.git` folder, a file the operator's rules exclude, a FIFO,
device or socket, a temporary file a crashed tswap write left, a Helm template (`*.tpl`, or a file under `templates/`
beside `Chart.yaml`), a config file of another kind (`.toml`, `.env`, `.properties`, `.xml`, `values.yaml.bak`, …), a
file with more than one hard link, one you don't own, a read-only one, one larger than 4 MiB (checked before it is
parsed), one that isn't valid UTF-8, and one that isn't valid YAML or JSON (with the line and column when known). One
known limit: YamlDotNet 18.1.2 refuses an anchored value inside a flow mapping followed by another entry
(`{a: &x v, b: c}`), so such a file is listed as not valid YAML and not read; tswap refuses the file rather than guess.
Other files met in a walk are only counted.

**What it finds.** A value under a key whose words name a secret (`password`, `token`, `api_key`, `client_secrets`,
`dbPassword`, …; a `name`/`value` pair counts by its name). Words run together count too: a word that ends with a
secret pair (`secretkey`, `minioaccesskey`) or with a long secret word (`dbpassword`, `accesstoken`, `mysecrets`) is
read as those words, so a one-word key behaves as its camel-case twin (`nexttoken` as `nextToken`, converted). Short
words (`pass`, `pwd`, `pin`, `auth`) count only whole, so `bypass`, `compass` and `oauth` don't, and nor do `dbpass` or
`mysqlpwd` (unlike `db.pass`). Also a value with a secret's shape wherever it sits (a private
key, a JWT, a vendor token such as `ghp_…` or `sk_live_…` even glued inside a longer word, an `AKIA` key, a URL with a
password, `NAME=value` with a secret name, also once percent-decoded and without invisible characters); a value under
`data:` or `stringData:` of a Kubernetes Secret; and a capability URL (a webhook, an `ntfy.sh` topic, a tunnel host,
or any URL under a key such as `webhook_url`). A Compose `environment` or `build.args` list entry `NAME=value` is
judged as `NAME: value` would be, with the key path `….environment.NAME`; a real run converts it to `- NAME=  # tswap:
SECRET:env`, keeping the entry's quoting. One stated gap: an `sk-` or `hf_` token glued straight after a letter
or digit (`revokedsk-…`) isn't found. A long random-looking value, a secret in a comment, or a
long random-looking mapping key is reported as **suspicious**: it is listed but would not be stored. (A key whose only
digits are in technical tokens such as `k8s`, `ipv4`, `http2` or `v1beta1`, like `ipv4NativeRoutingCIDR`, doesn't look
random.) So is a literal
or folded block that reads as configuration (YAML, INI, properties, an embedded manifest) and holds a key that may
name a secret, such as an `extraEnv: |` block with a `- name: …_PASSWORD` entry: one item at the block's line, named
by the outer key only. Nothing in it is stored, and its text (inner keys and values) is never printed; move its
secrets out by hand and run extract again. Its inner values are redacted wherever they appear in a key path or name,
except that an inner value shorter than 8 characters or all digits does not hide an ordinary key name (an inner value
`root` leaves `rootUser` readable); it is still redacted in any other key (`root9`, `my_root_1`). A
placeholder inner value (`-`, `***`) counts for nothing and is not redacted. A block whose text a value rule already matches (`password=v`) is left in
place, `block`, as before, and its inner values that count are redacted the same way (a key elsewhere
equal to one prints as `[key]` and a name made from it as `key`, unless the key is an ordinary key name and the inner
value is shorter than 8 characters or all digits, as above; either way the advice says to move the value out by hand,
and a setting under such a key is still listed with its rule withheld). A mapping key
with a secret's shape (`ghp_…: x`) is listed as left in place: it would be stored, but a marker can't replace a key.

**What exclusions do.** A reference (`${VAR}`, `{{ .Values.x }}`, `vault:…`, `ref+…://…`), an empty value, a YAML
null or boolean, and a key ending in `name`, `ref`, `file`, `path`, `method`, `scheme`, `provider`, `prefix`, `class`,
`selector`, `namespace`, `template`, `role` or `roles` or holding the word `existing` are not converted. Nor is a reference to a Secret or
a key in one: a lower-case name such as `postgres-password` under a key ending in `passwordKey` (or `tokenKey`,
`idSecretKey` and the like); a name ending in `-secret`, `-tls`, `-certs` or `-credentials` (and the like) under a key
ending in `secret` (`tlsSecret: web-tls`), or ending in `-pem` or `-token` under one with a word before `secret`
(`adminTokenSecret: admin-token`); a key's name with a separator or a camel-case join under a key ending in `keyKey`,
`idKey`, `keystoreKey` or `truststoreKey` (`accessKeyIdKey: accessKeyId`, `privateKeyKey: tls.key`); and a file name
(`.json`, `.yaml`, `.yml`, `.key`, `.pem`, `.crt`, `.cert`, `.p12`, `.pfx`, `.jks`, `.txt`) under any key ending in `key`
(`secretKey: thanos.yaml`). So a real value with a separator under such a key (`secretKeystoreKey:
orbit-maple-quartz-river`) is not converted either: a key named like that holds a key's name by convention. A
Kubernetes Secret type under a `type` or `kind` key (`secretType: kubernetes.io/tls`) is a setting. A placeholder
(`XXXXXXXX`, `<REQUIRED>`, `your-api-key`, `changeme`, a value made only of `*`, `.`, `#`, `?`, `-` and `_`, such
as `-` or `***`, or upper-case letters and `_` wrapped in `_`, `%` or `@`, such as `_PASSWORD_` or `'%DB_PASS%'`), one
whole template action with no literal in it (`"{{ .Values.pw | b64enc }}"`, `"{{- .Values.pw -}}"`; not
`'{{ printf "%s" .Values.pw }}'`, `"{{ 123456 }}"` or `prefix-{{ .Values.pw }}`), a configuration word (`none`, `plain`,
`bearer`, `default`), a duration (`'1 hour and 30 minutes'`, `30s`, `1h30m`; under any key word, so `password: 30s` too),
a quoted boolean (`"true"`, `'no'`, `"Off"`) and a count under a key such as `maxTokens` or `tokenExpiration` are not
converted when only the key name matched.
An exclusion never hides a value with a secret's shape: that is listed, left in place. The rules for one value, as a table of
rows in the order they apply, are [the decision table](https://github.com/stevedcc/SecretLocator/blob/084e54d0b6bb03c782362ea0705f8d05024657af/docs/secretlocator-decision-table.md); `-v` names the rows that decided
each item.

**Why the key words stay strict.** Extract finds secrets mainly by key words: a key whose words name a secret, in
any casing (`password`, `apiToken`, `client_secret`), words run together included (`dbpassword`). Beside that it finds
values with a secret's shape, a Kubernetes Secret's values, capability URLs, and values the vault holds or the run
stores (see What it finds and Reuse). Key words are where the noise comes from, so two things keep them strict. The
list is short and matched by words, not fragments: `pass`, `pwd`, `pin` and `auth` count only whole, so `bypass`,
`compass`, `oauth` and `dbpass` don't match. And a key word only says that a value may be a secret: real configuration
is full of keys that hold a secret word and a setting (`tokenExpiration: 3600`, `existingSecret: my-secret`,
`secretName: loki`, `authType: basic`), so the exclusions above decide what under a key word isn't one (settings,
references, counts, durations, placeholders, configuration words). Without them a report runs to hundreds of items and
stops being read, which is how a real secret gets missed. Measured on 464 public Helm `values*.yaml` files from 37
repositories (#557): 0.4.0-rc.1 reported 2,296 items; 0.4.0-rc.2, with the exclusions and value rules added since,
reports 264. Over the same time, a seeded copy of those charts, with 385 realistic secrets planted under conventional
key names and in secret shapes, went from 380 converted (4 missed, 1 only suspicious) to all 385; the 4 misses were
one-word keys (`accesskey`, `secretkey`), found once words run together counted. The exclusions don't catch every
setting yet: `passwordPolicy: strong`, `authType: cookie` and a quoted number such as `tokenExpiration: "3600"` are
still converted (#580). A dry run shows them, and [Taking a stored value back](#taking-a-stored-value-back) undoes one.

So extract does not catch a weak secret under a name with no secret word (`adminPw: Summer2024`: `pw` is not a key
word, and the value has no secret's shape), nor a secret put together from parts in a chart's templates
(`{{ printf "%s%s" .Values.a .Values.b }}` in `templates/`, which extract doesn't read, with parts such as `a: hunter`
under keys with no secret word). Use conventional key names for secrets: they are what other tools look for too. A
repository that names its secrets its own way can add its words to `.tswap/detection.json` (`key_words` only; see The
operator's rules). When extract misses a single value, store it yourself (`tswap ingest NAME`, or `--convert` its
location on a later run), and every later run then finds it by value, under any key, and converts it or lists it.

**What stays in place, and why.** A value that would be stored but can't be written back yet is listed as left in
place, with the reason: a literal or folded block, a position (a sequence entry, a value with an anchor or tag, a
value on its own line, a document root), a flow collection, marker-shaped text on its line (an `environment` or
`build.args` entry keeps `position` or `flow` when it can't take an `env` marker: an entry in a flow list that isn't
the last on its line, an entry kept whole because its name may itself be a value or splitting it would hide a match
on the whole entry, and an entry whose name holds a stored or planned value), a YAML number with a leading zero, a Kubernetes `data:` value, or a mapping key. A value tswap can't store exactly (longer than 65,536
characters, or a JSON string it can't decode) is left in place and not stored. A real run adds five reasons:
`style-not-exact` (its quoting or type can't be written back exactly, or the file written back would be over 4 MiB),
`type-conflict` (the secret it matches holds a value of another type for unquoted use), `elsewhere` (a stored value
inside a comment, a key or a larger value, which a marker can't name, or a short or all-digit repeat of a stored
value, which isn't converted on that alone), `changed` (the file changed while extract ran:
run it again) and `write-failed` (the file couldn't be rewritten). Each of these values is stored: move it out by
hand, before anything else reads the file.

**Repeats (`elsewhere`).** The repeats of a stored or planned value are listed only for a value that looks like a
secret: one with a secret's shape (a private key, a JWT, a vendor token, …), a random-looking one, a Kubernetes
Secret's value, a capability URL, one `--convert` stores (by `all`, an ID or a full location), or one the vault held
before the run; a short or all-digit repeat (see Reuse) is always listed. The report gives one line per value per file, with the secret's name, the number of repeats and their lines
(`⚠ NAME: repeated 2 times elsewhere (lines 4, 9): …`); `--json` keeps one item per repeat, each with `repeats`, that
value's number of repeats in its file. Any other value's repeats (a weak value stored only for its key's name, such as
`password: superset` repeated in an image name and comments) are no item and don't change the exit code; a repeat with
its own outcome (a suspicious comment) keeps that. The cost, accepted: a weak real password stored only by its key's
name and repeated in a comment is not pointed out. It is still redacted in extract's output, and `tswap redact` masks
it once stored.

**Writing the files.** After the vault write, each file is checked to be unchanged since it was read, then replaced
through a temporary file beside it, keeping its mode and group (Unix) or its ACL and attributes (Windows). If the
group can't be set back (you aren't a member) or the mode doesn't stick, the file isn't rewritten and the report says
so. tswap deletes a copy only when it knows where every copy is; otherwise the report names each one:
- a **backup** it names (`<file>.<hex>.tmp`, Windows) holds the **original** with its plaintext secrets: rename it back
  as the report says, or delete it once the file is right;
- a **temporary** copy it names holds the rewritten text, which still holds every value left in place: delete it by
  hand;
- a crash temporary a later walk lists may be either, so check it, then delete it.
A sync client or a virus scanner holding the file can make a Windows replace fail; run extract again. If extract
stops after the vault write (`extract stopped after it stored …`), the files it rewrote hold markers and the others
are as they were; `tswap check --plaintext` finds only values the vault holds, so run extract again to see the full
picture (suspicious and not-stored values too).

**Names.** `<prefix>-[docN-]<key path>`: the prefix is `--prefix`, or the file's name without its extension (with the
folder's name in front for a generic name such as `values.yaml`); each part lower-cased with other characters turned
into `-`; a `value` with a sibling `name:` or `key:` is named after that sibling instead of its position (in
`deploy.yaml`, `env: [{name: DATABASE_URL, value: ...}]` gives `deploy-env-database_url`); over 64 characters a name
keeps the prefix and the last keys, with an 8-hex hash between them; the same value twice gets one name.

**Settings beside a secret.** A setting-shaped value under a key word, such as `token_url: https://idp.example.com/token`,
`auth_host: idp.example.com`, `token_ttl: 300` or `token_type: bearer`, is left in the file and not stored, and listed
under "Possibly settings (left in the file, not stored as secrets; …)" as `<path> line <L>: <location key> (<shape>)`,
with the rule an operator can add to keep it as a field on the secret beside it (`sudo tswap extract rule add
attach-setting '<file>#<key path>@<document>'`, see [Adding an attach entry](#adding-an-attach-entry-rule-add-and-rule-move)).
It is no item and in no count; in `--json` it is a `possiblySettings` entry whose `name` is the secret beside it, or
`null` with the note `(no secret beside it to attach to)`. A value that holds a stored, planned or suspicious value (in
itself, its key path or its field name) is stored as a secret instead, unless that value is shorter than 8 characters
or made only of digits (a setting `tokenPort: 4817` beside a stored `apiPort: 4817` stays a setting; one holding a
short vault value is then listed as an `elsewhere` item), and so is one that looks random, sits under a
PIN or capability word, or has a query, fragment or user info.

**Storing a suggestion as a secret (`--convert`).** Each suggestion has an ID, `s-` and four lower-case hex characters
(`s-3f9a`), printed under it as `s-3f9a: to store it as a secret, run extract with --convert s-3f9a`; in `--json` each
`possiblySettings` entry has `id` and `convert` (`"--convert s-3f9a"`). The ID is a hash of the suggestion's location
(the file's real path, key path, document and duplicate number), never of its value: a comment or a blank line above
it, or a new value, keeps it; renaming a key changes it. When suggestions of one run share four characters, each of
them gets eight (then sixteen, and in the rare case that sixteen are shared too, all sixty-four of the hash), so an ID
can also change when a suggestion that shared its short form appears or goes.
`--convert`, repeatable, stores what it names as a secret in that run, as extract stores any secret (its usual name,
a marker where its position can take one, left in place with its reason, exit 3, where it can't):
- IDs, separated by commas or white space (`--convert s-3f9a,s-07c1`, or one `--convert` each), or `all`, every
  suggestion of the run (`all` with an ID or a location is refused; repeats of `all` count once, here as at the prompt,
  and so does the same ID or location given twice). IDs and `all` are lower case;
- a **full location**, alone in its own `--convert`: `'<real path>#<key path>@<document>[~<n>]'`, the attach entries'
  form (a path may hold commas and spaces). On Windows the path is `C:\charts\values.yaml` or `C:/charts/values.yaml`
  (or a share's, `\\server\share\…`), ignoring case. It names any value the run read that holds no marker, a suggestion or not
  (a silent or suspicious value too), except a value extract never stores (empty, null, a boolean, a reference or
  template, whose storing would leave the file unchanged, a whole template action such as `{{ .Values.pw | b64enc }}`
  that the run doesn't store, which would break when the file is filled, or a placeholder such as `-` or `changeme`
  that the run doesn't store, which is not a secret), one it can't store (too long, or a JSON string it can't
  decode), a Compose `environment` or `build.args` list entry (convert a suggested entry by its ID; the error for one the run
  stores already says so), and a Kubernetes manifest's `kind` or `apiVersion` at the top of its document (the `kind` of
  a document read as a Secret, `kind: Secret`, or the `kind` or `apiVersion` of a document that has both): storing it
  would stop the next run reading the manifest (`--convert's value at position 1 names a Kubernetes manifest's kind or
  apiVersion, not a value to store. Nothing was changed.`; a `kind` deeper down, such as `spec.kind`, is named as any
  other value). A value the
  run would store but leave in place for its shape under an excluded key (`excluded-shape`) is converted too, with a
  marker where its position can take one. A value the run converts anyway is unchanged. A value `--convert` names is
  never stored as a field, in a dry run and a real run alike: where no marker fits, it is stored as a secret under its
  usual name and left in place with its usual reason (under an attach entry, see below).

A converted value is a secret for every purpose: it is redacted wherever it appears in a key path, a suggestion
holding it is stored too (one equal to a short or all-digit value is an `elsewhere` item instead), and its repeats
elsewhere (a value, a comment, a key) are `elsewhere` items, whichever form chose it (`all`, an ID or a location). An attach entry at a
suggestion that `--convert` stores does nothing in that run, with the note
`(--convert stores this value as a secret in this run)` (`reason` `convert-option`). Under an entry at a setting key, a
value a full location names that isn't a suggestion (one left in place for `marker-text`, a value with a secret's shape
that the entry warns about) keeps the outcome it has without `--convert` (stored as a secret: converted, or left in
place with its reason) and its note (`never-suggest`, `no-shape`, `no-target`, `value-changed`); where the entry would
attach it, the note is `convert-option` instead and no field is written (a real run still checks the entry's value
first, so a value that changed is `value-changed` as without `--convert`). Any other value a full location names under
an entry is converted with the entry's note unchanged. `--dry-run --convert …` shows what would be converted. Every `--convert` error stops the run before anything is written, exit 1, and names the value only by
its position (`--convert's value at position 2 …`), never its text; an ID the run doesn't have says to run
`extract --dry-run` for the current IDs.

**Choosing at a prompt.** A real run on a terminal (standard input and output both a terminal), without `--json` or
`--convert`, that has suggestions lists them with their IDs on standard error (the report stays on standard output) and
asks which to store: IDs separated by spaces or tabs, `all` (every suggestion listed; a setting an attach entry kept
isn't listed; `all` given more than once counts once), or Enter (or the end of input) for none. Any other answer is asked once more; a second stops the run
with nothing written, exit 1. The run then scans again with the IDs chosen; if a file changed meanwhile so that a
chosen ID is gone, it stops with nothing written (`A file changed while you were choosing …`). The prompt appears only
when standard input and standard output are both terminals: with either stream redirected, `--json`, `--convert` or
`--dry-run` nothing is read from standard input. An agent should run `extract --json` (or give it standard input from
`/dev/null`), which never asks, as the agent prompt (`tswap prompt`) says.

**Attaching a setting.** Where the operator's rules are applied (Linux and macOS) and hold an `attach_settings` entry
for a location, a real run keeps that value in place and writes it as a field on the secret beside it, instead of
storing it. This happens only when every condition of a suggestion still holds and the value gives the entry's
`value_mac` under a key derived from the vault key. A dry run never checks the MAC and prints
`would attach (if the value is the one typed at rule add) to NAME as field FIELD`. A real run prints the value as
`✓ line N  KEY: kept in place as a setting (an operator rule; not stored)`, then `attached to NAME as field FIELD` for
each secret it went to. The field is labelled `extract:<id>` (the entry's id; `tswap field show NAME --history` shows
it). The file's text at that value is not changed, and a run with the same value later changes nothing. Attaching works in JSON
and JSONC files too: the MAC is over the decoded string (for a number, its text as written), and the file's bytes at
that value, escapes included, are not changed. Values that
don't attach:
- a value that differs from the one typed at `rule add` (or a vault key that changed) gets the note `the value, or the
  vault key, differs from the one typed at rule add; if the setting is right, add the location again`, and stays in
  the file, suggested as usual;
- a value that may be a secret never attaches, whatever its MAC. This includes a value holding a stored or planned
  value, also once percent-decoded or without invisible characters;
- a marker target must be a secret the vault holds now (a burned one counts);
- a field of that name that another label (or none) set, or that was deleted, is kept: `not attached to NAME as field
  FIELD (that field there has another label (LABEL) or was deleted, and tswap keeps it)`;
- the other field notes are: another rule's value took that field first, the key doesn't make a valid field name, the
  value can't be held in a field, the rule's label can't be a field label, the value holds a stored or planned secret
  value, and the secret's fields would be over their limits.

A setting whose attachments were all dropped stays in the file, suggested, not stored (a stored value, such as one on a
marker-text line, keeps its stored outcome); one with an attachment left stays
attached to the secrets that took it. A stored value that begins inside an attached value (a match across tokens)
withdraws the attachment: the value is left in place as `elsewhere` (exit 3). A dry run can't foresee that and prints
`would attach`. The real summary adds `, N kept as settings`
after the converted count when a setting was attached. In `--json`, each attachment is an item with `action`
`attached`, `name` the secret and `field`; the value's own item isn't listed. Field notes carry their `code`, `name`,
`field` and, for `field-kept`, `label`. Removing an entry stops it attaching, but the field it wrote stays until you
unset it (see [security-model.md](security-model.md#settings-attached-at-fill-time)).

**No value is printed.** No report line, `--json` field, warning or error holds a detected value, a derived form of
one or the rule that matched (only `capability-url` is named). A key, path part or name that holds a value this run
treats as secret (one it stores, leaves in place or flags, or a stored vault value) is printed as `[key]` (a name part
as `key`), at any length, except a short inner value of a text block in an ordinary key name (below); a key that holds
any other value of the file as a whole word is printed that way too, unless the key is an ordinary key name: at most
40 ASCII letters with single `.`, `_` or `-` between, such as `grafana.ini`.
What can still show, by design: an undetected secret glued inside a longer key word (`xhunter2y` beside
`note: hunter2`); a value that spans a position or generated text (`items3` across `items[3]`); text tswap writes
itself (a line number, a count, a fixed word or a name's hash) that happens to spell a value; a key holding a value in
an encoding no form covers (hex, base32, wrapped base64); a value tswap doesn't treat as secret (undetected, or
silenced such as `${VAR}`), made only of ASCII letters with single `.`, `_` or `-` between and at most 40 characters,
that an ordinary key's text or name form spells (`grafana.ini` beside `nameOverride: grafana`, `DB.Password` beside
`note: db-password`), which is printed as that key in the path and in the name; a sibling `name:` or `key:` of up to
64 letters and digits with `.`, `_` or `-` between that is itself an undetected secret, which is printed in the name
of the `value` beside it; an undetected or silenced value spelled across two or more key segments of which at least
one is an ordinary key, mixed or all ordinary (`db.pass` beside keys `db` and `pass`), which is printed in the path and
the name; an inner value of a text block shorter than 8 characters or all digits (`root` in `wsrep_sst_auth="root:"`)
that an ordinary key name holds or that ordinary keys spell together (`rootUser`, `db.pass` beside an inner value
`db.pass`), which is printed in the path and the name, and in the name of the `value` beside a sibling `name:` or `key:`
that is an ordinary key holding it (`DB_ROOT_PASSWORD`); and file and folder names, which are printed as they are.

**The report and `--json`.** Each file with something to say gets a block (`✓` would convert, `⚠` left in place, `?`
suspicious), then the summary, a warning when the files are in a git work tree (rewriting them doesn't remove the
values from history: treat them as exposed, rotate them, and mark each one burned), and, in a dry run, `Nothing was
changed`. A real run prints its lines without "would" and gives the line of each item in the file as written. `--json`
prints one object: `dryRun`, `gitWorkTree`, `operatorRules` (`applied`, `none`, `ignored`, `unverified`,
`unsupported`) and its reason, `files`, `items`, `notes` (with `consumers-skipped`, whose `reason` is `line-break` when the file's path has a line break, and, for a file whose copies need
you, `backup-left`, `original-at-backup`, `replace-unknown`, `temporary-left`, `group-not-kept`, `mode-not-kept`, and `marker-without-json` for a JSON marker that lacks the word),
`possiblySettings` and `summary`; an `elsewhere` item also has `repeats`. A real run's `items` may hold `attached` items, and its `notes` the field codes
(`field-kept`, `field-name-collision`, `field-skipped-name`, `field-skipped-value`, `field-skipped-label`,
`field-skipped-secret`, `field-skipped-cap`).

**Explaining the report (`-v`).** `tswap -v extract …` (the global flag, before the command) explains each item: under
its line a `why:` line names every rule that hit it, such as `why: key word "token" (K)`, `why: random-looking value
(entropy)`, `why: a secret's known shape (V)`, `why: capability URL (C)`, `why: Kubernetes Secret data`, `why: equal to
the value stored at values.yaml:12:9` (the value another line of this run stores, by its file, line and column as read)
or `why: equal to a vault value (NAME)`, `chosen with --convert`, and an exclusion as well (`excluded: built-in last word
"name"`, `excluded: operator exclude_keys "WORD"`, `excluded: a value exclusion`). A setting's suggestion gets one too,
and so does a setting an attach entry keeps (attached or would-attach). A setting stored because it holds a value this
run stores or the vault holds says so: `revived from a setting: holds the value at values.yaml:3:11` (where the first
line holding that value is) or `revived from a setting: holds a vault value (NAME)`.
A value a rule hit that ended with no item is listed as a `silenced:` line naming the hit and what silenced it: a K-only
silencer (a placeholder, a configuration word, a count, a template action, a duration, a quoted boolean, a reference to
a Secret) or an exclusion whose row is silent. The explanation names rules only, never a value or any part of one (no
prefix, URL, host or length); a key word or exclusion word is printed as the key path prints it, so one that is or holds
a stored value is `[key]`, and a vault name as an item's name is. With `--json`, each item and suggestion gains a `why`
object (`hits` as `k`, `v`, `entropy`, `kubernetes`, `capability-url`, `capability-word`, `fallback`, `f`, `chosen`;
`keyWords`; `row`; `exclusionWord`; `equalTo` with `path`, `line` and `column`; `equalToVault`; `revivedBy` with
`path`, `line` and `column`; `revivedByVault`; `silencedBy`; `basis` for an item no hit decides alone; and the three
below), an `attached` or `would-attach` item its setting's, and the report a `silenced` array.
Each `why:`, `why, line <n>:` and `silenced:` line ends with what decided, on the same line: `; rows: <cell row> >
<decider>`, or `; rows: <decider>` with no cell row, such as `; rows: cell.none.k > override.setting`. The cell row is
the decision table's cell that gave the value's judgement (named when the table decided, or when a pass re-made a
judgement the table gave); the decider is an override row (`override.keep`, `override.setting`,
`override.silence.duration` and the like), a pass that stays outside the table (`pass.held-repeat`, `pass.set-aside`,
`pass.attached`, `pass.type-conflict`, `pass.style-not-exact`, `pass.elsewhere`, `pass.undecodable`,
`pass.embedded-config`, `pass.changed`, `pass.write-failed`), or `judge.key` or `judge.comment` for a key or comment
item no pass decided. With `--json` the `why` object carries them as `cellRow` (absent with no cell row), `decidedBy`
(always) and `facts`: the facts that held, by name (`hits-exactly-k`, `row-is-none`, `chosen-suggestion` and the like;
absent unless the decider is an override row other than `override.nothing` or `cellRow` is present). They are fixed
names, never a value. [The decision table](https://github.com/stevedcc/SecretLocator/blob/084e54d0b6bb03c782362ea0705f8d05024657af/docs/secretlocator-decision-table.md) lists every row and fact, and the design doc
(`docs/design/2026-12-171-bootstrap-design.md`, under "Detection") every pass. Without `-v` the report is as before. During an
extract run, `-v`'s own lines (the hardware-key progress, test mode's line) go to stderr, so stdout with `--json` is one
JSON document.

**Exit codes.** 1: a usage error, sudo, a missing path, a rules file that isn't valid, the vault, a vault write that failed, or an internal error; nothing is written (stdout stays empty). 3: a value is
(or would be) left in place, a backup is left beside a file, or a failure after the vault write. 2: otherwise, a
suspicious value, a JSON marker without the word `json`, a file not read, or the operator's rules not applied. 0: otherwise. **For agents:** only a real run
that exits 0 makes the files it read safe to read; after anything else, check them with `tswap check --plaintext
--json <path>` first.

**The operator's rules.** `/etc/tswap/detection-rules.json` (root-owned, on Linux and macOS) adds key words, value
prefixes, key and path exclusions and attach entries for every user's `extract`, and holds the policy of `rule
add|move attach-setting` (see [The operator's attach policy](#the-operators-attach-policy-ptrace-and-terminals)).
tswap reads it only when every folder above it and the file itself are root's and not writable by group or others,
and on Linux only when it can prove it runs in the system's own user and mount namespaces (Linux 6.17 or later, on
the host, outside any container): elsewhere it says so, applies its built-in rules only and exits at least 2. Windows
reads no rules file. `tswap extract rule list` shows the built-in lists, the operator file (never an attach entry's
MAC) and the current work tree's file. `sudo tswap extract rule add|remove
key-word|value-prefix|exclude-key|exclude-path <text>`, `sudo tswap extract rule add|remove
allow-terminal|terminal-variable|terminal-program <text>`, `sudo tswap extract rule set ptrace-check
off|warn|refuse`, `sudo tswap extract rule remove attach-setting <location>` and `sudo tswap extract rule add|move
attach-setting` (below) change it. A rule is a word or a short prefix, never a whole value: it sits in argv, your
shell history and a world-readable file. A repository may hold `.tswap/detection.json` at its work tree's root with
`key_words` only; anything else in it stops the run.

### Adding an attach entry (rule add and rule move)

`sudo tswap extract rule add attach-setting '<file>#<key path>@<document>'` makes an `attach_settings` entry: you type
the value you expect at that location, on the terminal, and tswap records its `value_mac` under a key derived from
your vault key (never the value). `sudo tswap extract rule move attach-setting '<old location>' '<new location>'`
moves an entry to where its clone moved, keeping its `id` (so the field's label `extract:<id>`); you type the value
again and it must match the old entry's MAC. Linux only: on macOS both refuse (`rule add|move attach-setting needs
Linux: macOS can't turn off TIOCSTI, so a process started from this terminal could type the answer.`), on Windows they
refuse as every `rule add` does. Nothing is read from standard input: `echo … | sudo tswap extract rule add …` writes
nothing.

**What it checks first, and the remedy for each refusal.** The vault isn't opened and nothing is written before all of
these pass, in this order:
- the location's grammar (`The location isn't valid: …`);
- both namespaces proved (Linux 6.17 or later, on the host, outside any container; inside one, run it on the host);
- sudo from the vault user's own login: `sudo` (or `sudo -i`) sets `SUDO_USER`, whose vault key checks the value; a
  root login, `su` or a service refuses, as does a `SUDO_USER` whose `SUDO_UID` doesn't match;
- `dev.tty.legacy_tiocsti` is `0`, so no process but root can push keystrokes into a terminal: run
  `sudo sysctl -w dev.tty.legacy_tiocsti=0` and keep it in a file under `/etc/sysctl.d/`;
- a controlling terminal, and this command in its foreground: run it directly from an interactive shell, not in the
  background (`&`), not in a pipeline (`… | cat`, `echo … |`, `script.sh | cat`), not with `sudo -b`, and not under a
  wrapper that isn't the job's leader and feeds standard input from a pipe or a file (`make`, `xargs`,
  `script.sh < file`): sudo starts the command in the background then. `env sudo`, `nice sudo`, a shell function or a
  script run with the terminal on its standard input and output prompt normally; running `sudo tswap …` at the prompt
  itself, with no redirection, always works;
- the operator rules file, read now (it must be trusted and valid): it holds the policy of the next two checks (see
  [The operator's attach policy](#the-operators-attach-policy-ptrace-and-terminals));
- `kernel.yama.ptrace_scope` 1 or more: at 0 (or with Yama off) the operator's `attach_ptrace_check` decides; by
  default it warns and goes on, `refuse` stops with the fix (`sudo sysctl -w kernel.yama.ptrace_scope=1`, kept in a
  file under `/etc/sysctl.d/`);
- no terminal the operator's rules refuse, in the processes this command and its terminal run under (its own parents,
  and the terminal's session leader and its parents, up to PID 1). By default: tmux (its processes are named
  `tmux: server` and `tmux: client`), screen, zellij, dtach, abduco, VS Code (`TERM_PROGRAM=vscode`), JetBrains
  (`TERMINAL_EMULATOR=JetBrains-JediTerm`), kitty, WezTerm, Konsole, Neovim, Vim and Emacs (as `emacs`,
  `emacs-<version>` from a source install, `emacs-pgtk`, `emacs-nox` and the other Fedora and Debian names, all
  starting `emacs`; Debian's Vim as `vim.basic` or `vim.gtk3`). Each sets a variable other programs use to type into
  it or owns the shell under its own name. Run it in a plain terminal; the refusal names the terminal and the command
  that allows it, and the operator may add markers of their own. A process of either chain that can't be read (one
  started with `env -i`, say) also refuses: run it without `env -i`;
- this processor's open flags known (x86-64, arm64, 32-bit arm).

Then it prints the warnings of those checks (`ptrace_scope` 0 under `warn`, an allowed terminal), opens your vault
read-only (the same unlock as any command; a vault with records that have no fingerprints yet refuses until `sudo
tswap vault reindex`), and reads the
location's file once, as root, without following a link: it must be its own real path, a regular file, and one
`extract` reads (your own, one hard link, writable, YAML or JSON, not a Helm template or excluded). The value there
must be one `extract` would suggest as a setting, apart from having a secret beside it: under a secret word key ending
in a setting word, with a setting's shape, not possibly a secret (not a stored value, not holding one, not equal to
another value the run would store), and one a field can hold. A value with a tswap marker (an earlier run stored it)
refuses: see [Taking a stored value back](#taking-a-stored-value-back). The repository's `.tswap/detection.json` is
never read here (root would be reading a file an agent can write), so a key word only that file adds can't get an
entry.

**The prompt.** tswap turns on bracketed paste, then asks you to type the value by hand and from memory, without echo:
if you have to open the file or the repository to find it, cancel, and take it from a source the agent can't write. An
empty line, or Ctrl+D on an empty line, cancels (`cancelled; nothing was recorded.`). After part of a line, Ctrl+D
doesn't cancel: those characters are kept, and a second Ctrl+D (or Enter) ends the answer with them, compared like any
other. A pasted answer, or one holding any character
outside printable ASCII (an escape sequence a terminal sends in reply to a query included), refuses: type the value by
hand. A typed value that differs from the file's refuses without saying either one. Ctrl+Z, then `fg`, ends the read
(`the terminal was taken over during the read; nothing was recorded.`): run it again. A read that ends early discards
what the terminal holds of the typing not yet read. After a signal that ends the process without a handler (`SIGKILL`, say) or a power loss
during the prompt, it doesn't: the terminal stays in the prompt's mode with bracketed paste on, nothing is recorded,
and `reset` puts it right.

**The record line.** Once the entry is written, tswap shows it on the terminal only, never on stdout or stderr:
`Recorded <location> = <value>, beside <key path>[, <key path>…].` (or `beside no secret yet (it attaches once one is
there).`); `rule move` shows `Moved <old> to <new> = <value>, beside …`. stdout gets `Added '<location>' to
attach_settings in <rules file>.` (or `Moved … in attach_settings in …`) without the value. Adding a location again
with the same value changes nothing (`… already holds this value in attach_settings; nothing changed.`); with another
value it keeps the entry's `id` and replaces its MAC. If the entry was written but a line couldn't be shown, the exit is
3 (`… was recorded in attach_settings, but its confirmation couldn't be shown; check it with tswap extract rule list.`).
If an agent's commands run inside this terminal's session, run `sudo -k` before letting it work there and after a
`rule add`: while the terminal's sudo ticket is live, such an agent can start the command itself and raise the real
prompt under a question of its own (see below). sudo's I/O logging (`log_input`, `log_output`, `log_ttyin`, `log_ttyout`), where it is on, records the
typed value and the record line. These sudo facts are classic sudo's; sudo-rs hasn't been checked.

**After a clone moved.** Before any run at the new place, `rule move` keeps the label and the next run attaches. If you
`rule add` the new location instead, the field the old entry wrote keeps its label `extract:<old id>` and the run keeps
it (`field-kept`); the value stays in the file, not stored, and each later run says the same. To hand the field over
first, `tswap field set NAME FIELD=<value> --by extract:<new id>` with the value it already holds (up to 0.4.0, `field
unset` it first: there the same value changed nothing, the label included). After a run has
stored the value at the new place, take it back first (below).

**What the checks establish, and what they can't.** An entry is recorded only after its value was typed on a terminal,
in that terminal's foreground, with no bracketed-paste markers seen and printable ASCII only, with `TIOCSTI` closed to
every process but root's, and with none of the terminals above detected. That the typing was **yours** holds only when
both:
1. **your terminal isn't agent-driven**: nothing causes input to arrive in it by any means (typing or pasting into it,
   wrapping your session in an `expect`, `script` or pty of its own, a terminal's or multiplexer's remote control,
   synthetic keys or a changed keymap, changing its line discipline, replies your terminal makes to bytes written to
   it, or controlling your session's processes with ptrace), and nothing reads its screen; and
2. **sudo can't be automated by the agent**: no `NOPASSWD` rule that covers this command (or `ALL`), no
   `!authenticate`, `timestamp_type` `tty` (the default) or `kernel`, never `global` or `ppid`, and no password the
   agent knows.

Where either fails, an agent can run the command in a pty it controls and type the value it read from the file: every
check passes there. tswap doesn't defend against that; a sandbox or an MCP layer does. And an agent whose commands run
inside your terminal's own session (sharing its controlling terminal), such as a shell-integrated tool, can raise the
prompt while sudo's cached ticket is live and draw a question of its own over it: what you type in answer is compared,
and recorded if the agent planted it. Agents that start their commands in a new session without a controlling terminal
cannot (as measured with Claude Code on 2026-12-09: its commands run in a new session with no controlling terminal,
`tty_nr` 0): the ticket is bound to your terminal, and `rule add` refuses a process without one. For
an agent that works in your terminal's session, run `sudo -k` before letting it work there, and after a `rule add`. The details, and what the
checks can't detect, are in [security-model.md](security-model.md#typing-an-attach-entry-what-rule-add-establishes).

### The operator's attach policy (ptrace and terminals)

`rule add|move attach-setting` takes two of its checks from the operator rules file, so an agent can't change them:
the file is root's and read through the same trusted read as every rule (an untrusted, ignored or invalid file refuses;
it never falls back to a default). Four keys, after `attach_settings`, in the operator file only (a repository's
`.tswap/detection.json` can't hold them):

| Key | Values | When absent |
|---|---|---|
| `attach_ptrace_check` | `off`, `warn` or `refuse`, exactly (lower case) | `warn` |
| `attach_allow_terminals` | names from the table below | none allowed |
| `attach_terminal_variables` | an environment variable name (a letter or `_`, then letters, digits or `_`, at most 128 characters), or `NAME=value` with a value of 1 to 128 printable ASCII characters without spaces or `'` | none added |
| `attach_terminal_programs` | a process-name prefix of 1 to 15 characters: letters, digits, spaces and `. _ + - :`, not starting or ending with a space | none added |

```json
{
  "key_words": [], "value_prefixes": [], "exclude_keys": [], "exclude_paths": [], "attach_settings": [],
  "attach_ptrace_check": "refuse",
  "attach_allow_terminals": ["kitty"],
  "attach_terminal_variables": ["ALACRITTY_SOCKET", "TERM_PROGRAM=WarpTerminal"],
  "attach_terminal_programs": ["foot"]
}
```

The commands are the supported way to change them; they take the lock and check the current file as every `rule add`
does: `sudo tswap extract rule set ptrace-check off|warn|refuse`, and `sudo tswap extract rule add|remove` with
`allow-terminal <name>`, `terminal-variable <NAME or NAME=value>` or `terminal-program <prefix>`. `tswap extract rule
list` shows the four settings (`warn (the default)` when the key is absent) and, on Linux, the built-in terminal names.
A hand edit is validated on every load like any other entry: a malformed one stops every `extract` run with exit 1. A
repeated entry, or one equal to a built-in marker, loads with a warning; an entry equal to a built-in marker is kept,
and an allow entry never lifts it. An empty list reads as absent and is dropped at the next write. A tswap built before
these keys refuses a rules file that holds any of them: exit 1 on every `extract` run and every command that changes a
rule, a loud, fail-closed failure (`rule list` shows the file as `(invalid: …)` and exits 0). A file without them is unchanged, so going back to an older tswap is safe until one is set.

The entries are public, like every rule: an allow, variable or program entry, and a `NAME=value` value above all, sits
in argv, your shell history and the world-readable rules file. Never use a secret's value as a marker.

The settings act on Linux only. On macOS `rule add|move attach-setting` refuses before it reads the file; the keys are
still validated there (every `extract` reads the file), the commands write them and `rule list` shows them. Windows
has no rules file: the commands refuse there as every rule change does.

**ptrace (`attach_ptrace_check`).** With `kernel.yama.ptrace_scope` 0, any program running as you can attach to your
terminal emulator or shell and type into it, or rewrite the variables and the process names the terminal check looks
for, so the chain and terminal checks prove nothing (condition 1 under "What the checks establish" fails). `warn`, the
default, prints one warning line before the vault opens and goes on; `refuse` stops with the fix; `off` doesn't look.
At 1 or more nothing is printed. The fix: `sudo sysctl -w kernel.yama.ptrace_scope=1`, kept in a file under
`/etc/sysctl.d/` whose name sorts after Fedora's `/usr/lib/sysctl.d/10-default-yama-scope.conf` (which sets 0), for
example `kernel.yama.ptrace_scope = 1` in `/etc/sysctl.d/90-ptrace.conf`. A missing or unreadable
`/proc/sys/kernel/yama/ptrace_scope` counts as 0 (Yama is probably not in the kernel); its text says to run a kernel
with the Yama module enabled (`yama` listed in `/sys/kernel/security/lsm`). A file that holds anything but 0, 1, 2 or 3
counts as 0 too, and its text says so. tswap reads Yama only: SELinux's
`deny_ptrace` boolean, a seccomp filter or another LSM's policy aren't seen, so an operator who relies on one sets
`off`. Raising the scope acts on new attaches only: a tracer attached while it was 0 stays attached, so restart the
terminal and the shell (or log in again) after raising it. At 1, a process your own shell started can still attach to
its own children. Whether `rule add` should refuse at 0 is now the operator's setting.

**Terminals.** By default the chain check refuses these thirteen, found by these markers in the processes the command
and its terminal run under:

| Name | Refused as | Variables (any value) | Variable = value | Process names starting with |
|---|---|---|---|---|
| `tmux` | tmux | `TMUX` | | `tmux` (`tmux: server`, `tmux: client`) |
| `screen` | GNU Screen | `STY` | | `screen` |
| `zellij` | Zellij | `ZELLIJ`, `ZELLIJ_SESSION_NAME`, `ZELLIJ_SESSION_ID`, `ZELLIJ_SOCKET_DIR` | | `zellij` |
| `dtach` | dtach | | | `dtach` |
| `abduco` | abduco | `ABDUCO_SESSION`, `ABDUCO_SOCKET` | | `abduco` |
| `vscode` | VS Code's terminal | | `TERM_PROGRAM=vscode` | |
| `jetbrains` | a JetBrains IDE's terminal | | `TERMINAL_EMULATOR=JetBrains-JediTerm` | |
| `kitty` | kitty | `KITTY_WINDOW_ID`, `KITTY_PID`, `KITTY_LISTEN_ON`, `KITTY_PUBLIC_KEY` | | `kitty` |
| `wezterm` | WezTerm | `WEZTERM_PANE`, `WEZTERM_UNIX_SOCKET` | | `wezterm` |
| `konsole` | Konsole | `KONSOLE_DBUS_SERVICE`, `KONSOLE_DBUS_SESSION`, `KONSOLE_DBUS_WINDOW`, `KONSOLE_VERSION` | | `konsole` |
| `neovim` | Neovim's terminal | `NVIM`, `NVIM_LISTEN_ADDRESS` | | `nvim` |
| `vim` | Vim's terminal | `VIM_TERMINAL` | | `vim`, `gvim` (`vim.basic`, `vim.gtk3`) |
| `emacs` | an Emacs terminal or shell | `INSIDE_EMACS` | | `emacs` (`emacs-<version>`, `emacs-pgtk`, `emacs-nox`, ...) |

A variable name matches exactly (case-sensitive); a value marker matches the whole value ignoring ASCII case; a process
name matches by prefix ignoring ASCII case. `ZELLIJ_SOCKET_DIR` is one a user may set: if you export it everywhere,
run `rule add` without it. Each refusal names the terminal and the command that allows it (`sudo tswap extract rule
add allow-terminal kitty`). An allowed terminal prints a one-line warning on each run in it. **Allowing a terminal
means accepting that other programs can type into it**: for a run inside it, the two conditions under "What the checks
establish" can't be met, and the entry no longer shows that you typed the value. An allow entry lifts only its own
terminal's markers: kitty allowed, a run in tmux inside kitty still refuses with tmux's text.

Your own markers add to the list. `attach_terminal_variables` holds a variable name (matched exactly, case-sensitive,
any value or none) or `NAME=value` (the name exactly and the whole value ignoring ASCII case, never a prefix:
`TERM_PROGRAM=WarpTerminal` matches `warpterminal`, not `WarpTerminal2` or `Warp`). A value marker matches one value
only: where a terminal's value carries a version, a pid or a socket suffix, add the name alone. `attach_terminal_programs`
holds a process-name prefix (ignoring ASCII case). Each match refuses, naming the entry and the command that removes
it. No allow entry lifts one of your own markers, even one equal to a built-in marker: an operator who added `TMUX` and
allows `tmux` is refused by their own entry. Your markers share the built-in ones' limit: a terminal started by a
launcher or wrapper that removed its variables (`env -u`) shows none of them, whoever listed them.

**Alacritty** is not listed, a known limit: it sets `ALACRITTY_SOCKET`, and `alacritty msg` can change its live
configuration, key bindings included, though it sends no input. Turn that off (`ipc_socket = false` under `[general]`
in `alacritty.toml`), use foot or xterm, or refuse it yourself: `sudo tswap extract rule add terminal-variable
ALACRITTY_SOCKET`.

### Taking a stored value back

To turn a value that an earlier run stored as secret `S` into a field:
1. check that `S` holds nothing else: its `consumers` field lists every place `extract` recorded. Deleting `S` breaks
   every other marker that fills from it, and a value used as a secret elsewhere is not a setting;
2. read it with `sudo tswap get S` and put it back in the file in place of the marker;
3. delete `S` with `sudo tswap delete S` (`rule add` and the fill-time check refuse a value the vault holds);
4. `sudo tswap extract rule add attach-setting '<location>'`, typing the value (or `rule move`, for an entry whose
   clone moved);
5. run `extract`.

If `rule add` refuses or you abandon it, nothing is lost: the value is in the file, and the next run stores it again,
or suggests it again if it reads as a setting.

## Environment variables

| Variable | Effect |
|----------|--------|
| `TSWAP_CONFIG_DIR` | The config directory to use; overrides everything else, including the `sudo` home lookup |
| `TSWAP_YUBIKEY_SERIAL` | The YubiKey to unlock with when several are plugged in (see [Several YubiKeys plugged in](setup.md#several-yubikeys-plugged-in)); `sudo` drops it unless kept |
| `XDG_CONFIG_HOME` | Linux: the config base, when it is an absolute path (a relative one is ignored) |
| `XDG_RUNTIME_DIR` | Linux and macOS: where `run` puts the private folder holding the filled copies of its `{{@file}}` tokens, when it is an absolute path to a folder of your own (not a symlink) that no group or other user can write to; otherwise the temp folder. `slot enrol --via` keeps the socket of its shared SSH connection in `$XDG_RUNTIME_DIR/tswap-ssh` (a folder of your own, 0700; without the variable `<temp folder>/tswap-ssh-<uid>`) |
| `TSWAP_AGENT_SOCK` | The tswap agent's socket path (Unix only), for commands and for `agent start\|serve`, like `SSH_AUTH_SOCK`; it picks a path, not a trust level (the server's uid is checked as always). `sudo` drops it: root's commands find the vault owner's agent by the vault folder's owner (see [Which agent a command asks](vault-password-and-agent.md#which-agent-a-command-asks)) |

Commands that need no vault (`--help`, `<command> --help`, `--version`, `version`, `prompt`, `prompt-hash`, `completion`,
`installscript`, `broker forward`, `broker call`) work without a home folder; the others say "Cannot determine the config folder"
if there is none and `TSWAP_CONFIG_DIR` isn't set.

> **macOS and sudo:** tswap releases before 0.1.0 used `~/.config/tswap/` under `sudo` (and
> `~/Library/Application Support/tswap/` otherwise). If your vault is only in `~/.config/tswap/`,
> tswap stops and tells you to move it (or to set `TSWAP_CONFIG_DIR`); if both folders hold a
> vault, it refuses until you choose. It never moves or picks one by itself.

> **Upgrading from an earlier version?** tswap automatically renames `tswap-poc` to `tswap` on first run if the old directory exists and the new one does not. If both directories are present (e.g. you ran `init` twice), move your files manually: rename the `tswap-poc` folder beside the config directory (see [Files](#files)) to `tswap`, for example `~/.config/tswap-poc/` to `~/.config/tswap/` on Linux, `~/Library/Application Support/tswap-poc/` to `~/Library/Application Support/tswap/` on macOS, and `%APPDATA%\tswap-poc\` to `%APPDATA%\tswap\` on Windows.

## Files

| Platform | Config directory |
|----------|-----------------|
| Linux | `$XDG_CONFIG_HOME/tswap/` (only an absolute `XDG_CONFIG_HOME` counts), else `~/.config/tswap/` |
| macOS | `~/Library/Application Support/tswap/` (also under sudo; see the macOS note under [Environment variables](#environment-variables)) |
| Windows | `%APPDATA%\tswap\` |

`extract`'s rules live outside the config directory: `/etc/tswap/detection-rules.json` and its lock
`/etc/tswap/detection-rules.json.lock` (Linux and macOS, root's; `extract rule add|remove` writes them), and
`.tswap/detection.json` at a repository's work-tree root (`key_words` only).

The kinds of vault, in the words these pages use:

- A **keyring vault** keeps a random vault key wrapped once per slot (a YubiKey, a TPM, a Secure
  Enclave, the recovery key), so each slot opens it on its own.
- A **record vault** (or record-store vault) keeps one encrypted file per secret in a vault folder,
  with its keyring there too. Every vault `init` makes since 0.2 is a record vault and a keyring
  vault.
- A **classic** vault (from 0.1) is one encrypted file, `secrets.json.enc`; its `config.json`
  holds either an XOR share (two YubiKeys) or a keyring. tswap 0.2 only converts or exports it
  ([upgrading-from-0.1.md](upgrading-from-0.1.md)).

A **classic** vault:

```
<config directory>/
├── config.json         # this machine's config: YubiKey serials + XOR share, or the keyring and slot id
└── secrets.json.enc    # AES-256-GCM encrypted secrets database
```

A **record-store** vault (`migrate --to-records`, `init --vault-dir`) keeps only this machine's
`config.json` in the config directory (its slot, origin id and clock; never synced) and the
shareable part in the vault folder:

```
<vault folder>/          # default <config directory>/vault; --vault-dir puts it anywhere
├── keyring              # the vault key, wrapped once per slot
├── vault-password       # only with a vault password: Argon2id salt and parameters, verifier, key check
└── records/<hash>       # one encrypted record per secret; the file name is a keyed hash of the name
```

`vault-password` holds nothing usable without the vault key: its verifier and key check are
keyed with the vault key. If a sync tool leaves two different
copies, every password operation refuses until you keep one (`The vault folder has two different
vault-password files (...)`); a byte-identical copy is deleted on the next password write (only a
file matching the sync tools' conflict-copy names, never `vault-password` itself; a sync tool that
propagates that deletion does no harm). A lone conflict copy with no `vault-password` file refuses
too, and asks you to rename it to `vault-password` if it holds this vault's password.

The tswap agent's socket lives in the vault user's run folder, never in the config or vault
folder: `/run/user/<uid>/tswap/agent-<16 hex>.sock` on Linux (else `~/.cache/tswap/run/`),
`~/Library/Caches/tswap/run/` on macOS, a named pipe on Windows; a password broker's control socket
is `broker-<16 hex>/control.sock` in the same folder.

The YubiKey lock (several tswap commands take turns at the key, [setup.md](setup.md#several-tswap-commands-at-once))
is `~/.cache/tswap/yubikey.lock` on Linux and macOS (the invoking user's under sudo) and
`%LOCALAPPDATA%\tswap\yubikey.lock` on Windows, never in the config or vault folder. It is empty, and safe to
delete when no tswap runs.

A command that backs up `config.json` before it writes (`slot add`, `slot merge` and others) copies
it to `config.json.bak-<UTC timestamp>` beside it (for example `config.json.bak-20261105T120000123Z`,
with `-1`, `-2` added when two fall in one millisecond), never overwriting an earlier backup. Under
sudo the backup is written as the folder's owner, mode 0600.

On Linux and macOS the folders are created 0700 and the files 0600; when a command opens a record
vault, vault-folder files and folders that others can read (a sync tool may loosen them) are
narrowed, with a notice, and the config folder and `config.json` before the first write; only files
you own are changed, and under sudo only a write narrows them, as the folder's owner. A classic
vault is narrowed only before a write. Windows: the profile folder's permissions apply.

