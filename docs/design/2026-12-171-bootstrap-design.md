# #171 bootstrap design: `tswap extract`

Design for [#171](https://github.com/stevedcc/TokenSwap/issues/171), 2026-12-04, for owner approval. It builds on the
spike record ([2026-12-171-bootstrap-spike.md](2026-12-171-bootstrap-spike.md)) and the owner's decisions recorded on
#171 that day. This text is authoritative over the spike where they differ. Decisions I made myself (not the owner)
are marked **(my call)**; each is fail-closed or a detail the owner left open.

## Intent

A user who adopts tswap on an existing repository has plaintext secrets in its config files. Today the only ways in
are slow (`sudo tswap add`, one at a time) or unsafe (the agent reads the file). Making the safe path harder than the
unsafe one is a real vulnerability (#171, "Why this is the highest-leverage gap"). `tswap extract` reads the files,
finds the secrets, stores them in the vault and rewrites each one in place as a `# tswap:` marker. All of this
happens inside tswap's process. The agent that runs it learns names, counts and locations, never a value.

**Goals**

- One command takes a file or a folder of YAML and JSON config to markers plus a populated vault, without sudo.
- Outside the replaced values the file stays byte-identical, and filling the markers back gives exactly the original
  scalars: the same value, style and tag.
- Every detected secret ends up in the vault. A value that can't be rewritten is still stored, is left in place, and
  is reported as a plaintext secret left in place, with a non-zero exit code.
- No silent clean bill: values that look suspicious and files that were not read are listed.

**Non-goals (v1):** XML (deferred), Helm templates and other Go templates, `.env` and `.properties` (line-based,
`tocomment` covers them), an interactive operator mode that shows values under sudo (a later brief, not designed
here), rotating the extracted secrets, rewriting git history.

**Anti-goals** (things it must never do): print or log a value or anything derived from one (length, hash, prefix);
write a backup or temporary copy of the original; overwrite an existing secret's value; round-trip the file through a
YAML or JSON writer; fall back to a different quoting style than the one recorded when a fill can't be exact; read
an exclusion from a file the agent can write.

## The command

```
tswap extract <file|folder>... [--dry-run] [--json] [--prefix <prefix>]
```

The name is #171's working name. It fits tswap's verbs (`ingest`, `create`, `redact`); `import` and `adopt` are
taken. No sudo: like `ingest`, it only adds to the vault. **(my call)** It refuses to run privileged (root, or under
sudo), with the message `extract runs as the vault user, without sudo (an operator mode under sudo isn't built yet).`
That leaves room for the operator mode later, and keeps a root-owned file from being written.

- **Inputs.** Files are read by extension: `.yaml` and `.yml` as YAML, `.json` and `.jsonc` as JSON (owner decision
  1). A folder is walked recursively for those extensions. Skipped and listed as not read: `.git/`, symbolic links,
  files over 4 MiB **(my call)**, files that aren't valid UTF-8 (strict decoding), Helm templates (any file under a
  `templates/` folder that has a `Chart.yaml` beside it, and every `*.tpl`), and `*.xml`, `*.config`, `.env*` and
  `*.properties` files named on the command line or found in the walk.
- **Agent-mode output** (stdout, one block per file; key paths and file paths go through `Validation.TerminalSafe`):

  ```
  charts/app/values-prod.yaml:
    ✓ line 4  postgresql.auth.password -> app-values-prod-postgresql-auth-password (new)
    ✓ line 9  redis.auth.password -> redis-password (already in the vault)
    ⚠ line 12 tls.key -> app-values-prod-tls-key: plaintext secret left in place (stored). A literal block
      tswap can't write back yet. Edit that value to a marker by hand (key: ""  # tswap: app-values-prod-tls-key)
      or move it out, before anything else reads this file.
    ? line 20 webhook.url: looks like a secret (high entropy); not stored. If it is one, store it with
      'tswap ingest' and replace it by hand.
  charts/app/templates/secret.yaml: not read (a Helm template)

  Summary: 2 converted (1 new, 1 already in the vault), 1 plaintext secret left in place, 1 suspicious value
  not stored, 1 file not read.
  Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat
  them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
  ```

  A summary never says the files are clean while anything was left in place, reported or not read (as T60 did for
  `tocomment`). The git warning appears when a `.git` folder or file is found above any written file; tswap doesn't
  run git **(my call)**.
- **`--dry-run`** prints the same report with "would" ("would convert", "would be left in place"), writes nothing and
  returns the same exit code a real run would. It opens the vault's metadata, as `tocomment --dry-run` does, to show
  reuse and collisions. B1's dry run comes before vault support and shows every name as new.
- **`--json`** prints one object: `files` (`path`, `status`: `read` | `not-read`, `reason`), `items` (`path`, `line`,
  `column`, `key_path`, `action`: `converted` | `left-in-place` | `suspicious`, `name` when stored, `reused`: `new` |
  `vault` | `run` | `previous`, `reason`: a code from the refusal table), and `summary` counts. Source-generated
  serialisation, as `CliJsonContext` uses.
- **`--prefix`** replaces the file part of derived names (see Ingest).
- **Exit codes (3 decided by the owner, 2026-12-04):** check's are 0 for OK, 1 for missing, 2 for warnings (`CheckCommand.cs:88-93`), and every
  `TswapException` exits 1 (`CliHost.cs:111`). Extract keeps those meanings and adds 3:

  | Code | Meaning | Precedence |
  |---|---|---|
  | 0 | every detected value converted, nothing reported, every file read | |
  | 1 | error: nothing written, neither the vault nor any file (usage, vault, a file that fails to parse, verification) | first |
  | 3 | at least one plaintext secret left in place (stored or not) | over 2 |
  | 2 | done, with warnings only: suspicious values not stored, files not read | |

  An agent or a CI job can act on 3: stop, and ask the human to fix the listed lines.

## Detection

Each value scalar is judged on its key path, its value and its position. The spike's section 5 lists what exists
today; this design reuses its shape rules and fingerprints. The match is on **words**, not substrings: the last key is
split on `_ - .` and camelCase boundaries and lowercased. `Redact.cs:23`'s substring match (`monkey`) is left as it is.

1. **K, the key-name allow-list (built in):** `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`,
   `secret`, `token`, `apikey`, `credential`, `credentials`, `dsn`, `auth` (alone); the pairs `api key`,
   `access key`, `secret key`, `private key`, `client secret`, `connection string`.
2. **V, value shapes, whatever the key:** a PEM private key, a JWT, a vendor prefix (`ghp_`, `gho_`, `github_pat_`,
   `glpat-`, `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AKIA` plus 16 of `[0-9A-Z]`, `AIza`), a URL with a password in its
   user info, a connection string holding `Password=` or `Pwd=`. Owner decision 5: the whole value is the secret.
3. **X, exclusions; they beat K and V:** empty values and nulls; booleans; keys whose last word is `existing`, `name`,
   `ref`, `file` or `path` (`existingSecret`, `secretName`, `secretKeyRef`, `passwordFile`); values that are
   `${…}`, contain `{{`, or already are a marker.
4. **Stored and converted:** (K or V), not X. Owner decision 4: a non-string value (a number) counts too.
5. **Suspicious, never stored** (reported as `?`, exit 2): an entropy hit with no K or V. The measure is Shannon
   entropy of at least 3.5 bits per character over at least 20 characters, or a run of 32 or more base64 or hex
   characters (#9's measure, shared with `ingest`'s future warning). **(my call)**: only K and V hits are stored, so a
   false positive from entropy can't fill the vault.

**Rule files.** The grammar is literal words, word pairs and prefixes; there are no regular expressions. snake_case
JSON, as `broker.json` uses:

```json
{ "key_words": ["vault token", "sas"], "value_prefixes": ["acme_live_"],
  "exclude_keys": ["public key"], "exclude_paths": ["fixtures/**"] }
```

- **Operator file**, `<config dir>/detection.json`, on the `broker.json` trust model (owner decision 3). It is the vault
  user's file and is changed only through `sudo tswap extract rule add|remove <key-word|value-prefix|exclude-key|exclude-path> <text>`,
  under an edit lock like `BrokerConfigFile.LockForEdit` (`TswapCore/Broker/BrokerConfigFile.cs:135`).
  `tswap extract rule list` needs no sudo. It may hold all four lists.
- **Repository file**, `.tswap/detection.json` at the root of the git work tree that holds the input (found by walking
  up to `.git`; none outside a work tree). It is **widen-only**: `key_words` and `value_prefixes`. Any other key fails
  the run (exit 1) with `.tswap/detection.json: '<key>' isn't allowed here; exclusions go in tswap's own detection
  rules (sudo tswap extract rule add …).`
- **Precedence:** words and prefixes are the union of built-in, operator and repository lists. Exclusions are the
  built-in X plus the operator's; an exclusion beats every match. Nobody removes a built-in rule (as in T68b).
- **Validation fails closed on load:** a malformed file, an unknown key, an empty word, a non-printable word, a prefix
  shorter than 3 characters or a duplicate refuses the run and names the file, the list and the index, as
  `broker.json` errors do.

## Parsing

**YAML** (spike, section 1): YamlDotNet's low-level `Parser` over a `Scanner(reader, skipComments: true)` wrapped in
an `IScanner` decorator that records each `Tokens.Scalar`'s `Start`/`End`. A value's span is its token's span, which
is matched to the event by `End`. The reflection serialiser is never used (35 AOT warnings in the spike).

- Strip a leading U+FEFF before parsing and add 1 to every offset; the bytes are written back as they were.
- Depth cap: stop with exit 1 when the running sum of `ParsingEvent.NestingIncrease` passes 64 (the spike measured
  52 s for 100,000 unbounded levels).
- **Duplicate keys** in one mapping, which the parser accepts: both values are converted, under distinct names (the
  collision rule), so the file keeps its exact meaning, whichever one its reader takes **(my call; the spike
  proposed refusing)**.
- A parse error stops the whole run with exit 1 and **never prints the parser's message**. The message is
  `<file>: line L, column C: not valid YAML; nothing was changed.` The spike showed that `System.Text.Json`'s messages
  carry input bytes (`'0xEF' is an invalid start of a value`). Parser messages are treated as value-bearing, both
  libraries' alike.

**JSON:** `Utf8JsonReader` with `CommentHandling = Skip` and `AllowTrailingCommas = true` for **both** extensions
**(my call)**. The rewrite keeps the file's bytes, so a `.json` file its consumer accepts with comments stays exactly
as accepted; content that isn't JSON even then is refused (owner decision 1). Skip a UTF-8 BOM before the reader,
which rejects it. Duplicate keys get the same treatment as in YAML. A value that `GetString` can't decode (a lone
surrogate escape) is **not stored**: tswap can't know its exact value (see "Left in place").

## The marker vocabulary

The owner's principle: where metadata recorded at extract time lets the fill reproduce the original exactly,
convert, don't refuse. **Per-occurrence layout goes on the marker** (one secret can be plain in one file and
double-quoted in another). **Value properties go on the record**, as fields. Metadata never holds the value or
anything derived from it.

**Marker grammar:** `# tswap: NAME[:previous|:totp|:discarded][:WORD]...`. WORD comes from a closed allow-list.
Each word appears at most once, extract writes them in the order of the table, and an unknown or conflicting word
refuses with the marker's line.

| Word | Meaning | Brief |
|---|---|---|
| `plain` | write unquoted (YAML plain scalar, or a JSON number) | B2 |
| `single` | write YAML single-quoted (`'` doubled) | B2 |
| (none) | today's double-quoted fill, unchanged | |
| `literal`, `folded` | write a block scalar of that kind | B5 |
| `strip`, `keep` | its chomping indicator (`-`, `+`); without either it clips | B5 |
| `indent1` … `indent9` | its content indentation relative to the key line's | B5 |
| `node` | the value is the line's empty scalar found by parsing, not after `key:` (sequence entries, node properties, a value on its own line, a document root) | B5 |
| `node1` … `node9` | the same, the k-th scalar starting on that line, keys included (flow collections) | B5 |

Conflicts: `plain` with `single`; `literal` with `folded`; chomping or indent without a block kind; `node` with
`nodeK`; any block word or `node` word in a JSON file.

**Colon-joined, not the space-separated form first proposed in the owner's decision 4 (decided by the owner,
2026-12-04).** I checked this
against copies of today's `apply` regexes (`Apply.cs:10`, `:14`, `:17`, `:20`), and the owner's spelling doesn't
make older versions refuse:

| Marker | Today's `apply`/`run {{@file}}` |
|---|---|
| `pin: ""  # tswap: pin plain` | **filled, double-quoted**, as secret `pin` (silently wrong) |
| `pin: ""  # tswap: pin:previous plain` | **filled, double-quoted**, as `pin:previous` |
| `pin: ""  # tswap: pin:plain` | refused: `Unknown marker '# tswap: pin:plain'` (`Apply.cs:79-82`) |
| `pin: ""  # tswap: pin:previous:plain` | refused the same way |

`AnyMarkerRegex` ends a marker at white space, so a word after a space is invisible to it. Every new word is
therefore colon-joined, and every marker an older version can't fill exactly carries at least one word. Older
`check` matches `pin` and reports it OK, which is harmless: it can't fill anything.

**The fill (B2 for `plain`, `single` and JSON; B5 for the rest).** A file is filled by the new engine when any of its
markers has a word, or when it is JSON. Otherwise today's line engine runs unchanged, so Helm templates and other
non-YAML files named `.yaml` that work today keep working. The new engine parses the file with the same scanner,
finds each marker comment's line and the empty scalar the marker names, and writes the value in the recorded form.
It keeps the file's line endings. It then **re-parses the filled document and refuses the file** (exit 1, naming the
line) unless, for every marker:

- **`plain`:** the written text re-parses as exactly one plain scalar with identical text, with no structure, comment
  or line break (owner decision 4). In JSON it must be exactly one number token whose text is the value.
- **every other form:** the re-parsed scalar has the stored value and the recorded style.

It never falls back to another style. `check` learns the vocabulary and reports a malformed marker (status
`bad-marker`, exit 1). `run {{@file}}` reports each form it wrote for redaction: the unquoted text, the single-quoted
escaping, the JSON escaping and the block-indented lines.

**JSON marker** (owner decision 1): the string value **is** the marker, `"password": "# tswap: db-password"`, or
`"pin": "# tswap: pin:plain"` for a number. The fill replaces the whole string token with the value JSON-encoded
(`JsonEncodedText` with `UnsafeRelaxedJsonEscaping`), or for `plain` with the raw number. `check`'s line regex already
finds the text (`Check.cs:8`). `tocomment` refuses JSON (#496).

**Value properties on the record: the well-known field `charset`** (`digits` | `alnum`), set by extract on every
secret it stores from a `plain` occurrence, and validated in `FieldRules.Validate`:

- `digits`: the value is ASCII digits. `alnum`: anything else written `plain`.
- `rotate`, and `create` given `--field charset=…`, generate from that set. `digits` never starts with `0` (a leading
  zero reads as octal in YAML 1.1 and is dropped in 1.2) and keeps to 15 digits or fewer (a JSON reader that uses
  doubles stays exact). `alnum` is ASCII letters and digits, starting with a letter, at least 8 characters, so it can't
  read as a number, a boolean or null in YAML 1.1 or 1.2.
- With `charset` set, `rotate`'s default length is the current value's length (rotate reads the current value
  already, AGENTS.md "decrypt only what they use").
- `ingest --rotate` with a value outside the set warns on stderr and still stores it. The owner prefers warnings over
  refusals, and the fill refuses anything that isn't plain-safe anyway.

## Refusal table: what converts, when, and what stays

"Left in place" means stored, the span unchanged, reported `⚠` and exit 3. A shape listed for a later brief is
left in place until that brief lands.

| Shape | Outcome | Brief | Why no metadata helps (refusals only) |
|---|---|---|---|
| `key: "…"` (double-quoted), on one or several lines | converted, no word | B3 | |
| `key: …` (plain) and `key: '…'` (single), on one or several lines, `? k⏎: v` | converted, `plain` / `single` | B3 | |
| non-string plain value (`pin: 1234`) | converted, `plain` | B3 | |
| literal or folded block, any header (indicators, comment carried after the marker) | converted, `literal`/`folded` + chomp + `indentN` | B5 (left in place in B3) | |
| sequence entry, node properties (`&a`, `!!str`, `!t`), value on its own line, document root | converted, `node` | B5 (left in place in B3) | |
| a value inside a flow collection, on one line or several | converted, `nodeK` | B5 (left in place in B3) | |
| duplicate keys | both converted, distinct names | B3 | |
| JSON string; JSON number | converted (sentinel); `plain` | B4 | |
| marker-shaped text before the value on its line (a key holding `# tswap:`) | left in place (`marker-text`) | | older fills read the line's first marker-shaped text and could fill a different secret; no word can stop an old reader |
| a secret as a mapping **key** | left in place (`key`) | | a marker fills values; replacing a key changes the structure |
| a value the fill can't reproduce in its recorded style (for example single-quoted over lines with an empty line, so the value holds a line break) | left in place (`style-not-exact`) | | the in-process fill verification failed; the style is never changed |
| an occurrence of a stored value outside any detected scalar (in a comment, in a larger value) | left in place (`elsewhere`) | | not a scalar the marker can name |
| a value tswap can't store exactly: invalid UTF-16 or UTF-8, over the 64 KiB ingest cap (`Validation.cs:126`), or a merge's set-aside value (as `tocomment`) | left in place, **not stored** (`not-storable`) | | the exact value isn't known or can't be kept |
| an alias `*x` | not a value: its anchor's scalar is the one handled | | |

## Ingest

- **Names (my call):** `<prefix>-<key path>`. The prefix is the file's stem; when the stem is generic (`values`,
  `config`, `settings`, `secrets`, `appsettings`, `application`), it is the parent folder's name plus the stem
  (`charts/app/values-prod.yaml` gives `app-values-prod`). `--prefix` replaces it.
  - A key path's segments are lowercased and joined with `-`. Each character outside `[a-z0-9_-]` becomes `-`, runs
    of `-` collapse, and the ends are trimmed. A sequence index is its number. An empty segment becomes `x`. A file
    holding several documents gets `docN` for the second and later documents.
  - Over 64 characters (`Validation.cs:124`): the first 55 characters, a `-`, and 8 hex digits of SHA-256 over the
    untruncated **name** (derived from paths, never from the value).
- **Collisions:** a name taken in the vault by another value, or by another value earlier in the run, gets `-2`,
  `-3`, and so on, in file order.
- **Dedupe within the run:** the same value (ordinal string equality, in process) is stored once, under the first
  occurrence's name.
- **Dedupe against the vault, without decrypting:** a matcher from metadata, as `redact` builds it
  (`FingerprintRedaction.Matcher`), scans each value. A `FingerprintHit` with `Start == 0`,
  `Length == value.Length` and `Kind == VariantKind.Plain` (`TswapCore/Fingerprints/FingerprintIndex.cs:83`,
  `SecretVariants.cs:13`) means "already stored":
  - a current value: the marker reuses that name;
  - only a previous value: the marker is `NAME:previous`, and the report says this file uses the value from before
    NAME's last rotation **(my call)**;
  - a burned secret: reused, with the burned warning `check` gives;
  - a merge's set-aside value: left in place, as `tocomment` does.

  An equality is reported ("already in the vault"), never a value. `tocomment` already reveals as much.
- **Fields written with each new secret** (one write, as value commands with `--fields` do):
  - `consumers`: `file:<path relative to the work tree, or as given>#<key path>`, with one more line for each other
    occurrence;
  - `kind`, from the rule that hit: `password` for K password words, `private-key` for PEM, `token` for JWTs and
    vendor prefixes, `connection-string`, otherwise unset;
  - `charset` when `plain`.

  A reused secret gets its `consumers` lines appended. The field check against stored values (docs/commands.md,
  "No secret in a field") still applies; a refusal there leaves that occurrence in place.
- Extract never changes an existing value, so it needs no sudo, like `ingest`.

## The rewrite

1. **Plan, in memory, for every file:** parse, detect, assign names, and build each file's rewritten text. Each
   replaced span becomes `""  # tswap: NAME[:words]`. A block's header comment is carried after the marker. Under
   `keep` chomping the trailing line breaks are part of the span; otherwise the span ends at the last content line.
2. **Verify, in memory, per file:**
   - (a) the text outside the spans is identical, compared character by character;
   - (b) the rewritten text parses with the same event structure, and every untouched scalar is unchanged (value,
     style, tag, anchor);
   - (c) the new fill engine, run against an in-memory map of the planned values, gives a document whose scalars
     equal the original's exactly.

   An occurrence that fails (c) moves to left in place (`style-not-exact`) and the file is planned again, once. A
   file that still fails is left unchanged and reported (exit 1 for that run).
3. **Commit the vault once** for the whole run (every new secret and field, as `import` writes several records).
4. **Write each file atomically:** a temporary file in the same folder with the original's mode, flushed and renamed
   over the original. Before the rename, check that the original's size and SHA-256 still match what was read; if they
   don't, leave that file and report it changed during the run. No backup is written.
5. If a file write fails after the vault commit, the secrets are already stored. A second run finds them by
   fingerprint, reuses the names, and converts the rest, so the run can be repeated safely.

## Leftovers and `check` (owner, 2026-12-04: "leaving secrets in place will burn them")

- A detected value that can't be rewritten is still **stored** when its exact value is known, so it has a name and is
  safe in the vault. Its span stays as it was, and it is reported as a plaintext secret left in place, with its name
  and what the human must do. The exceptions are `not-storable` (refusal table): that value isn't stored, and the
  report says so.
- **B6, `check --plaintext` flags leftovers by fingerprint (opt-in; decided by the owner, 2026-12-04).** With the
  flag, `check` unlocks the vault as `redact` does (metadata only), builds the same matcher and scans every file it
  checks for stored values in any variant. Each hit is a result with status `plaintext` and the secret's name
  (`  ✗ NAME (line N): plaintext value of a stored secret`), counted like a missing secret, exit 1 **(my call)**; it
  also runs when the files hold no markers. **Plain `check` is unchanged:** it still opens the vault only when it
  finds markers (`CheckCommand.cs:22-32`) and never scans for plaintext.
- The skill text from `tswap prompt` gains a rule: after `extract` exits 3, don't read the listed files until the
  human has fixed them and `tswap check --plaintext` passes.

## Threat model

- **Values stay in tswap's process.** They live in parser strings (not zeroable, as in `tocomment` today), the planned
  map, and the vault writer's buffers. Byte arrays tswap owns are zeroed after use (`CryptographicOperations.ZeroMemory`,
  as `Redact.cs` does).
- **No value or derived form leaves the process.** That covers stdout, stderr, `--json`, exceptions, the temporary
  file (it holds exactly what the final file holds) and a dry run. Derived forms include the value's length, hash,
  prefix and "which characters". Parser exception messages are never printed (they can carry input).
- **Names and paths aren't secrets, but they come from the file**, so they are printed through
  `Validation.TerminalSafe`. A name is `[a-z0-9_-]` by construction. A key that itself matches a V shape is printed
  as `[key]` **(my call)**.
- **Equality is the one disclosure** ("already in the vault as X"), as `tocomment` makes it today.
- **A file with leftovers still holds plaintext:** the agent must not read it until it is fixed (the skill rule, and
  `check --plaintext` from B6). Extract doesn't burn those secrets, because nothing has seen them. An agent that reads the file
  afterwards burns them as usual. Values already in git history are reported as exposed: rotate them and burn them.
- **Rules from the repository** can only widen detection, so an agent writing `.tswap/detection.json` can't hide a
  secret. Exclusions come only from the sudo-changed file.
- **Refusing privilege** keeps a root run from writing files a user owns or reading a vault that isn't the user's.

## Briefs (split on dependency seams)

| Brief | Provides | Consumes | Can run |
|---|---|---|---|
| B1 parse + detect + report | span scanner, YAML/JSON walkers, depth cap, BOM, detection (K/V/X, entropy), both rule files and `extract rule`, the report and `--json` shapes, exit codes; `extract --dry-run` without the vault | | first |
| B2 fill vocabulary v1 | marker grammar and word allow-list, the new fill engine (`plain`, `single`, JSON sentinel and `plain` numbers), verify-or-refuse, `check` `bad-marker`, `run {{@file}}` forms, the `charset` field with `rotate`/`create`/`ingest --rotate` | | parallel with B1 |
| B3 extract YAML | ingest, names, dedupe, fields, plan/verify/commit/write, leftovers and exit 3, dry run with the vault, the skill rule; converts the B3 rows | B1, B2 | after both |
| B4 extract JSON | JSON planning and rewrite | B3 | after B3 |
| B5 blocks and node positions | words `literal`/`folded`/`strip`/`keep`/`indentN`/`node`/`nodeK` in fill and extract; flips the B5 rows from left in place to converted | B2, B3 | after B3 |
| B6 `check --plaintext` | opt-in status `plaintext` by fingerprint; plain `check` unchanged | (none; `SecretMatcher` exists) | any time |
| #496 `tocomment` refuses JSON | | | any time |
| B7 `tocomment` on the parser (#470), 0.4 | | B1's scanner | after B1 |

v1 is B1 to B4 plus B6. B5 joins v1 if it is ready; until then PEM blocks are stored and left in place. B5 flips
assertions in B3's generated test from left in place to converted. This design sanctions that change; B5 names
the rows.

## Tests

- **One generated invariant test per extract brief** (brief-writer rules, "one invariant with one generated test").
  A deterministic generator crosses these shapes:
  - scalar style: plain, single, double, literal, folded;
  - chomping and indentation indicator;
  - position: key line, explicit key, sequence entry, own line, flow on one line, flow over lines, document root;
  - properties: none, anchor, tag, both, aliased elsewhere;
  - header and trailing comments;
  - LF and CRLF, with and without a BOM;
  - one or three documents;
  - duplicate keys;
  - values from the evil-values corpus (`TswapTests/EvilValues.cs`, #392), plus generated digits and `alnum`.

  For every generated file and every detected value:
  - **I1:** the value is converted, or left in place with a table reason (never both, never neither);
  - **I2:** outside the spans, bytes are identical;
  - **I3:** filling with the new engine and re-parsing gives the original scalars (value, style, tag, anchor);
  - **I4:** no form of any value appears in stdout, stderr or `--json`. Assert it with the fingerprint matcher over
    the captured output: every `VariantKind`, plus the JSON and YAML escapings;
  - **I5:** a left-in-place value is in the vault (or `not-storable`) and its span is unchanged;
  - **I6:** the exit code follows the counts.

  Per-shape counters with floors: each shape is converted at least N times and each reason is hit at least once. A
  counter at zero fails the test.
- **The same invariant for JSON (B4):** escapes, nesting, arrays, JSONC comments and trailing commas, BOM, CRLF,
  numbers, lone surrogates (`not-storable`).
- **Old-version refusal (B2):** a frozen copy of the 0.3.3 marker regexes (`Apply.cs:10`, `:14`, `:17`) asserts
  that every word and every combination extract can write is refused there. Today's engine gives the same result as
  before on every wordless marker file in the existing apply tests (CRLF aside), so no existing assertion changes.
- **Detection:** tables of key names (take T45's `RedactTests` rows), shapes, exclusions, entropy on fixed strings,
  and the rule files' validation (each malformed case named). The `plain` fill's refusals: a value with ` #`, `: `,
  a leading `&`, `*`, `!`, `-`, `?`, `@`, `%` or `` ` ``, a line break, and a value that re-parses as a different
  plain text.
- **Failure paths:** malformed YAML/JSON with an evil value placed at the error position (no value in the output,
  nothing written), the depth cap, a file changed during the run, a failed rename after the commit followed by a
  second run.
- Test vaults only (`TSWAP_TEST_KEY`), no real clock, no sleeps, no value in assertion messages.

## Left to the builder

- The exact text of every message beyond the ones fixed above (British English; no value; names and paths
  terminal-safe).
- Whether the atomic write reuses `DirectoryOwnerMatcher.WriteDurable` (`TswapCore/Keyring/DurableFileWriter.cs:65`)
  or a sibling that keeps the original file's mode. The behaviour above is fixed.
- The `--json` property order and the record types (source-generated).
- The internal shape of the span model shared by extract and the fill engine (B1 and B2 agree on it in their briefs).
- The N in the counter floors, and the corpus sizes.
- The ordering of output inside a file (file order is required; ties are the builder's).
- The exact tables of the docs task (docs/commands.md `extract` section, `check`'s new statuses, the `charset` field
  row, the marker vocabulary).

## Owner decisions on the design's questions (2026-12-04, design approved)

1. **Marker spelling:** colon-joined words (`pin:plain`, `pin:previous:plain`), because today's `apply` silently
   fills the space form double-quoted (table above). Decided.
2. **Exit code 3** for "plaintext secrets left in place", next to 0, 1 and 2. Decided.
3. **Leftovers in `check`:** opt-in, `check --plaintext` (unlocks like `redact`); plain `check` is unchanged.
   Decided.
