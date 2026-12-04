# #171 bootstrap design: `tswap extract`

Design for [#171](https://github.com/stevedcc/TokenSwap/issues/171), approved by the owner on 2026-12-04 and revised
after review round 1 the same day. **This body is authoritative**; the amendment history at the end is a record
only. It builds on the spike record ([2026-12-171-bootstrap-spike.md](2026-12-171-bootstrap-spike.md)) and overrides
it where they differ.

How decisions are marked:

- **#171 decision N:** the owner's nine answers on #171 (2026-12-04 14:00 UTC).
- **approval N:** the owner's three answers when approving the design (14:31).
- **brief decision N:** the owner's answers on briefs T72 and T73 (14:56).
- **ruling RN:** the controller's rulings on review round 1, each a fail-closed tightening.
- **(my call):** my own decisions; each is fail-closed or a detail the owner left open.

## Intent

A user who adopts tswap on an existing repository has plaintext secrets in its config files. Today the only ways in
are slow (`sudo tswap add`, one at a time) or unsafe (the agent reads the file). Making the safe path harder than the
unsafe one is a real vulnerability (#171, "Why this is the highest-leverage gap"). `tswap extract` reads the files,
finds the secrets, stores them in the vault and rewrites each one in place as a `# tswap:` marker. All of this
happens inside tswap's process. The agent that runs it learns names, counts and locations, never a value.

**Goals**

- One command takes a file or a folder of YAML and JSON config to markers plus a populated vault, without sudo.
- The file is unchanged except at the replaced values and the inserted markers. Filling the markers back gives
  exactly the original scalars: the same value, style, tag and, for an unquoted scalar, type.
- Every detected secret whose exact value is known ends up in the vault. A value that can't be rewritten is stored
  anyway, left in place and reported as a plaintext secret left in place, with exit code 3.
- No silent clean bill: values that look suspicious and files that were not read are listed.

**Non-goals (v1):**

- XML (#171 decision 6);
- Helm templates and other Go templates;
- `.env` and `.properties` (line-based; `tocomment` covers them);
- sequence entries, anchored or tagged values and flow collections (#171 decision 2: refused and reported in v1;
  converted in 0.4 by B5b);
- an interactive operator mode that shows values under sudo;
- rotating the extracted secrets;
- rewriting git history.

**Anti-goals.** extract must never:

- print or log a value, or anything derived from one: its length, a hash, a prefix, its characters, or which rule
  matched it. The two deliberate disclosures are listed under "Threat model".
- write a backup or any other copy of the original;
- overwrite an existing secret's value;
- round-trip the file through a YAML or JSON writer;
- fall back to another quoting style or type when a fill can't be exact;
- read an exclusion or a value prefix from a file the agent can write unnoticed.

## The command

```
tswap extract <file|folder>... [--dry-run] [--json] [--prefix <prefix>]
tswap extract rule list
sudo tswap extract rule add|remove <key-word|value-prefix|exclude-key|exclude-path> <text>
```

The name is #171's working name, beside tswap's other verbs (`ingest`, `create`, `redact`); `import` and `adopt` are
taken.

**Privilege (my call).** `extract` needs no sudo: like `ingest`, it only adds to the vault. It refuses to run
privileged (`Environment.IsPrivilegedProcess`: root, sudo, or an elevated Windows process) with:

`extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).`

`extract rule add|remove` are the exception (see "Rule files").

**Inputs.**

- Files are read by extension, ignoring case: `.yaml` and `.yml` as YAML, `.json` and `.jsonc` as JSON (#171
  decision 1). A folder is walked recursively for those extensions.
- Listed as **not read** (exit 2), with a reason:
  - `.git/`;
  - symbolic links;
  - a file with more than one hard link;
  - a file not owned by the running user (Unix), or read-only by mode or attribute;
  - a file over 4 MiB (my call);
  - a file that isn't valid UTF-8 (strict decoding);
  - a file that fails to parse (only its line and column are shown);
  - a file matched by an operator `exclude_paths` entry (brief decision 2);
  - a Helm template: a file under a `templates/` folder whose parent folder holds `Chart.yaml`, and every `*.tpl`;
  - `*.xml`, `*.config`, `.env*` and `*.properties` files named on the command line or found in the walk.

**Agent-mode output.** stdout, one block per file. Paths go through `Validation.TerminalSafe`, and key paths are
redacted (see "Key scalars"):

```
charts/app/values-prod.yaml:
  ✓ line 4  postgresql.auth.password -> app-values-prod-postgresql-auth-password (new)
  ✓ line 9  redis.auth.password -> redis-password (already in the vault)
  ⚠ line 12 tls.key -> app-values-prod-tls-key: plaintext secret left in place (stored). A literal block
    tswap can't write back yet. Edit that value to a marker by hand (key: ""  # tswap: app-values-prod-tls-key)
    or move it out, before anything else reads this file.
  ? line 20 webhook.url: looks random; not stored. If it is a secret, store it with 'tswap ingest' and
    replace it by hand.
charts/app/templates/secret.yaml: not read (a Helm template)

Summary: 2 converted (1 new, 1 already in the vault), 1 plaintext secret left in place, 1 suspicious value
not stored, 1 file not read.
Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat
them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
```

- A summary never calls the files clean while anything was left in place, reported or not read, as T60 does for
  `tocomment`.
- **The report never says which rule matched** (ruling R1): a K word, a built-in shape and an operator prefix all
  read the same.
- The git warning appears when a `.git` folder or file is found above a written file; tswap doesn't run git (my
  call). It doesn't change the exit code.

**`--dry-run`** prints the same report with "would" ("would convert", "would be left in place"), writes nothing and
returns the exit code a real run would. From B3 on it opens the vault's metadata, as `tocomment --dry-run` does, to
show reuse, collisions and the operator's widening rules. B1's dry run has no vault: it shows every name as new and
says the operator's widening rules were not read.

**`--json`** prints one object, through source-generated serialisation (`CliJsonContext`):

- `files`: `path`, `status` (`converted` | `unchanged` | `not-read`) and `reason`;
- `items`: `path`, `line`, `column`, `key_path` (redacted), `action` (`converted` | `left-in-place` | `suspicious`),
  `name` when stored, `reused` (`new` | `vault` | `run` | `previous`) and `reason` (a code from the refusal table);
- `summary`: the counts.

No field names a detection rule.

**`--prefix`** replaces the file part of derived names. It is lowercased and sanitised like a key segment, and is
refused when that leaves it empty.

**Exit codes.** 3 is approval 2; the other meanings are my call. A `TswapException` exits with its own code, 1 by
default (`TswapException.cs:9`, mapped at `CliRunner.cs:27`), and `check` uses 0, 1 and 2 (`CheckCommand.cs:88-93`).

| Code | Meaning | Precedence |
|---|---|---|
| 1 | error before any file was written: usage, privilege, a rule file, the vault, a rule file's MAC, a vault write that failed (records already written stay and are reused by a rerun) | first |
| 3 | at least one plaintext secret left in place, whether stored or not. This includes a file left unchanged because its verification failed, a file that changed during the run, and a file whose write failed after the vault write | over 2 |
| 2 | done, with warnings only: suspicious values, files not read | over 0 |
| 0 | every detected value converted, nothing reported, every file read | |

An agent or a CI job acts on 3: stop, and ask the human to fix the listed lines.

## Detection

Each value scalar is judged on its key path, its value and its position. Key-name matching is on **words**: the last
key is split on `_`, `-`, `.` and camelCase boundaries and lowercased. (`Redact.cs:23`'s substring match, which takes
`monkey` for `key`, is left as it is.)

1. **K, the key-name allow-list (built in):**
   - words: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`, `apikey`,
     `credential`, `credentials`, `dsn`, `auth` (alone);
   - pairs: `api key`, `access key`, `secret key`, `private key`, `client secret`, `connection string`.
2. **V, value shapes, whatever the key:**
   - a PEM private key;
   - a JWT;
   - a built-in vendor prefix (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AKIA`
     plus 16 of `[0-9A-Z]`, `AIza`), or an operator prefix (below);
   - a URL with a password in its user info;
   - a connection string holding `Password=` or `Pwd=`.

   The whole value is the secret (#171 decision 5).
3. **X, exclusions.** They beat K and V:
   - empty values;
   - values that resolve to null or bool under YAML 1.2 **or** 1.1 (`yes`, `off` and the like; my call);
   - keys with `existing` as **any** word, or whose last word is `name`, `ref`, `file` or `path` (`existingSecret`,
     `secretName`, `secretKeyRef`, `passwordFile`);
   - values that are `${…}`, contain `{{`, start `vault:` or `ref+`, or already are a marker;
   - the operator's `exclude_keys` words and pairs.
4. **Stored and converted:** (K or V), not X. A non-string value (a number) counts too (#171 decision 4). Any length
   counts.

   extract prints no short-value warning (`ValueWarnings.cs:14-18`): it states a length bound, which the anti-goals
   rule out. That is a deliberate difference from `ingest`.
5. **Suspicious, never stored.** Reported as `?`, exit 2: an entropy hit with no K or V match.
   - The rule: Shannon entropy of at least 3.5 bits per character over at least 20 characters, with letters and
     digits both present. Pure hex is never suspicious on its own, so commit hashes and image digests stay quiet.
   - These are the spike's numbers; #9 names Shannon entropy but gives none.
   - (my call) Only K and V hits are stored, so a false positive from entropy can't fill the vault.

### Key scalars (ruling R2)

A mapping key is never converted, because a marker fills values.

- A key scalar is judged by **V and by fingerprints** (this run's planned values and the vault's), never by K: K
  judges the key's name for the value under it.
- A key hit is a secret used as a key. When its exact value is known it is stored and left in place (`key`, exit 3).
- A key that matches only the entropy rule is reported `?`.
- In all three cases the key's segment is **redacted** wherever a path is shown or used:
  - printed as `[key]`;
  - `key` in a derived name;
  - `[key]` in the `consumers` field.

  Generated names and `consumers` lines are always built from the redacted path, never the raw one.

### Rule files (#171 decision 3, brief decision 1, ruling R1)

The grammar is literal words, word pairs and prefixes; there are no regular expressions. The files are snake_case
JSON, as `broker.json` uses. There are three files, each limited to the lists below:

| File | May hold | Trust |
|---|---|---|
| `/etc/tswap/detection.json` (Linux, macOS) | `exclude_keys`, `exclude_paths` | root-owned. On load, the file and each parent folder must be owned by root, must not be group- or world-writable, and must not be a symbolic link; otherwise exit 1 naming the path. The agent can't write it (brief decision 1). |
| `<config dir>/detection.json` | `key_words`, `value_prefixes` | the vault user's file, changed only by `sudo tswap extract rule add|remove`. **Each write stores an HMAC-SHA256 of the file's exact bytes in `<config dir>/detection.json.mac`**, keyed by an HKDF-SHA256 subkey of the vault key (info `tswap detection rules v1`). extract checks it after unlocking. A missing or wrong MAC is exit 1: `detection.json was changed outside 'sudo tswap extract rule'; nothing was read or written.` (my call) |
| `.tswap/detection.json` at the root of the input's git work tree (none outside one) | `key_words` only | **widen-only, agent-writable.** Any other key is exit 1: `.tswap/detection.json: '<key>' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …).` |

Why the MAC: an agent runs as the vault user and could edit the config-folder file directly (GLM I1). The MAC needs
the vault key. No command signs content an agent supplies, and the agent never holds the key, so a hand edit is
detected. A value prefix is the one rule that can act as an **oracle**: run after run, an agent that writes prefixes
learns whether a value starts with them, a few characters at a time (GLM C1). So prefixes come only from the MACed
file, and nothing in the output says which rule matched.

- **Precedence.** Words and prefixes are the union of the built-in lists and the files. Exclusions are X plus the root
  file's. An exclusion beats every match, and no file removes a built-in rule (as in T68b).
- **Validation fails closed on load.** Each of these refuses the run, naming the file, the list and the index:
  - a malformed file or an unknown key;
  - an empty or non-printable word;
  - a prefix shorter than 3 characters;
  - a duplicate within a file.

  A word equal to a built-in one loads with a warning, as T68b does for shapes.
- **Platforms (my call).** On Windows, v1 reads no operator files: `BrokerConfigFile.LockForEdit` refuses there
  (`BrokerConfigFile.cs:137`), so `extract rule add|remove` refuses too. Windows uses the built-in lists and the
  repository's `key_words` (platform priority: Windows takes the compromise).
- `extract rule list` needs no sudo and prints the built-in lists and all three files.

## Parsing

**YAML** (spike, section 1):

- YamlDotNet's low-level `Parser` reads tokens through an `IScanner` decorator that records each `Tokens.Scalar`'s
  `Start`/`End`.
- A value's span is its token's span, matched to its event by `End`.
- The reflection serialiser is never used.

**The input before parsing:**

- A leading U+FEFF is removed before parsing and every offset gets 1 added; the bytes are written back as they were.
- Depth cap: the parse stops when the running sum of `ParsingEvent.NestingIncrease` passes 64. The file is then
  not read (`too-deep`, exit 2).

**Duplicate keys** in one mapping are accepted by the parser. Both values are handled under distinct names (the
collision rule), so the file keeps its meaning whichever one its reader takes (my call).

**Parse failures never show the parser's message.** A parse or re-parse failure makes the file not read
(`parse-error`, line and column only). Every call into YamlDotNet, `Utf8JsonReader` and the strict UTF-8 decoder is
wrapped in its own catch, so none of their exceptions reaches `CliRunner`'s default handler, which prints any
message (`CliRunner.cs:29-34`). The spike showed that `System.Text.Json`'s messages carry input bytes.

**JSON:** `Utf8JsonReader` with `CommentHandling = Skip` and `AllowTrailingCommas = true` for both extensions (my
call):

- The rewrite keeps the file's bytes, so a file its reader accepts with comments stays exactly as accepted. Content
  that isn't JSON even then is not read (#171 decision 1).
- A UTF-8 BOM is skipped before the reader, which rejects it.
- Duplicate keys are handled as in YAML.
- A string with a lone surrogate escape (`\ud800`) is **not stored**: `GetString` throws `InvalidOperationException`
  for it, so its exact value isn't available. I checked this on .NET 11, against GLM's M7, which expected U+FFFD.

## The marker vocabulary

The owner's principle: where metadata recorded at extract time lets the fill reproduce the original exactly,
convert instead of refusing.

- **Per-occurrence layout goes on the marker**: one secret can be plain in one file and double-quoted in another.
- **Value properties go on the record**, as fields.
- Metadata never holds the value.

**Grammar:** `# tswap: NAME[:previous|:totp|:discarded][:WORD]...`. WORD comes from a closed allow-list. Each word
appears at most once, extract writes them in the order of the table, and an unknown or conflicting word refuses with
the marker's line.

| Word | Meaning | Brief |
|---|---|---|
| `json` | the marker is a whole JSON string; the fill replaces that string token | B2 |
| `plain` | write unquoted (a YAML plain scalar, or a JSON number), checked against `plain-type` | B2 |
| `single` | write YAML single-quoted (`'` doubled) | B2 |
| (none) | today's fill: the placeholder's own quote character (`""` or `''`), unquoted placeholders double-quoted | |
| `literal`, `folded` | write a block scalar of that kind | B5a |
| `strip`, `keep` | its chomping indicator (`-`, `+`); without either it clips | B5a |
| `indent1` … `indent9` | its content indentation relative to the key line's | B5a |
| `node` | the value is the line's empty scalar found by parsing, not after `key:`: sequence entries, node properties, a value on its own line, a document root | B5b (0.4) |
| `node1` … `node9` | the same, the k-th scalar starting on that line, keys included (flow collections) | B5b (0.4) |

**Conflicts:**

- `plain` with `single`;
- `literal` with `folded`;
- chomping or an indent without a block kind;
- `node` with `nodeK`;
- `json` with `single`, any block word or any `node` word;
- `json` in a YAML file, or a JSON file whose marker lacks `json`.

**Default position** (no `node` word): on the placeholder's line, the text before the placeholder ends with `:` or
`=` and then optional spaces, which is today's `EmptyValueRegex` form (`Apply.cs:20`). That covers `? k⏎: v`.

**Where the marker goes:** after the last content of the placeholder's line, before any comment already on it. For
`key: value` that gives today's `key: ""  # tswap: NAME  # old comment`. For a flow line (B5b) the marker follows
the closing bracket, so it never comments one out.

**Colon-joined words (approval 1).** I tested the space-separated spelling first proposed in #171 decision 4 against
copies of today's `apply` regexes (`Apply.cs:10`, `:14`, `:17`, `:20`; the same at v0.3.3). It doesn't make older
versions refuse; colon-joined words do:

| Marker | Today's `apply`/`run {{@file}}` |
|---|---|
| `pin: ""  # tswap: pin plain` | **filled, double-quoted**, as secret `pin` (silently wrong) |
| `pin: ""  # tswap: pin:previous plain` | **filled, double-quoted**, as `pin:previous` |
| `pin: ""  # tswap: pin:plain` | refused: `Unknown marker '# tswap: pin:plain'` (`Apply.cs:79-82`) |
| `pin: ""  # tswap: pin:previous:plain` | refused the same way |
| `"password": "# tswap: db-password"` | **not filled**: "value appears already populated", exit 0, and the program gets the marker text as its password (`Apply.cs:158-162`; GLM I4) |
| `"password": "# tswap: db-password:json"` | refused: `Unknown marker` |

So every marker an older version can't fill exactly carries at least one word, and **every JSON marker carries
`json`**. That is the tightening ruling of GLM I4 (my call): the form is #171 decision 1's `"# tswap: NAME"`, plus
`:json`. An older `check` matches the name and reports it OK, which is harmless because it can't fill anything.

**The fill.**

- **Engine choice:** a file goes to the new engine when any of its markers has a word. Otherwise today's line engine
  runs unchanged, so nothing that fills today changes, JSON5 and Helm templates named `.yaml` included.
- **What the new engine does:**
  1. parses the file (YAML, or JSON for `.json`/`.jsonc` by extension, ignoring case);
  2. finds each marker and the empty scalar it names;
  3. writes the value in the recorded form, keeping the file's line endings;
  4. re-parses the filled document.
- **It refuses the file** (exit 1, naming the line) unless every marker comes back right:
  - **`plain`:** the written text re-parses as exactly one plain scalar with identical text, with no structure,
    comment or line break (#171 decision 4). **Also** (ruling R3), it resolves to the secret's recorded
    `plain-type` under both YAML 1.2 and YAML 1.1 (below). A secret without `plain-type` is refused. In JSON the text
    must also be exactly one number token.
  - **every other form:** the re-parsed scalar has the stored value and the recorded style.
- It never falls back to another style.
- `check` learns the vocabulary in B2 (status `bad-marker`, exit 1). `check` without `--plaintext` still doesn't
  look for plaintext.
- `run {{@file}}` reports each form it wrote, for redaction: the unquoted text, the single-quoted escaping and the
  JSON escaping in B2; the block-indented lines in B5a.

**The JSON marker:** `"password": "# tswap: db-password:json"`, or `"pin": "# tswap: pin:json:plain"` for a number.
The fill replaces the whole string token: with the value JSON-encoded (`JsonEncodedText` with
`UnsafeRelaxedJsonEscaping`), or for `plain` with the raw number. `check`'s line regex already finds the text
(`Check.cs:8`). `tocomment` is to refuse JSON (#496, not yet built).

### `plain-type` (ruling R3; replaces the draft's `charset`)

A well-known field written by extract on every secret it stores or reuses for a `plain` occurrence. Its value is
`<YAML 1.2 type>/<YAML 1.1 type>`, for example `int/int`, `float/str` (`1e5`) or `str/str`.

- **The two resolvers.** Types are `str`, `int`, `float`, `bool`, `null` and `timestamp` (1.1 only), resolved with
  each schema's own expressions:
  - YAML 1.2.2, section 10.3.2 (the core schema);
  - YAML 1.1, the type pages at yaml.org/type: `bool`, `int` (binary, octal `0…`, `_` separators, base 60), `float`,
    `null`, `timestamp`.

  The resolvers are copied from the spec's text, not from examples, with a table test built from the spec's own
  examples (parser-first).
- **Validated** in `FieldRules.Validate`: both parts are known types, and the 1.2 part is not `timestamp`.
- **On reuse:** a reused secret without `plain-type` gets one. A reused secret whose `plain-type` differs is left in
  place (`type-conflict`, exit 3).
- **What it discloses:** the field says what type of scalar the secret is. It is visible data, like `kind`, and is
  one of the two deliberate disclosures (see "Threat model").

**Every write path to a secret that has `plain-type`:**

| Path | Rule |
|---|---|
| `rotate` | Generates by type, at the current value's length. `int/int`: digits, the first 1-9, length 1-15. `str/str`: ASCII letters and digits, the first a letter, length 8-4096 (such a value is `str` under both schemas). Any other type refuses: `'<name>' is a <type> value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate <name>'.` A length out of range refuses without printing it (brief decision 4). |
| `create … --field plain-type=…` | Generates as `rotate` does: the default length is 15 for `int/int` (brief decision 4) and 32 for `str/str`; other types refuse. |
| `ingest --rotate`, `add`, `import`, `restore` | A value whose types differ from `plain-type` is stored, with a warning on stderr naming the secret and the expected type (never the value or its type). No extra mark is needed: the fill re-resolves the value every time, so a mismatched value is always refused. The owner prefers warnings over refusals. |
| `ingest` (new) and `field set plain-type=…` | Grammar only; the fill does the rest. |

## Refusal table: what converts, when, and what stays

"Left in place" means stored (unless noted), the span unchanged, reported `⚠`, exit 3.

| Shape | Outcome | Brief | Why no metadata helps (refusals only) |
|---|---|---|---|
| `key: "…"`, on one line or several | converted, no word | B3 | |
| `key: …` (plain) and `key: '…'`, on one line or several, and `? k⏎: v` | converted, `plain` / `single` | B3 | |
| a non-string plain value (`pin: 1234`) | converted, `plain` | B3 | |
| a literal or folded block, any header (a header comment is carried after the marker) | converted, block words | B5a (left in place until then) | |
| a sequence entry, node properties (`&a`, `!!str`, `!t`), a value on its own line, a document root | converted, `node` | B5b, 0.4 (#171 decision 2: left in place in v1) | |
| a value in a flow collection | converted, `nodeK`, marker after the line's content | B5b, 0.4 (left in place in v1) | |
| duplicate keys | each converted under its own name | B3 | |
| a JSON string; a JSON number | converted, `json`; `json:plain` | B4 | |
| marker-shaped text before the value on its line (a key holding `# tswap:`) | left in place (`marker-text`) | | older fills read the line's first marker-shaped text and could fill another secret |
| a secret used as a mapping key | left in place (`key`) | | a marker fills values; replacing a key changes the structure |
| a value its recorded style can't reproduce (single-quoted over lines with an empty line, so the value holds a line break) | left in place (`style-not-exact`) | | the in-process verification failed; the style is never changed |
| a reused secret whose `plain-type` differs | left in place (`type-conflict`) | | the record can hold one type |
| a stored or planned value found elsewhere in the file (a comment, inside a larger value) | left in place (`elsewhere`) | | not a scalar a marker can name |
| a lone surrogate escape (JSON), over the 64 KiB ingest cap (`Validation.cs:126`), or a merge's set-aside value | left in place, **not stored** (`not-storable`) | | the exact value isn't known, or can't be kept |
| a file whose plan fails verification twice | the whole file unchanged; its values stored and left in place (`verify-failed`) | | |
| an alias `*x` | not a value: its anchor's scalar is the one handled | | |

## Ingest

**Names (my call):** `<prefix>-<redacted key path>`.

- **The prefix.** It is the file's stem. When the stem is generic, it is the parent folder's name plus the stem
  (`charts/app/values-prod.yaml` gives `app-values-prod`). A stem is generic when it is one of `values`, `config`,
  `settings`, `secrets`, `appsettings` or `application`, or starts with one of them followed by `-`, `_` or `.`.
  `--prefix` replaces the whole prefix.
- **The key path.** Segments are lowercased and joined with `-`.
  - Each character outside `[a-z0-9_-]` becomes `-`, runs of `-` collapse, and the ends are trimmed.
  - A sequence index is its number, an empty segment is `x`, and a redacted segment is `key`.
  - The second and later documents of a multi-document file add `docN`.
- **Over 64 characters** (`Validation.cs:124`): the first 55 characters, then `-` and 8 hex digits of SHA-256 over
  the untruncated name. The name comes from paths only.

**Collisions.** A name that the vault, or this run, already holds for another value gets `-2`, `-3`, and so on, in
file order.

**Dedupe.**

- **Within the run:** the same value (ordinal string equality, in process) is stored once, under the first
  occurrence's name.
- **Against the vault, without decrypting:** the metadata matcher that `redact` builds
  (`FingerprintRedaction.Matcher`) scans each value. A `FingerprintHit` (`FingerprintIndex.cs:9`, from `Scan` at
  `:83`) with `Start == 0`, `Length == value.Length` and `Kind == VariantKind.Plain` (`SecretVariants.cs:13`) means
  "already stored":
  - a current value: the marker reuses that name;
  - only a previous value: the marker is `NAME:previous`, and the report says the file uses the value from before
    NAME's last rotation (my call);
  - a burned secret: reused, with the burned warning `check` gives;
  - a merge's set-aside value: not stored, left in place, as `tocomment` does.
- A vault whose records have no fingerprints (format 2) refuses as `redact` does, pointing to
  `sudo tswap vault reindex`.

**Fields** are written with each new secret in the same record write:

- **`consumers`:** `file:<path>#<redacted key path>`. The path is relative to the work tree root when there is one,
  otherwise as given, with `/` separators on every platform. This extends the documented `file:<repo>/<path>`
  convention with `#<key path>`.
  - Other occurrences add lines.
  - An identical line is never added twice, so a rerun adds nothing.
  - A line that would take the field over 4096 characters is skipped, with a note in the report.
- **`kind`:** from a **built-in** rule only: `password` for K password words, `private-key` for PEM, `token` for
  JWTs and built-in vendor prefixes, `connection-string`. Otherwise it is unset. An operator prefix never sets it,
  so `kind` isn't an oracle either.
- **`plain-type`:** for a `plain` occurrence.

A reused secret gets its `consumers` lines and, if missing, `plain-type`. The check against stored values in fields
(docs/commands.md, "No secret in a field") still applies; a refusal there leaves that occurrence in place.

extract never changes an existing value, so it needs no sudo, like `ingest`.

## The rewrite

1. **Plan, in memory, for every file:**
   - parse, detect and assign names;
   - build the rewritten text: each span becomes a placeholder `""`, and the marker is inserted after the
     placeholder line's content;
   - for a block (B5a), move the header comment after the marker. Under `keep` chomping the trailing line breaks
     belong to the span; otherwise the span ends at the last content line.
2. **The `elsewhere` scan.** A matcher over this run's planned values (fingerprinted in process under a random key,
   as `Redact.WithMatcher` does), together with the vault's metadata matcher, scans each rewritten text. Every hit
   outside a placeholder is a leftover (`elsewhere`).
3. **Verify, in memory, per file:**
   - (a) restoring each span and removing each inserted marker (moving a block's header comment back) gives the
     original exactly. YAML is compared by characters; JSON by bytes, its spans being byte offsets.
   - (b) the rewritten text parses with the same event structure, and every untouched scalar is unchanged: value,
     style, tag and anchor.
   - (c) the new fill engine, run against an in-memory map of the planned values and their `plain-type`, gives a
     document whose scalars equal the original's.

   An occurrence that fails (c) becomes `style-not-exact` and the file is planned again, once. A file that still
   fails stays unchanged and its values are left in place (`verify-failed`).
4. **The vault write.** After planning, and before any file is written, each new or changed record is written in
   turn, as `import` writes (`ImportCommand.cs:127-131`). A failure stops the run with exit 1, and no file is
   written. A rerun finds the records already written by fingerprint and reuses them. Two concurrent runs meet in the
   record store's stale-write guard; the loser exits 1 before writing any file.
5. **Each file is written atomically** with `DirectoryOwnerMatcher.WriteAtomic(path, bytes, keepMode: true)`
   (`FileOwnership.cs:159`): a temporary file in the same folder, renamed over the original, keeping its mode.
   - Before writing, the original's size and SHA-256 must still match what was read. Otherwise the file stays
     (`changed`, exit 3).
   - A write failure is reported the same way (`write-failed`, exit 3).
   - No backup is written. A temporary file left by a crash holds only the rewritten text, and its `.tmp` extension
     keeps it out of later walks.
6. **A rerun is safe:** converted markers aren't detected again, and stored values are found by fingerprint.

## Leftovers and `check --plaintext`

The owner, to the controller, 2026-12-04: "leaving secrets in place will burn them".

- **What extract does with one:** a detected value that can't be rewritten is still stored when its exact value is
  known, so it has a name and is safe in the vault. Its span is unchanged. It is reported with its name and what the
  human must do, and the run exits 3. A `not-storable` value isn't stored, and the report says so.
- **B6, `check --plaintext` (approval 3).** With the flag, `check` unlocks as `redact` does (metadata only), builds
  the same matcher and scans every file it checks for stored values in any variant, files without markers included.
  - A hit is status `plaintext` with the secret's name (`  ✗ NAME (line N): plaintext value of a stored secret`),
    counted like a missing secret: exit 1 (my call).
  - A file it can't read is status `unreadable`, exit 2, because `Check.ScanFile` skips such files silently today
    (`Check.cs:22-36`).
  - **Plain `check` is unchanged:** it opens the vault only when it finds markers (`CheckCommand.cs:22-32`) and never
    scans for plaintext.
- **The skill rule.** The text from `tswap prompt` gains a rule, added by B3, which comes after B6: after `extract`
  exits 3, don't read the listed files until the human has fixed them and `tswap check --plaintext` passes.

## Threat model

- **Values stay in tswap's process:**
  - parser strings, which can't be zeroed (as in `tocomment` today);
  - the planned map;
  - the vault writer's buffers.

  Byte arrays tswap owns are zeroed after use (`CryptographicOperations.ZeroMemory`, as `Redact.cs:98` and `:111`
  do).
- **No value or derived form leaves the process.** That covers stdout, stderr, `--json`, exceptions, the temporary
  file (it holds only the final text) and a dry run. It includes the value's length, a hash, a prefix, its
  characters and which rule matched it. Parser and decoder exceptions are caught at each call (see "Parsing").
- **The two deliberate disclosures:**
  - **equality:** "already in the vault as X", as `tocomment` reports today;
  - **`plain-type`:** a visible field that says what type of scalar a secret is. It is needed for an exact unquoted
    fill (ruling R3).

  `kind` comes from built-in rules only.
- **Detection can't be steered into an oracle:**
  - value prefixes come only from the MACed config-folder file;
  - exclusions come only from the root-owned file;
  - the agent-writable repository file adds key words only, and those judge key names, which the agent can read
    anyway;
  - the output never names the rule that matched.
- **Names and paths aren't secrets, but they come from the file.** They are printed through
  `Validation.TerminalSafe`. Names are `[a-z0-9_-]` by construction, `--prefix` included. A key that is itself a
  secret or looks random is redacted everywhere: in output, names and `consumers` (ruling R2).
- **A file with leftovers still holds plaintext.** The agent must not read it until it is fixed; the skill rule and
  `check --plaintext` enforce that. extract doesn't burn those secrets, because nothing has seen them; an agent that
  reads the file afterwards burns them as usual. Values in git history are reported as exposed: rotate them, then
  burn them.
- **Refusing privilege** keeps a root run from writing a user's files or reading another user's vault.

## Briefs (split on dependency seams)

| Brief | Provides | Consumes | When |
|---|---|---|---|
| B1 (T72) parse + detect + report | span scanner; YAML and JSON walkers; depth cap; BOM; the not-read rules; detection (K, V, X, entropy) with the root exclusions file and the repository's `key_words`; key-scalar redaction by V and entropy; names from redacted paths; the report and `--json` shapes; exit codes; `extract --dry-run` without the vault | | first |
| B2 (T73) fill vocabulary v1 | marker grammar and word allow-list (`json`, `plain`, `single`); engine choice; the new fill engine with verify-or-refuse; `plain-type`, its resolvers and every write path's rule; `check` `bad-marker`; `run {{@file}}` forms | | parallel with B1 |
| B6 `check --plaintext` | status `plaintext`, status `unreadable` | (none; `SecretMatcher` exists) | any time, before B3 |
| B3 extract YAML | vault dedupe; key redaction by fingerprint; the config-folder rules file with its MAC and the `extract rule` commands; ingest; names and fields; plan, `elsewhere`, verify, vault write, file write; leftovers and exit 3; the dry run with the vault; the skill rule; converts the B3 rows | B1, B2, B6 | after those |
| B4 extract JSON | JSON planning and rewrite | B3 | after B3 |
| B5a block scalars | words `literal`, `folded`, `strip`, `keep`, `indentN` in fill and extract | B2, B3 | v1 if ready |
| B5b node positions | words `node` and `nodeK` (sequence entries, properties, own line, document root, flow) | B5a | 0.4 (#171 decision 2) |
| #496 `tocomment` refuses JSON | | | any time |
| B7 `tocomment` on the parser (#470) | | B1's scanner | 0.4 (#171 decision 9) |

v1 is B1, B2, B6, B3 and B4, plus B5a if it is ready. B5a and B5b flip rows of B3's generated test from left in
place to converted. This design sanctions that change; each brief names its rows.

## Tests

**One generated invariant test per extract brief** (brief-writer rules: one invariant with one generated test). A
deterministic generator crosses these shapes:

- scalar style: plain, single, double, literal, folded;
- chomping and the indentation indicator;
- position: key line, explicit key, sequence entry, own line, flow on one line, flow over lines, document root;
- properties: none, anchor, tag, both, aliased elsewhere;
- header and trailing comments;
- LF and CRLF, with and without a BOM;
- one or three documents;
- duplicate keys;
- keys holding a V-shaped value;
- values from the evil-values corpus (`TswapTests/EvilValues.cs`, #392), plus generated values of every `plain-type`
  (`1234`, `0123`, `1_000`, `1e5`, `2001-12-14`, `yes`, letter-led text).

Invariants, for every generated file and every detected value:

- **I1:** the value is converted, or left in place with a table reason; never both, never neither.
- **I2:** restoring the spans and removing the markers gives the original bytes.
- **I3:** filling with the new engine and re-parsing gives the original scalars: value, style, tag, anchor, and for
  `plain` the type under both schemas.
- **I4:** no form of any value appears in stdout, stderr or `--json`. This is asserted with the fingerprint matcher
  over the captured output, in every `VariantKind` and in the JSON and YAML escapings. No rule name appears either.
- **I5:** a left-in-place value is in the vault (or is `not-storable`), and its span is unchanged.
- **I6:** the exit code follows the counts.
- **I7:** no raw key segment that is redacted appears in the output, a name or `consumers`.

Per-shape counters have floors: each shape is converted, or left in place, at least N times, and each reason is hit
at least once. A counter at zero fails.

**Other tests:**

- **The same invariant for JSON (B4):** escapes, nesting, arrays, JSONC comments and trailing commas, BOM, CRLF,
  numbers, and lone surrogates (`not-storable`).
- **Old-version refusal (B2):** a frozen copy of the 0.3.3 marker regexes (`Apply.cs:10`, `:14`, `:17`, `:20`)
  asserts that every word, every combination extract can write and every JSON marker are refused there. Today's engine
  still handles every wordless marker file in the existing `apply` tests, so no existing assertion changes.
- **`plain-type` (B2):**
  - the resolvers against the YAML 1.2 and 1.1 spec examples;
  - each write path's rule;
  - the fill's refusals: ` #`, `: `, a leading `&`, `*`, `!`, `-`, `?`, `@`, `%` or `` ` ``, a line break, different
    text, and a type change between schemas;
  - `rotate`'s generation and its range refusals, which never print a length.
- **Detection (B1):**
  - key names (take T45's `RedactTests` rows), shapes and exclusions, `existingSecret` included;
  - entropy on fixed strings, with hex digests quiet;
  - the three rule files' validation, a case per malformed entry;
  - the root file's ownership checks, and the MAC (B3): a hand edit gives exit 1.
- **An oracle test (B1/B3):** two runs that differ only in a candidate operator prefix give the same output wherever
  K already matched, and no output names the rule.
- **Failure paths:** malformed YAML and JSON with an evil value at the error position (no value in the output; the file
  not read); the depth cap; a file changed during the run; a failed rename after the vault write, then a rerun; a
  vault write that fails part-way, then a rerun.
- Test vaults only (`TSWAP_TEST_KEY`), no real clock, no sleeps, no value in an assertion message.

## Left to the builder

- The text of each message beyond those fixed above: British English, no value, names and paths terminal-safe.
- The `--json` property order and record types (source-generated).
- The span model's internal shape, shared by extract and the fill engine (B1 and B2 agree on it in their briefs).
- The N in the counter floors, and the corpus sizes.
- The order of output within a file: file order is required; ties are the builder's.
- Windows: keep a rewritten file's ACL, or treat a file with an explicit (non-inherited) ACL as not read.
  `WriteAtomic`'s `keepMode` does nothing on Windows (`FileOwnership.cs:181`).
- The docs task: docs/commands.md's `extract` section, `check --plaintext`, the `plain-type` field row, the marker
  vocabulary.

## Amendment history

- **2026-12-04, review round 1 (GLM: 3 Critical, 4 Important, 27 Minor; MiMo: 1 Critical, 8 Important, 15 Minor).**
  - **Controller rulings:**
    - R1: value prefixes only in the MACed config-folder file, the repository file `key_words` only, and nothing
      names the matching rule;
    - R2: names and `consumers` from the redacted key path, and which rules judge key scalars;
    - R3: `plain-type` under both YAML schemas, replacing `charset`, with per-path write rules.
  - **Owner brief decisions folded in:** the root-owned exclusions file, `exclude_paths` counted as not read, and
    `rotate`'s ranges.
  - **Also changed:**
    - `:json` is now required on JSON markers (GLM I4: 0.3.3 used the marker text as the value);
    - B5 is split, so sequence, property and flow positions wait for 0.4 (#171 decision 2);
    - where the marker goes on flow lines;
    - the exit codes for partial runs (parse errors are now not read, exit 2);
    - X covers `existing` anywhere and `vault:`/`ref+`;
    - pure hex is not suspicious;
    - extract has no short-value warning;
    - generic stems match as prefixes;
    - `--prefix` is sanitised;
    - extensions ignore case;
    - Windows elevation counts as privilege;
    - the ownership, hard-link and read-only rules;
    - `WriteAtomic` with `keepMode`;
    - the `elsewhere` scan;
    - vault writes per record;
    - every parser call has its own catch;
    - `check --plaintext` reports unreadable files;
    - B6 comes before B3;
    - wordless markers keep their quote character;
    - `single` is not allowed in JSON;
    - a duplicate of a built-in word is a warning;
    - corrected citations;
    - both design records are listed in `docs/design/README.md` (GLM M26).
  - **Rejected:** GLM M7 (a lone surrogate gives U+FFFD). On .NET 11, `GetString` throws `InvalidOperationException`
    for `"\ud800"` and `"\udc00"`, so such a value is `not-storable`, as designed.
- 2026-12-04: approval 1-3 recorded (3116c53).
