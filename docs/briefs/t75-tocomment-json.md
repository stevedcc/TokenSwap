# Brief T75: `tocomment` refuses JSON files (#496)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Issue #496. Base `origin/main` at 1d59eab; branch `brief/t75`; every citation is at 1d59eab.

Read AGENTS.md and CLAUDE.md first, then: `TswapCli/Commands/ToCommentCommand.cs` (all of it: the usage check `:15-16`,
`File.Exists` `:19-20`, the unlock `:22-23`, the matcher `:27`, the conflict summary `:28`, the file read `:30`, the
report `:31`, the write `:103`); `TswapCore/ToCommentProcessor.cs` (`FillsBack` `:54-68`, `SeparatorBefore`
`:77-110`); `TswapCli/FingerprintTexts.cs:53` (the "not fingerprinted" refusal's "The file was not read or changed.");
`TswapCore/Validation.cs:63` (`Printable`); `TswapCore/TswapException.cs:9`; `TswapTests/ToCommentContinuationCommandTests.cs`
(the command-test shape: `FleetMachine`, `InitRecordVault`, `Lf`); `TswapTests/SimulatedYubiKeyService.cs`
(`Challenges` `:46`); `TswapTests/RedactWithoutDecryptingTests.cs:76-78`; `docs/commands.md` `:128-139` and `:165-182`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and
report when the brief can't be built as written. **No existing test's assertion changes** (none is expected to: every
existing `tocomment` test uses a `.yaml`, `.yml` or `.txt` name and content starting with a `key:` line; if one fails,
stop and list it). No message and no custom test failure text contains a secret value.

**Test first, in every task:** write the tests below, run them and quote the failures, then write the code. A test
that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the
evidence.

## What is wrong (evidence)

`tocomment` replaces a value where `FillsBack` holds (`ToCommentProcessor.cs:54-68`): the text before it ends in `:` or
`=` outside quotes (`SeparatorBefore`, `:77-110`) and nothing but spaces or a `#` comment follows it. A JSON member
`"pw": "…"` with nothing after it on its line, the last member of a pretty-printed object, passes both, so it becomes
`"pw": ""  # tswap: pw`. JSON has no comments, so the file is no longer JSON.

Reproduced at 1d59eab with a throwaway test (not committed) through the command seam: `FleetMachine` with
`InitRecordVault`, `ingest pw` = `Aaaaaaaaaaaaaaaaaaaa1`, `ingest token` = `Bbbbbbbbbbbbbbbbbbbb2`, then
`tocomment <file> --dry-run` and `tocomment <file>`. Every run exits **0**. Results, checked afterwards with Python's
`json.loads` and PyYAML's `safe_load`:

| File | Before | After `tocomment` | JSON? | YAML? |
|---|---|---|---|---|
| `one.json` | `{`⏎`  "pw": "Aaa…1"`⏎`}` | `{`⏎`  "pw": ""  # tswap: pw`⏎`}` | **no** (Expecting ',' delimiter: line 2 column 13) | yes |
| `nested.json` | `{ "db": { "pw": "Aaa…1" } }`, pretty | `    "pw": ""  # tswap: pw` | **no** | yes |
| `crlf.json` | as `one.json`, CRLF | as `one.json`, CRLF kept | **no** | yes |
| `noext` (no extension) | as `one.json` | as `one.json` | **no** | yes |
| `two.json` | `"pw": "Aaa…1",`⏎`"token": "Bbb…2"` | `"pw"` line unchanged, `"token": ""  # tswap: token` | **no** | yes |
| `two.yaml` | the same JSON text | the same as `two.json` | no | **yes**, `{'pw': 'Aaa…1', 'token': ''}` |
| `flow.json` | `{"pw": "Aaa…1"}` (one line) | unchanged | yes | yes |
| `array.json` | `[`⏎`  "Aaa…1"`⏎`]` | unchanged | yes | yes |

`one.json`'s stderr (the dry run prints the same diff, then `(dry run) 1 line(s) would be modified.`):

```
  line 2:
  -   "pw": "[REDACTED: pw]"
  +   "pw": ""  # tswap: pw

✓ 1 line(s) updated in /tmp/tswap-fleet-t75-repro-b6719a5c/one.json
```

`two.json`'s stderr: the `token` diff, then `Warning: line 2: the value of 'pw' (or an encoded form of it) was left in
place: it is not a whole value that apply fills back (…)`, then `✓ 1 line(s) updated`. So the issue's guess about
earlier members is not what happens: a member followed by `,` (or a one-line object or array) fails rule (b) and is
left with a warning; only a value with nothing after it on its line is converted, and that one alone breaks the file.
`apply` doesn't repair it: `sudo tswap apply two.yaml` (and so `run … {{@file}}`) prints
`"token": "Bbb…2"  # tswap: token`, still not JSON (`json.loads` fails), while PyYAML reads the same mapping as before.

So: on a file read as JSON the conversion breaks the file; on the same text named `.yaml` it is correct today (YAML
1.2 is a superset of JSON and allows a `#` comment after a value in a multi-line flow collection) and must keep
working. The rule below recognises JSON by name and by content, and never refuses a `.yaml` or `.yml` name.

The same throwaway run showed today's behaviour on three formats that must not be refused: `app.toml` (`[db]`⏎
`password = "Aaa…1"`) becomes `password = ""  # tswap: pw`; `app.ini` (`[db]`⏎`password=Aaa…1`) becomes
`password=""  # tswap: pw`; a Jinja template `t.j2` (`{{ ansible_managed }}`⏎`pw: Aaa…1`) becomes
`pw: ""  # tswap: pw`. All three exit 0.

## The rule (parser-first)

What reads these files, and what that means here:

- **JSON** (RFC 8259): no comments at all; the text is optional whitespace (space, tab, LF, CR) around one value. A
  JSON text whose top value is an object or array starts, after that whitespace, with `{` or `[`. **JSONC** (VS Code,
  `tsconfig.json`) adds `//` and `/* */` comments and trailing commas, never `#`. **JSON5** adds unquoted keys,
  single quotes and more, and also only `//` and `/* */` comments. None of them accepts `# tswap: …`. A UTF-8 BOM may
  precede the text (`File.ReadAllText` drops it; the rule skips a U+FEFF too).
- **YAML** reads JSON and accepts a `#` comment after whitespace, also inside a multi-line flow collection (the
  `two.yaml` row above). **TOML** and **INI** start with a `[table]` / `[section]` header line and accept `#` (INI
  also `;`). Template languages (Jinja, Go templates, Mustache, Handlebars) start a tag with `{{`, `{%` or `{#`; no
  JSON, JSONC or JSON5 text starts with those (a key must follow `{`).

New `TswapCore/JsonFiles.cs`, `public static class JsonFiles`, two methods; each returns `null` when `tocomment` may
process the file, otherwise the reason text that goes into the message below:

**`public static string? ByName(string path)`.** Take the file name only (`Path.GetFileName(path)`; the folders never
count), split it on `.`, and look at every part after the first (`.json` alone gives `""` and `json`, so `json`
counts). Refused when any such part equals, ignoring case (`StringComparison.OrdinalIgnoreCase`), one of `json`,
`jsonc`, `json5`, `jsonl`, `ndjson`, **unless the last part is `yaml` or `yml`** (ignoring case). Reason:
`its name has '.<that part as written>'` (the first such part; the part through `Validation.Printable`). So
`config.json.j2`, `settings.json.bak` and `.json` are refused; `config.json.yaml` and `jsonfile` are not.

**`public static string? ByContent(string path, string content)`.** `null` when the file name's last part is `yaml` or
`yml` (as above). Otherwise skip, from the start of `content`, any run of: U+FEFF, space, tab, CR, LF, a `//` comment
(to the next CR or LF, or the end), a `/* … */` comment (an unterminated one runs to the end). At the first other
character `c` (none left: `null`):

- `c` is `{`: refused, **unless** the character after it is `{`, `%` or `#` (a template tag). Reason:
  `its content starts with '{'`. Nothing else is checked: a JSON5 or JSONC object, a broken JSON file, and a YAML flow
  mapping in a file not named `.yaml`/`.yml` are all refused (fail closed; the message tells a YAML file's owner what
  to do).
- `c` is `[`: refused, unless **both** (a) the line from `c` to the next CR or LF (or the end) matches the table-header
  pattern `^\[\[?[^\[\]{}\r\n]+\]\]?[ \t]*(?:[#;].*)?$` (`[db]`, `[a.b."c d"]`, `[[servers]]`, `[db] # note`), and (b)
  the whole `content` does **not** parse with `JsonDocument.Parse(content, new JsonDocumentOptions { CommentHandling =
  JsonCommentHandling.Skip, AllowTrailingCommas = true })` (a `JsonException` is "does not parse"; any other exception
  propagates). Reason: `its content starts with '['`. A JSON array whose first line holds more than one bracket pair or
  a `{` (`[` alone, `[{`, `[[1, 2],`) fails (a) and is refused without parsing, so the parser's depth limit (64) never
  decides a refusal; a header-shaped first line that is JSON (`[1, 2]`, `["a"]`, `[ ]`) parses and is refused.
- any other `c`: `null`.

Covered beyond the first value: the rule reads only the start of the file, so a second value, trailing text or a
second document after a refused start changes nothing (still refused); after a header line that is not JSON, the rest
of the file is TOML/INI as today. A file that *is* refused can never be processed in part: the refusal happens before
`Redact.ToCommentReport` runs.

Known gaps, processed as today (say so in the docs, Task 3): JSON-family text whose first significant character is
neither `{` nor `[` (a JSON template starting with `{%- set … %}` or `{{`, in a file whose name has no JSON part), and
a JSON-family text under a `.yaml`/`.yml` name.

## Task 1: `JsonFiles.ByName` and `JsonFiles.ByContent`

Implement the rule above in `TswapCore/JsonFiles.cs`. `System.Text.Json`'s `JsonDocument` needs no reflection, so it
is NativeAOT-safe (`TswapCore/SeenState.cs` already uses it); a Release build must stay free of trim/AOT warnings.

Tests (new `TswapTests/JsonFilesTests.cs`, `[Theory]` rows; a reason column means that exact string, `—` means `null`).

`ByName` (paths built with `Path.Combine` where a folder is shown):

| Path | Reason |
|---|---|
| `config.json` | `its name has '.json'` |
| `settings.JSONC` | `its name has '.JSONC'` |
| `x.json5` | `its name has '.json5'` |
| `events.jsonl` | `its name has '.jsonl'` |
| `events.ndjson` | `its name has '.ndjson'` |
| `appsettings.Development.json` | `its name has '.json'` |
| `config.json.j2` | `its name has '.json'` |
| `settings.json.bak` | `its name has '.json'` |
| `.json` | `its name has '.json'` |
| `config.json.yaml` | — |
| `config.json.YML` | — |
| `values.yaml` | — |
| `jsonfile` | — |
| `myjson.txt` | — |
| `config.jsonx` | — |
| `conf.json` / `app.toml` (folder `conf.json`) | — |

`ByContent` (name `cfg` unless shown; `⏎` is LF unless shown):

| Name | Content | Reason |
|---|---|---|
| | `{⏎  "pw": "x"⏎}⏎` | `its content starts with '{'` |
| | U+FEFF `{"a":1}` | `{` reason |
| | space, tab, CR, LF, then `{` | `{` reason |
| | `// c⏎{⏎  "a": 1,⏎}⏎` | `{` reason |
| | `/* c */ {` | `{` reason |
| | `{⏎  pw: 'x'⏎}⏎` (JSON5) | `{` reason |
| | `{pw: x}⏎` (YAML flow, no YAML name) | `{` reason |
| | `[⏎  {"a": 1}⏎]⏎` | `its content starts with '['` |
| | `[⏎  {⏎    pw: 'x'⏎  }⏎]⏎` (JSON5) | `[` reason |
| | `[1, 2]⏎` | `[` reason |
| | `["a"]⏎` | `[` reason |
| | `[ ]` | `[` reason |
| | 5,000 `[` then 5,000 `]` | `[` reason |
| | `[db]⏎password = "x"⏎` | — |
| | `[[servers]]⏎name = "a"⏎` | — |
| | `["quoted key"]⏎a = 1⏎` | — |
| | `[db] # note⏎pw = "x"⏎` | — |
| | `[db]` CRLF `pw=x` CRLF | — |
| | `[db]` CR `pw=x` CR (lone CR) | — |
| | `{{ ansible_managed }}⏎pw: x⏎` | — |
| | `{% if x %}⏎pw: x⏎{% endif %}⏎` | — |
| | `{# c #}⏎pw: x⏎` | — |
| | `pw: x⏎` | — |
| | `# {⏎pw: x⏎` | — |
| | `key: {"a": 1}⏎` | — |
| | `"just a string"` | — |
| | empty | — |
| | `/* unterminated {` | — |
| `values.yaml` | `{⏎  "pw": "x"⏎}⏎` | — |
| `values.YML` | `[⏎  1⏎]⏎` | — |
| `values.yaml.example` | `{⏎  "pw": "x"⏎}⏎` | `{` reason |

**Invariant (one generated test, `ByContent_EveryJsonTextWithAnObjectOrArrayRoot_IsRefused`):** a deterministic
generator over: root {object `{"pw": "x"}`, array `[{"pw": "x"}]`, array `[1, 2]`, empty object, empty array} ×
layout {pretty (the opening bracket alone on its line, members indented), compact (one line)} × prefix {none, U+FEFF,
`"  \t"`, `"// c" + EOL`, `"/* c */ "`} × line ending EOL {LF, CRLF, CR} × suffix {none, EOL, `" // c"`}. For each
generated text, first assert that `JsonDocument.Parse` with the options above accepts it (the generator is wrong
otherwise), then that `ByContent("cfg", text)` is not `null`. Count each root, layout, prefix and EOL value; assert
every count is at least 1 and the total is 450, so a shape can't silently drop out.

Break-it-once: (1) delete the `[` branch: the `[⏎  {"a": 1}⏎]⏎` row and the invariant fail. (2) Drop the template-tag
exception: the `{{ ansible_managed }}` row fails. (3) Drop the `yaml`/`yml` exception from `ByContent`: the
`values.yaml` row fails. (4) Remove `json` from the `ByName` list: the `config.json` row fails. (5) Drop condition (b)
(no parse): the `[1, 2]⏎` row fails.

## Task 2: the command refuses

In `ToCommentCommand.Execute`:

- After `File.Exists` (`:19-20`; a missing `x.json` still says `File not found: …`) and **before** `LoadConfig` and
  the unlock (`:22-23`): `if (JsonFiles.ByName(filePath) is { } reason) throw` the refusal. No vault is opened and no
  key is asked.
- The file is still read where it is today (`:30`, after the matcher's "not fingerprinted" refusal at `:27`, whose
  text says "The file was not read or changed.", `FingerprintTexts.cs:53`, pinned by
  `RedactWithoutDecryptingTests.cs:76-78`): right after `File.ReadAllText`, before `Redact.ToCommentReport` (`:31`),
  `if (JsonFiles.ByContent(filePath, content) is { } reason) throw` the refusal. A content refusal therefore comes
  after the unlock and after the conflict summary line (`:28`), and never before the "not fingerprinted" refusal.
- The refusal is a `TswapException` (exit code 1, `TswapException.cs:9`, the same as `File not found`), so it prints
  `❌ Error: ` and then exactly (one line; `<path>` is `Validation.Printable(filePath)`, `<prefix>` is `ctx.Prefix`):

  ```
  JSON files are not supported by tocomment: '<path>' looks like JSON (<reason>). JSON has no comments, so a '# tswap:' marker would break the file. File unchanged. If a program reads the file as JSON, keep the secret out of it and pass the value with '<prefix> run … {{name}}' (as an argument or an environment variable); if the file is YAML, give it a .yaml or .yml name.
  ```

- `--dry-run` refuses the same way, with the same message and exit code 1 (a dry run of a refused file reports the
  refusal, not a preview). The file is never written in either mode.

`tocomment` takes one file (`args is [var filePath, ..]`); a folder is `File not found` today (`File.Exists` is false
for a directory). There is no folder run to skip JSON files in; that stays so (out of scope).

Tests (new `TswapTests/ToCommentJsonRefusalTests.cs`, a `FleetMachine` with `InitRecordVault` as in
`ToCommentContinuationCommandTests`; `ingest pw` = `A` = `Aaaaaaaaaaaaaaaaaaaa1`, `ingest token` = `B` =
`Bbbbbbbbbbbbbbbbbbbb2`; clear `_m.Keys.Challenges` after the ingests). Each row runs with and without `--dry-run`
(a `[Theory]` over the mode). `M(path, reason)` is `❌ Error: ` + the message above with that path and reason and
`ctx.Prefix` as the test's machine prints it (`tswap`):

| File (content) | Exit | stderr | File afterwards | Key challenges |
|---|---|---|---|---|
| `one.json` (`{⏎  "pw": "A"⏎}⏎`) | 1 | `M(path, "its name has '.json'")`, trimmed, is the whole stderr | byte-identical | none (`Assert.Empty`) |
| `cfg` (same content) | 1 | ends with `M(path, "its content starts with '{'")`; holds no `line N:` diff and no `✓` | byte-identical | at least one (the unlock ran) |
| `list` (`[⏎  {⏎    "pw": "A"⏎  }⏎]⏎`) | 1 | ends with `M(path, "its content starts with '['")` | byte-identical | — |
| `crlf.json` (`one.json`'s text with CRLF) | 1 | the `.json` message | byte-identical | none |
| `missing.json` (not created) | 1 | holds `File not found:`, not `JSON files are not supported` | (absent) | none |
| `two.yaml` (`{⏎  "pw": "A",⏎  "token": "B"⏎}⏎`) | 0 | as today: the line 3 diff and the line 2 warning | without `--dry-run`: exactly `{⏎  "pw": "A",⏎  "token": ""  # tswap: token⏎}⏎`; with it: unchanged | — |
| `app.toml` (`[db]⏎password = "A"⏎`) | 0 | as today | without `--dry-run`: exactly `[db]⏎password = ""  # tswap: pw⏎` | — |
| `t.j2` (`{{ ansible_managed }}⏎pw: A⏎`) | 0 | as today | without `--dry-run`: exactly `{{ ansible_managed }}⏎pw: ""  # tswap: pw⏎` | — |

For every row and mode: neither stdout nor stderr contains `A` or `B`. Compare stderr through `Lf` (as
`ToCommentContinuationCommandTests` does). Compare files as bytes (`File.ReadAllBytes`).

Break-it-once: (1) remove the `ByName` call: the `one.json` row fails (exit 0, file changed). (2) Remove the
`ByContent` call: the `cfg` row fails. (3) Move the `ByName` call after the unlock: the `one.json` row's "no key
challenges" fails.

## Task 3: docs and release note

- `docs/commands.md`, outside the generated block (`:520-802`): in `:135` replace "Markers are not for JSON." with
  "Markers are not for JSON: `tocomment` refuses a JSON file (below)."; after the paragraph at `:165-182`, a new
  paragraph: since 0.3.4 `tocomment` refuses a file that looks like JSON, before changing anything and also with
  `--dry-run` (exit 1, the message's first sentence quoted), because JSON has no comments: by name (a name part `.json`,
  `.jsonc`, `.json5`, `.jsonl` or `.ndjson`, unless the name ends in `.yaml` or `.yml`), or by content (it starts, after
  white space and `//` or `/* */` comments, with `{`, not a template tag `{{`, `{%`, `{#`; or with `[`, unless its first
  line is a TOML or INI table header and the file is not JSON). A file named `.yaml` or `.yml` is processed as before,
  JSON-shaped or not (YAML reads the marker as a comment). The known gaps from "The rule". What to do instead: the
  message's advice.
- In your report, the text of a release-note entry: `tocomment` on a pretty-printed JSON file (`.json`, or JSON without
  the extension) wrote a `# tswap:` marker after the last member of an object, which left the file invalid JSON (also
  after `apply`); since 0.3.4 it refuses JSON files and changes nothing. Check JSON files `tocomment` converted before
  for a `# tswap:` marker.
- `TswapCore/Prompt.cs` and the skill eval's shim (`evals/skill/shims/shim.py`) stay as they are: the refusal message
  is the agent's guide.

## Out of scope

- A marker form for JSON, or reading JSON structurally (#171).
- `check`, `apply`, `redact` and `run` on JSON files.
- A folder mode for `tocomment`, and its silent handling of extra arguments (`tocomment a.yaml b.json` processes
  `a.yaml` only: `args is [var filePath, ..]`).
- Other formats without `#` comments. The same throwaway run showed XML breaks the same way: in
  `<add key="pw"⏎       value="A"⏎  />` the `value="A"` line becomes `value=""  # tswap: pw` (exit 0), which is not
  XML. Its own issue, not this brief.

## Amendment history

(none yet)
