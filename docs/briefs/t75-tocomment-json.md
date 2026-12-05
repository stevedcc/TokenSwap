# Brief T75: `tocomment` refuses JSON and XML files, and extra arguments (#496)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Issue #496. Base `origin/main` at 1d59eab; branch `brief/t75`; every citation is at 1d59eab.

Read AGENTS.md and CLAUDE.md first, then: `TswapCli/Commands/ToCommentCommand.cs` (all of it: the usage check `:15-16`,
`--dry-run` `:17`, `File.Exists` `:19-20`, the unlock `:22-23`, the matcher `:27`, the conflict summary `:28`, the file
read `:30`, the report `:31`, the write `:103`); `TswapCli/Commands/IngestCommand.cs:17-20` (the argument shape Task 2
copies); `TswapCore/ToCommentProcessor.cs` (`FillsBack` `:54-68`, `SeparatorBefore` `:77-110`);
`TswapCli/FingerprintTexts.cs:53` (the "not fingerprinted" refusal's "The file was not read or changed.");
`TswapCli/CliRunner.cs` (`PrintError` `:46-47`, which passes every error through `Validation.TerminalSafe`);
`TswapCore/TswapException.cs:9-17`; `TswapTests/CommandArgumentErrorTests.cs:17-50`;
`TswapTests/ToCommentContinuationCommandTests.cs` (the command-test shape: `FleetMachine`, `InitRecordVault`, `Lf`);
`TswapTests/SimulatedYubiKeyService.cs` (`Challenges` `:46`); `TswapTests/RedactWithoutDecryptingTests.cs:76-78`;
`docs/commands.md` `:128-139` and `:165-182`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and
report when the brief can't be built as written. **No existing test's assertion changes** (none is expected to: every
existing `tocomment` test uses a `.yaml`, `.yml` or `.txt` name, content starting with a `key:` line, and arguments
`<file>` or `<file> --dry-run`; Task 2 adds rows to an existing theory and changes none. If one fails, stop and list
it). No message and no custom test failure text contains a secret value.

**Test first, in every task:** write the tests below, run them and quote the failures, then write the code. A test
that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the
evidence.

## What is wrong (evidence)

`tocomment` replaces a value where `FillsBack` holds (`ToCommentProcessor.cs:54-68`): the text before it ends in `:` or
`=` outside quotes (`SeparatorBefore`, `:77-110`) and nothing but spaces or a `#` comment follows it. A JSON member
`"pw": "…"` with nothing after it on its line, the last member of a pretty-printed object, passes both, so it becomes
`"pw": ""  # tswap: pw`. JSON has no comments, so the file is no longer JSON. An XML attribute `value="…"` alone on its
line passes too (`=` before it, nothing after it).

Reproduced at 1d59eab with a throwaway test (not committed) through the command seam: `FleetMachine` with
`InitRecordVault`, `ingest pw` = `Aaaaaaaaaaaaaaaaaaaa1`, `ingest token` = `Bbbbbbbbbbbbbbbbbbbb2`, then
`tocomment <file> --dry-run` and `tocomment <file>`. Every run exits **0**. Results, checked afterwards with Python's
`json.loads`, `xml.etree.ElementTree.fromstring` and PyYAML's `safe_load`:

| File | Before | After `tocomment` | Valid in its format? | YAML? |
|---|---|---|---|---|
| `one.json` | `{`⏎`  "pw": "Aaa…1"`⏎`}` | `{`⏎`  "pw": ""  # tswap: pw`⏎`}` | **no** (Expecting ',' delimiter: line 2 column 13) | yes |
| `nested.json` | `{ "db": { "pw": "Aaa…1" } }`, pretty | `    "pw": ""  # tswap: pw` | **no** | yes |
| `crlf.json` | as `one.json`, CRLF | as `one.json`, CRLF kept | **no** | yes |
| `noext` (no extension) | as `one.json` | as `one.json` | **no** (as JSON) | yes |
| `two.json` | `{`⏎`  "pw": "Aaa…1",`⏎`  "token": "Bbb…2"`⏎`}` (`pw` on line 2, `token` on line 3) | line 2 unchanged, line 3 `  "token": ""  # tswap: token` | **no** | yes |
| `two.yaml` | the same JSON text | the same as `two.json` | yes: YAML, `{'pw': 'Aaa…1', 'token': ''}` | yes |
| `flow.json` | `{"pw": "Aaa…1"}` (one line) | unchanged | yes | yes |
| `array.json` | `[`⏎`  "Aaa…1"`⏎`]` | unchanged | yes | yes |
| `app.config` | `<configuration>`⏎`  <add key="pw"`⏎`       value="Aaa…1"`⏎`  />`⏎`</configuration>` | `       value=""  # tswap: pw` | **no** (not well-formed (invalid token): line 3, column 17) | — |

`one.json`'s stderr (the dry run prints the same diff, then `(dry run) 1 line(s) would be modified.`):

```
  line 2:
  -   "pw": "[REDACTED: pw]"
  +   "pw": ""  # tswap: pw

✓ 1 line(s) updated in /tmp/tswap-fleet-t75-repro-b6719a5c/one.json
```

`app.config`'s stderr: `  line 3:` / `  -        value="[REDACTED: pw]"` / `  +        value=""  # tswap: pw`, then
`✓ 1 line(s) updated in …/app.config`.

`two.json`'s stderr: the line 3 (`token`) diff, then `Warning: line 2: the value of 'pw' (or an encoded form of it) was left in
place: it is not a whole value that apply fills back (…)`, then `✓ 1 line(s) updated`. So the issue's guess about
earlier members is not what happens: a member followed by `,` (or a one-line object or array) fails rule (b) and is
left with a warning; only a value with nothing after it on its line is converted, and that one alone breaks the file.
`apply` doesn't repair it: `sudo tswap apply two.yaml` (and so `run … {{@file}}`) prints
`"token": "Bbb…2"  # tswap: token`, still not JSON (`json.loads` fails), while PyYAML reads the same mapping as before.

So: on a file read as JSON or XML the conversion breaks the file; on the same JSON text named `.yaml` it is correct
today (YAML 1.2 is a superset of JSON and allows a `#` comment after a value in a multi-line flow collection) and must
keep working. The rule below recognises JSON and XML by name and by content. A `.yaml` or `.yml` name exempts
JSON-shaped content (it is YAML), but not XML-shaped content: YAML is not a superset of XML, and the `app.config` text
above under `values.yaml` breaks exactly as it does under its own name.

The same throwaway run showed today's behaviour on three formats that must not be refused: `app.toml` (`[db]`⏎
`password = "Aaa…1"`) becomes `password = ""  # tswap: pw`; `app.ini` (`[db]`⏎`password=Aaa…1`) becomes
`password=""  # tswap: pw`; a Jinja template `t.j2` (`{{ ansible_managed }}`⏎`pw: Aaa…1`) becomes
`pw: ""  # tswap: pw`. All three exit 0.

A second gap: `tocomment` takes its file as `args is [var filePath, ..]` (`ToCommentCommand.cs:15`) and reads
`--dry-run` with `args.Contains` (`:17`), so every other argument is ignored silently: `tocomment a.yaml b.json`
converts `a.yaml` and never looks at `b.json`, and `tocomment a.yaml --dryrun` (a typo) **writes** the file. Task 2
refuses both.

## The rule (parser-first)

What reads these files, and what that means here:

- **JSON** (RFC 8259): no comments at all; the text is optional whitespace (space, tab, LF, CR) around one value. A
  JSON text whose top value is an object or array starts, after that whitespace, with `{` or `[`. **JSONC** (VS Code,
  `tsconfig.json`) adds `//` and `/* */` comments and trailing commas, never `#`. **JSON5** adds unquoted keys,
  single quotes and more, and also only `//` and `/* */` comments. None of them accepts `# tswap: …`.
- **XML** 1.0: comments are `<!-- … -->` only; `#` text inside a tag is not well-formed, and inside element content it
  is text, which changes the value. A document starts (after an optional BOM; whitespace is allowed before the root
  element but not before the declaration, which the rule accepts anyway) with a processing instruction (`<?xml` or
  another `<?name`), a comment `<!--`, a markup declaration (`<!` + a letter: `<!DOCTYPE`, and in a standalone DTD
  `<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`), a CDATA section `<![`, or the root element `<` + a name start
  character. The `<` branch below states the exact test: XML's `NameStartChar` is ASCII letters, `_`, `:` and wide
  ranges above U+007F (letters, letter numbers such as U+2160, U+200C/U+200D, and the supplementary planes), so the
  test takes every character above U+007F as a name start (fail closed; every non-XML `<` form below is ASCII). HTML
  documents start the same way (`<!DOCTYPE html>`, `<html>`) and have no `#` comments either: they are refused as XML
  (the message says XML).
- A UTF-8 BOM may precede any of them (`File.ReadAllText` drops it; the skip below passes a U+FEFF anywhere in the
  leading run). System.Text.Json's `JsonDocument.Parse(string, …)` does **not** skip one: probed on the pinned SDK
  11.0.100, `"\uFEFF[1, 2]\n"` throws `'0xEF' is an invalid start of a value`. It also refuses U+2028/U+2029 inside a
  `//` comment ("Found invalid line or paragraph separator character while reading a comment", probed), where JSON5
  ends the comment (ECMAScript's line terminators are CR, LF, U+2028 and U+2029). So the parse in rule (b) runs on the
  text **from `c` on**, after everything the skip passed: neither a U+FEFF nor a comment the skip ended differently
  from System.Text.Json reaches the parser.
- JSON5 whitespace is wider than JSON's: tab, VT, FF, space, NBSP, U+FEFF, any other space separator (Unicode
  category Zs), and the four line terminators. The skip takes all of them, so a JSON5 text indented with any of them
  is still looked at.
- **YAML** reads JSON and accepts a `#` comment after whitespace, also inside a multi-line flow collection (the
  `two.yaml` row above). **TOML** and **INI** start with a `[table]` / `[section]` header line and accept `#` (INI
  also `;`). Template languages: Jinja, Go templates (Helm), Mustache and Handlebars start a tag with `{{`, `{%` or
  `{#`; Template Toolkit with `[%`; no JSON, JSONC or JSON5 text starts with any of those (a key must follow `{`, a
  value must follow `[`). The template forms that start with `<` are `<%` (ERB, JSP, ASP) and `<?php` / `<?=` (PHP).
  `<%` and `<?=` are no XML start (`%` and `=` are not name characters); `<?php` is shaped like a processing
  instruction and is excepted exactly as PHP's own lexer opens a PHP block: `<?php` (any case) followed by an ASCII
  space, tab, CR or LF, or the end of the file. `<?php?>` is no PHP open tag (PHP prints it as text) but a well-formed
  XML processing instruction.
  A YAML merge key `<<: *base` at the top of a file is no XML start either (`<` is not a name start).

New `TswapCore/CommentlessFiles.cs`:

```csharp
public sealed record CommentlessFile(string Format, string Reason); // Format: "JSON" or "XML"
public static class CommentlessFiles
{
    public static CommentlessFile? ByName(string path);
    public static CommentlessFile? ByContent(string path, string content);
}
```

Each returns `null` when `tocomment` may process the file, otherwise the format and the reason text that go into the
message (Task 3).

Every text comparison in both methods (name parts, `yaml`/`yml`, `php`) uses `StringComparison.OrdinalIgnoreCase`
(the XML rule below tests character classes, so `<?XML` and `<!doctype` need no keyword comparison).

**`ByName(string path)`.** Take the file name only (`Path.GetFileName(path)`; the folders never count), split it on
`.`, and look at the parts after the first (`.json` alone gives `""` and `json`, so `json` counts). `null` when the
last part is `yaml` or `yml`. Otherwise, walking the parts after the first from left to right, the first part that
equals one of these decides:

- JSON: `json`, `jsonc`, `json5`, `jsonl`, `ndjson`, `json-seq`;
- XML, at any position: `xml`, `xsd`, `xsl`, `xslt`, `dtd`, `xaml`, `csproj`, `fsproj`, `vbproj`, `vcxproj`, `props`,
  `targets`, `nuspec`, `resx`, `plist`, `svg`;
- XML, **only as the last part**: `config` (`app.config`, `web.config`, `Web.Release.config`). Not at an earlier
  position, because `webpack.config.js`, `vite.config.ts`, `jest.config.mjs` are JavaScript tool configs, not XML.

Reason: `its name has '.<that part as written>'`. So `config.json.j2`, `settings.json.bak`, `pom.xml.bak` and `.json`
are refused; `config.json.yaml`, `jsonfile`, `config` (no dot), `webpack.config.js` and `web.config.bak` are not (the
last is refused by content if it starts with `<`). The part goes into the message as written: `CliRunner.PrintError`
makes the whole message terminal-safe.

**`ByContent(string path, string content)`.** Skip, from the start of `content`, any run of: whitespace (exactly
U+FEFF, tab, VT U+000B, FF U+000C, CR, LF, U+2028, U+2029, and every character whose `char.GetUnicodeCategory` is
`SpaceSeparator`, which takes space and NBSP; not `char.IsWhiteSpace`, which also takes U+0085), a `//` comment
(it ends at the next CR, LF, U+2028 or U+2029, which the run then takes as whitespace, or at the end), a `/* … */`
comment (the search for its `*/` starts two characters after the `/*`, so `/*/` stays open, as JSON5 reads it; an
unterminated one runs to the end). At the first other character `c`, at index `i` (none left: `null`), with one rule
for both JSON branches: **when the file name's last part is `yaml` or `yml`, the `{` and `[` branches return
`null`** (JSON-shaped text in a YAML file is YAML). "Last part" is the part after the name's last `.`, as in
`ByName`; a name without a `.` after its first character has none, so it is never exempt.

- `c` is U+001E (a JSON text sequence's record separator, RFC 7464): JSON, under any name but a YAML one as above.
  Reason: `its content starts with a record separator (U+001E)`.

- `c` is `{`: JSON, **unless** the character after it is `{`, `%` or `#` (a template tag). Reason:
  `its content starts with '{'`. Nothing else is checked: a JSON5 or JSONC object, a broken JSON file, and a YAML flow
  mapping in a file not named `.yaml`/`.yml` are all refused (fail closed; the message tells a YAML file's owner what
  to do). `{/` is **not** excepted (a Go template comment `{/* … */}` is refused): JSONC and JSON5 allow a comment
  right after `{` (`{/* c */ "pw": "x"}` is a valid JSONC object).
- `c` is `[`: `null` when the character after it is `%` (a Template Toolkit tag). Otherwise JSON, unless **both** (a)
  the line from `c` to the next CR or LF (or the end) is a **balanced** table header, matching (with .NET's
  conditional group)

  ```
  ^\[(\[)?(?:[^\[\]{}/"'\r\n]|/(?![/*])|"[^\[\]{}\\"\r\n]*"|'[^\[\]{}\\'\r\n]*')+\](?(1)\])[ \t]*(?:[#;].*)?$
  ```

  (probed on SDK 11.0.100: it matches `[db]`, `[[servers]]`, `[url "https://x/"]`, `[/Script/Engine.GameUserSettings]`,
  `[Sessions\root@h]`, `[a/b]`; not `[[1]`, `[1]]`, `["abc] ;", {`, `[1, /* ] ;`, `[1, // ]`, `["a\"] ;", {`,
  `[a][b]`, `[*.{js,ts}]`), that is: `[` or `[[`; then a key `X` of plain characters and quoted strings, where a
  plain character is anything but `[ ] { } " '` and a line break, and a `/` only when the next character is neither
  `/` nor `*`; a string is `"…"` or `'…'` holding none of `[ ] { } \`, the same quote or a line break; then as many closing brackets as opening ones (`]` or `]]`); then spaces or tabs, optionally a `#`
  or `;` and anything (`[db]`, `[a.b."c d"]`, `[url "https://x/"]`, `[[servers]]`, `[db] # note`, `[db] ; note`); and
  (b) `content[i..]` (the text from `c` to the end) does **not** parse with `JsonDocument.Parse(text, new
  JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })` (a `JsonException`
  is "does not parse"; any other exception propagates; the `JsonDocument` is disposed). Reason:
  `its content starts with '['`.

  Why (a) is safe (parser-first, for JSON, JSONC and JSON5 alike): read as any of them, a line that matches (a)
  **closes the top-level array on that line**. `X` holds no bracket or brace, so nothing nests; no `//` or `/*`, so no
  comment starts outside a string (a lone `/` or `\` outside a string is no JSON token and opens nothing); no `\`
  inside a string, so no string escapes its closing quote; every string closes inside `X`; and the
  closing brackets match the opening ones. So the root value ends on line 1, at depth at most 2, and what may follow
  is whitespace and comments only, or the text is not JSON-family at all. Then (b) decides only whether line 1 is
  JSON (`[1, 2]`, `["a"]`, `[ ]` parse: refused) or a header (TOML, INI: the parse fails at the first key), and no
  value of a JSON-family document can stand on a later line for `tocomment` to convert. Round 3's pattern
  (`\[\[?…\]\]?`) broke this: `[[1]` matched while the outer array stayed open (the counterexamples in the
  `[[1]` rows of Task 1). Any first line that fails (a) (`[` alone, `[{`, `[1,`, `[[1]`, `[1]]`, `["a] ;", {`,
  `[1, /* ] ;`) is refused without parsing. The parse runs only for a header-shaped first line and fails at the first
  key there; config files are small, so its cost (the text transcoded to UTF-8 once) is accepted. A U+2028 or U+2029
  on line 1 stays part of the line (the line ends at CR or LF only); `X` may hold it, and it opens nothing.
- `c` is `<`, **under any name, `.yaml`/`.yml` included**: XML when the text after `<` starts with
  - `?` + a name start character `d` (`char.IsAsciiLetter(d) || d is '_' or ':' || d > '\u007F'`), except when
    the text after `<` starts with `?php` (any case) followed by an ASCII space, tab, CR or LF, or the end: `<?php`
    + a line break and `<?PHP echo` are PHP; `<?phpx?>`, `<?php-stylesheet?>` and `<?php?>` are XML;
  - `!` + a letter (`<!DOCTYPE`, `<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`), `!--` or `![` (`<![CDATA[`);
  - a name start character, as above (an element; `<Ⅰ/>` and an element named from a supplementary plane
    included).

  Reason: `its content starts with '<'`. Otherwise (`<%`, `<?php`, `<?=`, `<=`, `< a`, `<<EOF`, `<<: *base`, `<` at
  the end) `null`.
- any other `c`: `null`.

Covered beyond the first value: the rule reads only the start of the file, so a second value, trailing text or a
second document after a refused start changes nothing (still refused); after a header line that is not JSON, the rest
of the file is TOML/INI as today. A file that *is* refused can never be processed in part: the refusal happens before
`Redact.ToCommentReport` runs.

Known gaps, processed as today (say so in the docs, Task 4): JSON- or XML-family text whose first significant
character is none of `{`, `[`, U+001E, `<` + an XML start: a JSON template starting with `{%- set … %}`, `{{` or
`[%`, an XML or HTML template starting with `{% extends "base.html" %}`, `{{ … }}` or `<%`, HTML with text before its
first tag, several JSON values one after another with no separator (`1`⏎`{`⏎`  "pw": "…"`⏎`}`: not one JSON
document), in a file whose name has no listed part; and JSON-shaped text under a `.yaml`/`.yml` name (which is YAML,
and converts correctly).

Known limitation, a marker inside a comment (controller ruling, round 5): `tocomment`'s whole-value rule
(`FillsBack`, `ToCommentProcessor.cs:54-68`) knows `#` comments only, so in a JSONC or JSON5 file this rule lets
through (a scalar root such as `"production"`, or a header-shaped array root that System.Text.Json refuses, such as
JSON5's `[Infinity]` or `['x']`), a `//` or `/* */` comment line shaped `pw: <value>` is converted, and following
base64-looking lines of a `/* */` comment can be removed as continuation lines. The marker then sits inside the
comment, so the file still parses: this is not #496's corruption. `apply` fills the value back into the same comment,
where it already was. Closing it cheaply isn't possible without false refusals: refusing any file with a `//` or
`/*` line would refuse HCL (`.tf`, `.tfvars`), which takes `//`, `/* */` and `#` comments and where a marker is
valid; teaching `FillsBack` C-style comments changes the rule for every format (`url: http://x` holds `//`). The docs
say "a `#` comment" where they now say "a comment" is never replaced (Task 4), and name this case.

Refused correctly, though they aren't JSON or XML: files whose first significant text is HTML (`<!DOCTYPE html>`,
`<html>`, `<div>`), such as PHP, ERB, Handlebars or Jinja views (`index.php`, `show.html.erb`, `mail.html.hbs`,
`index.j2`), and Vue, Svelte, Astro and JSX/TSX components. `#` is no comment in HTML markup nor in the JavaScript of
their scripts, so `tocomment` can't mark such a file safely either; the message calls it XML (the docs say HTML
counts as XML here).

Known false refusals (fail closed, no override; the docs give this list as examples, not as complete):
- `{`-rooted formats that are neither JSON nor YAML: Nix, HOCON with root braces and GYP (which take `#` comments),
  Xcode `.pbxproj` (`/* */` comments), EDN (`;` comments), and templates whose tag isn't `{{`, `{%` or `{#` (Smarty
  or Mako-style `{include …}`); refused as JSON.
- `<`-rooted formats that aren't XML and do take a marker: Apache `<IfModule …>` files, Markdown whose first line is
  raw HTML; refused as XML. Under a `.yaml`/`.yml` name, a document whose root is a plain scalar starting with
  `<` + a letter (`<b>x</b>`) is refused as XML too.
- TOML or INI whose first table header fails (a): a bracket or brace in the key (`[a."[b]"]`, `[a [b]]`, KDE's
  `[a][b]`, `.editorconfig`'s `[*.{js,ts}]` and `[{Makefile,*.mk}]`), a backslash inside a quoted key
  (`[a."b\"c"]`), `//` or `/*` in the key or a `//` comment after it (`[db] // note`), a lone quote (`[Bob's]`), or
  unbalanced brackets (`[[x]`); refused as JSON.
- A shell file whose first line, before any comment, is a test (`[[ -f x ]] && …`, `[ -f x ] && …`): refused as JSON.
- Non-XML files named `*.config` (`.mvn/maven.config`, `.mvn/jvm.config`) or `*.props`: refused by name.

None is a usual place for a secret; an override flag is out of scope.

## Task 1: `CommentlessFiles.ByName` and `CommentlessFiles.ByContent`

Implement the rule above in `TswapCore/CommentlessFiles.cs`. `System.Text.Json`'s `JsonDocument` needs no reflection,
so it is NativeAOT-safe (`TswapCore/SeenState.cs` already uses it); a Release build must stay free of trim/AOT
warnings. No XML parser in product code: the XML rule is the character test above.

Tests (new `TswapTests/CommentlessFilesTests.cs`, `[Theory]` rows; a result column is `(format, reason)` exactly, `—`
means `null`).

`ByName` (paths built with `Path.Combine` where a folder is shown):

| Path | Result |
|---|---|
| `config.json` | `("JSON", "its name has '.json'")` |
| `settings.JSONC` | `("JSON", "its name has '.JSONC'")` |
| `x.json5` | `("JSON", "its name has '.json5'")` |
| `events.jsonl` | `("JSON", "its name has '.jsonl'")` |
| `events.ndjson` | `("JSON", "its name has '.ndjson'")` |
| `appsettings.Development.json` | `("JSON", "its name has '.json'")` |
| `config.json.j2` | `("JSON", "its name has '.json'")` |
| `settings.json.bak` | `("JSON", "its name has '.json'")` |
| `.json` | `("JSON", "its name has '.json'")` |
| `x.json.xml` | `("JSON", "its name has '.json'")` (leftmost decides) |
| `settings.xml` | `("XML", "its name has '.xml'")` |
| `pom.xml.bak` | `("XML", "its name has '.xml'")` |
| `app.config` | `("XML", "its name has '.config'")` |
| `Web.Release.CONFIG` | `("XML", "its name has '.CONFIG'")` |
| one row each: `App.xaml`, `x.dtd`, `My.csproj`, `My.fsproj`, `My.vbproj`, `My.vcxproj`, `Directory.Build.props`, `x.targets`, `pkg.nuspec`, `Strings.resx`, `Info.plist`, `logo.svg`, `schema.xsd`, `t.xsl`, `t.xslt` | `("XML", "its name has '.<that extension>'")` |
| `webpack.config.js` | — |
| `web.config.bak` | — |
| `a.config.json` | `("JSON", "its name has '.json'")` (`config` not last, so `json` decides) |
| `x.json-seq` | `("JSON", "its name has '.json-seq'")` |
| `config` (no dot) | — |
| `config.json.yaml` | — |
| `config.json.YML` | — |
| `settings.xml.yaml` | — |
| `values.yaml` | — |
| `jsonfile` | — |
| `myjson.txt` | — |
| `config.jsonx` | — |
| `conf.json` / `app.toml` (folder `conf.json`) | — |

`ByContent` (name `cfg` unless shown; `⏎` is LF unless shown; `{`, `[`, `<` in the result column mean
`("JSON", "its content starts with '{'")`, `("JSON", "its content starts with '['")`,
`("XML", "its content starts with '<'")`):

| Name | Content | Result |
|---|---|---|
| | `{⏎  "pw": "x"⏎}⏎` | `{` |
| | U+FEFF `{"a":1}` | `{` |
| | space, tab, CR, LF, then `{` | `{` |
| | `// c⏎{⏎  "a": 1,⏎}⏎` | `{` |
| | `// c` U+2028 `{⏎  "pw": "x"⏎}⏎` | `{` |
| | `// c` U+2029 `{"a":1}` | `{` |
| | U+2028 `{⏎  "pw": "x"⏎}⏎` | `{` |
| | VT `{"a":1}` | `{` |
| | FF `{"a":1}` | `{` |
| | NBSP (U+00A0) `{"a":1}` | `{` |
| | U+3000 `{"a":1}` | `{` |
| | `/* c */ {` | `{` |
| | `{⏎  pw: 'x'⏎}⏎` (JSON5) | `{` |
| | `{pw: x}⏎` (YAML flow, no YAML name) | `{` |
| | `{/* c */ "pw": "x"}⏎` (JSONC) | `{` |
| | `{/* a Go template comment */}⏎pw: x⏎` | `{` (known false refusal) |
| | U+001E `1⏎` U+001E `{⏎  "pw": "x"⏎}⏎` (RFC 7464) | `("JSON", "its content starts with a record separator (U+001E)")` |
| | `1⏎{⏎  "pw": "x"⏎}⏎` (concatenated values) | — (known gap) |
| | `"production"⏎// pw: x⏎` | — (known limitation: comment) |
| | `[Infinity]⏎// pw: x⏎` | — (known limitation: comment) |
| | `[⏎  {"a": 1}⏎]⏎` | `[` |
| | `[⏎  {⏎    pw: 'x'⏎  }⏎]⏎` (JSON5) | `[` |
| | `[1, 2]⏎` | `[` |
| | U+FEFF `[1, 2]⏎` | `[` |
| | space, U+FEFF, `[1, 2]⏎` | `[` |
| | `// c` U+2028 `[1, 2]⏎` | `[` |
| | `// c` U+2029 `[1, 2]⏎` | `[` |
| | `[1,⏎  {⏎    pw: 'x'⏎  }⏎]⏎` (JSON5) | `[` |
| | `[[1]⏎, {⏎    pw: 'x'⏎  }]⏎` (JSON5; round 3 processed it) | `[` |
| | `[[1]⏎,` + 76 × `[` + `{⏎    "pw": "x"⏎  }` + 76 × `]` + `]⏎` (strict JSON, depth 78; built in test code; round 3 processed it) | `[` |
| | `[[1]⏎// note` U+2028 `⏎, {⏎    pw: 'x'⏎  }]⏎` (JSON5; round 3 processed it) | `[` |
| | `[1]]⏎` | `[` |
| | `[[x]⏎` | `[` |
| | `["a] ;", {⏎  pw: 'x'⏎}]⏎` | `[` |
| | `["'"'] ;', {⏎  pw: 'x'⏎}]⏎` | `[` |
| | `["a\"] ;", {⏎  pw: 'x'⏎}]⏎` | `[` |
| | `[1, /* ] ;⏎*/ {⏎  pw: 'x'⏎}]⏎` | `[` |
| | `[1, // ]⏎{⏎  pw: 'x'⏎}]⏎` | `[` |
| | `["a"]⏎` | `[` |
| | `[ ]` | `[` |
| | 5,000 `[` then 5,000 `]` | `[` |
| | `[db]⏎password = "x"⏎` | — |
| | `[[servers]]⏎name = "a"⏎` | — |
| | `["quoted key"]⏎a = 1⏎` | — |
| | `[db] # note⏎pw = "x"⏎` | — |
| | `[db] ; note⏎pw = x⏎` | — |
| | `[url "https://x/"]⏎pw = x⏎` | — |
| | `["it's"]⏎pw = x⏎` | — |
| | `[a/b]⏎pw = x⏎` | — |
| | `[/Script/Engine.GameUserSettings]⏎AdminPassword=x⏎` | — |
| | `[Sessions\root@h]⏎pw=x⏎` | — |
| | `[db] // note⏎pw = x⏎` | `[` (known false refusal) |
| | `[*.{js,ts}]⏎indent_style = space⏎` | `[` (known false refusal) |
| | `[[ -f x ]] && echo hi⏎` | `[` (known false refusal) |
| | `[⏎['a']⏎,⏎{⏎    pw: 'x'⏎}⏎]⏎` (only line 1 counts) | `[` |
| | `  [db]⏎pw: x⏎` (line 1 is taken from `c`) | — |
| | `[Bob's]⏎pw = x⏎` | `[` (known false refusal) |
| | `[a."[b]"]⏎pw = "x"⏎` | `[` (known false refusal) |
| | `[db]` CRLF `pw=x` CRLF | — |
| | `[db]` CR `pw=x` CR (lone CR) | — |
| | `{{ ansible_managed }}⏎pw: x⏎` | — |
| | `{% if x %}⏎pw: x⏎{% endif %}⏎` | — |
| | `{# c #}⏎pw: x⏎` | — |
| | `[% INCLUDE header %]⏎pw: x⏎` | — |
| | `[% IF x %]text⏎pw: x⏎` | — |
| | `<?xml version="1.0"?>⏎<a/>⏎` | `<` |
| | `<?XML version="1.0"?>⏎<a/>⏎` | `<` |
| | `<configuration>⏎  <add key="pw" value="x"/>⏎</configuration>⏎` | `<` |
| | `<!-- c -->⏎<a/>⏎` | `<` |
| | `<!DOCTYPE html>⏎<html></html>⏎` | `<` |
| | `<!doctype html>⏎` | `<` |
| | `<!ELEMENT a (#PCDATA)>⏎` | `<` |
| | `<!ENTITY pw "x">⏎` | `<` |
| | `<![CDATA[x]]>⏎` | `<` |
| | `<?mso-application progid="Excel.Sheet"?>⏎<a/>⏎` | `<` |
| | U+FEFF `<a/>` | `<` |
| | `  ⏎<_x/>` | `<` |
| | `<:x/>` | `<` |
| | `<é/>` | `<` |
| | `<% if x %>⏎pw: x⏎` | — |
| | `<?php echo 1; ?>⏎` | — |
| | `<?PHP echo 1; ?>⏎` | — |
| | `<?php⏎$pw = 1;⏎` | — |
| | `<?phpx?>⏎<a/>⏎` | `<` |
| | `<?php-stylesheet?>⏎<a/>⏎` | `<` |
| | `<?php?>⏎<a/>⏎` | `<` |
| | `<?php` (the whole file) | — |
| | `<Ⅰ/>⏎` (U+2160, a letter number) | `<` |
| | `<𐐀/>⏎` (U+10400, a supplementary-plane letter) | `<` |
| | `<<: *base⏎pw: x⏎` | — |
| | `<?= $x ?>⏎` | — |
| | `< a>` | — |
| | `<<EOF⏎` | — |
| | `<` (alone) | — |
| | `pw: x⏎` | — |
| | `# {⏎pw: x⏎` | — |
| | `key: {"a": 1}⏎` | — |
| | `key: <a/>⏎` | — |
| | `"just a string"` | — |
| | empty | — |
| | `/* unterminated {` | — |
| `values.yaml` | `{⏎  "pw": "x"⏎}⏎` | — |
| `values.YML` | `[⏎  1⏎]⏎` | — |
| `values.yaml` | `<a/>⏎` | `<` (XML is not YAML) |
| `values.YML` | `<configuration>⏎  <add key="pw"⏎       value="x"⏎  />⏎</configuration>⏎` | `<` |
| `values.yaml` | `<<: *base⏎pw: x⏎` | — |
| `values.yaml` | `<b>x</b>⏎` | `<` (known false refusal) |
| `values.yaml.example` | `{⏎  "pw": "x"⏎}⏎` | `{` |

**Invariant 1 (one generated test, `ByContent_GeneratedJsonTexts_AreRefused`; the hand-written rows above cover the
shapes it doesn't generate, JSON5 and deep nesting):** a deterministic generator over: root {object `{"pw": "x"}`,
array `[{"pw": "x"}]`, array `[1, 2]`, empty object, empty array, array `[[1], {"pw": "x"}]` (pretty: `[[1]` on the
first line, `, {` + EOL + `"pw": "x"` + EOL + `}]` after)} × layout {pretty (for the others: the opening bracket
alone on its line, members indented), compact (one line)} × prefix {none, U+FEFF,
`"  \t"`, `"// c" + EOL`, `"/* c */ "`} × line ending EOL {LF, CRLF, CR} × suffix {none, EOL, `" // c"`}. For each
generated text, first assert that `JsonDocument.Parse` with the options above accepts the text **without its leading
U+FEFF** (the generator is wrong otherwise; the parse refuses a U+FEFF, see "The rule"), then that
`ByContent("cfg", text)` (with it) is `("JSON", …)`. Count each value of each dimension and assert the exact counts, so
a shape can't silently drop out: each root 90, each layout 270, each prefix 108, each EOL 180, each suffix 180, total
540.

**Invariant 2 (`ByContent_EveryXmlDocument_IsRefused`):** root {`<?xml version="1.0"?>` + EOL + `<a x="1"/>`,
`<a x="1"/>`, `<!-- c -->` + EOL + `<a/>`, `<!DOCTYPE a>` + EOL + `<a/>`, `<_b>t</_b>`} × prefix {none, U+FEFF} ×
EOL {LF, CRLF, CR} × suffix {none, EOL}. A whitespace prefix is left out: XML refuses whitespace before `<?xml`. First
assert that `System.Xml.Linq.XDocument.Parse` (test code only; the round-1 probe on .NET 11 parsed every root here,
`<!DOCTYPE a>` + EOL + `<a/>` included, with its default settings) accepts the text **without** its U+FEFF prefix (in a
file the BOM is bytes the reader drops; `XDocument.Parse` on a string refuses the character, checked with .NET 11),
then that `ByContent("cfg", text)` (with the prefix) is `("XML", …)`, and that `ByContent("values.yaml", text)` is too
(XML is refused under a YAML name). Assert the exact counts: each root 12, each prefix 30, each EOL 20, each suffix 30,
total 60.

Break-it-once: (1) delete the `[` branch: the `[⏎  {"a": 1}⏎]⏎` row and invariant 1 fail. (2) Drop the template-tag
exception: the `{{ ansible_managed }}` row fails. (3) Drop the `yaml`/`yml` exception from `ByContent`: the
`values.yaml` `{` row fails. (4) Remove `json` from the `ByName` list: the `config.json` row fails. (5) Drop condition
(b) (no parse): the `[1, 2]⏎` row fails. (6) Delete the `<` branch: the `<configuration>` row and invariant 2 fail.
(7) Let `config` count at any position: the `webpack.config.js` row fails. (8) Parse the whole `content` instead of
the text from `c`: the U+FEFF `[1, 2]⏎`, space-U+FEFF `[1, 2]⏎` and `// c` U+2028/U+2029 `[1, 2]⏎` rows fail. (9) Apply the `yaml`/`yml` exception to the `<` branch too: the `values.yaml` `<a/>` row
and invariant 2 fail. (10) Drop U+FEFF from the skip: the U+FEFF `{"a":1}` row fails. (11) Drop the `//` skip: the
`// c⏎{` row fails; end it at CR and LF only: the U+2028 row fails. (12) Drop the `/* */` skip: the `/* c */ {` row
fails. (13) Compare `php` with `StringComparison.Ordinal`: the `<?PHP` row fails. (14) Compare name parts ordinally:
the `settings.JSONC` row fails. (15) Drop the `[%` exception: the `[% IF x %]text` row fails (the `[% INCLUDE header %]`
row is header-shaped and doesn't parse, so it passes either way). (16) Take only JSON's four
whitespace characters plus U+FEFF in the skip: the VT, FF, NBSP, U+3000 and U+2028 `{` rows fail. (17) Except any `<?php`
prefix (drop the whitespace-or-end condition): the `<?phpx?>`, `<?php-stylesheet?>` and `<?php?>` rows fail. (18) Put
round 3's header pattern back (`^\[\[?[^\[\]{}\r\n]+\]\]?[ \t]*(?:[#;].*)?$`): the three `[[1]` rows, `[1]]`, `[[x]`,
`["a] ;", {`, `["'"'] ;'`, `["a\"] ;"`, `[1, /* ] ;` and invariant 1's sixth root fail. (19) Let `//` and `/*` be
plain: the `[1, /* ] ;` and `[1, // ]` rows fail. (20)
Drop the string alternatives and let quotes be plain characters: the `["a] ;", {` and `["'"'] ;'` rows fail. (21)
Allow `\` inside strings: the `["a\"] ;"` row fails. (22) Take only `char.IsLetter`, `_` and `:` as a name start: the
`<Ⅰ/>` row fails. (23) Ban `/` and `\` from plain characters again (round 4's set): the
`[/Script/Engine.GameUserSettings]`, `[Sessions\root@h]` and `[a/b]` rows fail. (24) Drop the U+001E branch: the
RFC 7464 row fails. (25) Run the header pattern with `RegexOptions.Multiline` over the whole text from `c`: the
`[⏎['a']…` row fails.

## Task 2: `tocomment` refuses extra and unknown arguments

Replace `ToCommentCommand.cs:15-17` with the shape `ingest` uses (`IngestCommand.cs:17-20`), so the two commands read
their arguments alike (one difference: `StartsWith("--", StringComparison.Ordinal)`, culture-independent; `ingest`'s
culture-sensitive call is left as it is):

```csharp
var dryRun = args.Contains("--dry-run");
args = args.Where(a => a != "--dry-run").ToArray();
if (args is not [var filePath] || filePath.StartsWith("--", StringComparison.Ordinal))
    throw new UsageException($"{ctx.Prefix} tocomment <file> [--dry-run]");
```

`UsageException` prints `❌ Error: Usage: tswap tocomment <file> [--dry-run]` and exits 1 (`TswapException.cs:9-17`),
before any other check, as `CommandArgumentErrorTests` pins for every command. So: more than one file, or any other
argument starting with `--` (`--dryrun`, `--json`, `--force`), is refused. `--dry-run` may come before the file
(`tocomment --dry-run a.yaml`, which today fails with `File not found: --dry-run`) and may be repeated, as `--rotate`
may for `ingest`. A file whose name starts with `--` is named `./--x`. A single `-x` is a file name, as for `ingest`.

Tests: new `[InlineData]` rows in `CommandArgumentErrorTests.AMissingOrExtraArgument_GivesTheCommandsUsage_BeforeAnyOtherCheck`
(`:20-50`; the existing `tocomment` row `:31` stays as it is), each `"Usage: tswap tocomment <file> [--dry-run]"` with
arguments: `tocomment a b`; `tocomment a b --dry-run`; `tocomment --dry-run`; `tocomment --dry-run --dry-run`;
`tocomment a --dryrun`; `tocomment a --json`; `tocomment --json`; `tocomment --dry-run a b`; `tocomment --x`;
`tocomment --`. (The files need not exist: the usage check comes first.)

And the accepted shapes, in this task (new `TswapTests/ToCommentArgumentTests.cs`, a `FleetMachine` with
`InitRecordVault`, `ingest pw` = `Aaaaaaaaaaaaaaaaaaaa1`; files by absolute path under the machine's folder; the
file `values.yaml` holds `pw: Aaaaaaaaaaaaaaaaaaaa1⏎`, rewritten before each run):

| Arguments | Exit | Outcome |
|---|---|---|
| `values.yaml --dry-run` (today's form, the reference) | 0 | file unchanged; its stderr is the reference |
| `--dry-run values.yaml` | 0 | file unchanged; stderr equal to the reference |
| `values.yaml --dry-run --dry-run` | 0 | file unchanged; stderr equal to the reference |
| `--dry-run --dry-run values.yaml` | 0 | file unchanged; stderr equal to the reference |
| `-x` (no such file) | 1 | stderr holds `File not found: -x`, not `Usage:` |
| the absolute path of a file named `--x` (holding `pw: Aaaaaaaaaaaaaaaaaaaa1⏎`), the form `./--x` takes | 0 | the file becomes `pw: ""  # tswap: pw⏎` |

No output of any row contains `Aaaaaaaaaaaaaaaaaaaa1`.

Existing tests that pass `tocomment` other arguments: none (every call is `<file>`, `<file> --dry-run` or
`ToCommentBlockScalarCommandTests.Mode(dryRun)` (`ToCommentBlockScalarTests.cs:551`), which is `[]` or `["--dry-run"]`).

Break-it-once: (1) put back `args is not [var filePath, ..]`: the `tocomment a b` and `tocomment a --dryrun` rows
fail. (2) Drop the `Where` that removes `--dry-run` (take `args[0]` as the file): the `--dry-run values.yaml` row
fails. (3) Refuse any argument starting with `-`: the `-x` row fails.

## Task 3: the command refuses JSON and XML files

In `ToCommentCommand.Execute`:

- After `File.Exists` (`:19-20`; a missing `x.json` still says `File not found: …`) and **before** `LoadConfig` and
  the unlock (`:22-23`): `if (CommentlessFiles.ByName(filePath) is { } refused) throw` the refusal. No vault is opened
  and no key is asked.
- The file is still read where it is today (`:30`, after the matcher's "not fingerprinted" refusal at `:27`, whose
  text says "The file was not read or changed.", `FingerprintTexts.cs:53`, pinned by
  `RedactWithoutDecryptingTests.cs:76-78`): right after `File.ReadAllText`, before `Redact.ToCommentReport` (`:31`),
  `if (CommentlessFiles.ByContent(filePath, content) is { } refused) throw` the refusal. A content refusal therefore
  comes after the unlock and after the conflict summary line (`:28`), and never before the "not fingerprinted"
  refusal. (Reading the file earlier would make that refusal's "The file was not read" untrue, and would lengthen the
  time between reading and writing the file by the unlock, a key touch or a password.)
- The refusal is a `TswapException` (exit code 1, the same as `File not found`). `CliRunner.PrintError` prints
  `\n❌ Error: ` and the message through `Validation.TerminalSafe`, so the path goes in as given (as `File not found`
  does). The message, one line, `<F>` the format (`JSON` or `XML`), `<path>` the argument, `<prefix>` `ctx.Prefix`;
  the suggested command in backticks, as the repo quotes commands (`ElevatedCommand.For`, `ToCommentCommand.cs:38`):

  ```
  <F> files are not supported by tocomment: '<path>' looks like <F> (<reason>). <F> has no '#' comments, so a '# tswap:' marker would break the file. File unchanged. If a program reads the file as <F>, keep the secret out of it and pass the value with `<prefix> run … {{name}}` (as an argument or an environment variable)<tail>.
  ```

  `<tail>` is, for a JSON refusal **by content**, `; if the file is YAML, give it a name ending in .yaml or .yml` (a
  YAML name exempts JSON-shaped content). It is empty for a refusal by name (the name says JSON; a template or backup
  name such as `config.json.j2` is no YAML file either, and renaming it wouldn't help) and for XML (a YAML name
  doesn't exempt XML-shaped content, so the advice would be wrong). The message names no issue: a marker form for JSON (#171) does not exist yet, so the docs mention it, not
  the message (#496 asked for a pointer to it "until that exists"; recorded in the amendment history).

- `--dry-run` refuses the same way, with the same message and exit code 1 (a dry run of a refused file reports the
  refusal, not a preview). The file is never written in either mode.

`tocomment` takes one file; a folder is `File not found` today (`File.Exists` is false for a directory). There is no
folder run to skip such files in; that stays so (out of scope).

Tests (new `TswapTests/ToCommentCommentlessRefusalTests.cs`, a `FleetMachine` with `InitRecordVault` as in
`ToCommentContinuationCommandTests`; `ingest pw` = `Aaaaaaaaaaaaaaaaaaaa1`, `ingest token` = `Bbbbbbbbbbbbbbbbbbbb2`;
in the table and below, `A` and `B` **stand for those two 21-character values**, never the single letters; clear
`_m.Keys.Challenges` after the ingests). Each row runs with and without `--dry-run` (a `[Theory]` over the mode).
`M(format, path, reason)` is `❌ Error: ` + the message above with those values, `tswap` as the prefix and the
format's tail. "Pinned" for a processed row means: run that row before Task 3's code change, record its exact
stderr through `Lf` (with the machine's path replaced by a placeholder if it differs per run), and assert equality
with that record:

| File (content) | Exit | stderr | File afterwards | Key challenges |
|---|---|---|---|---|
| `one.json` (`{⏎  "pw": "A"⏎}⏎`) | 1 | trimmed, exactly `M("JSON", path, "its name has '.json'")` | byte-identical | none (`Assert.Empty`) |
| `cfg` (same content) | 1 | ends with `M("JSON", path, "its content starts with '{'")`; holds no `line N:` diff and no `✓` | byte-identical | at least one (the unlock ran) |
| `list` (`[⏎  {⏎    "pw": "A"⏎  }⏎]⏎`) | 1 | ends with `M("JSON", path, "its content starts with '['")` | byte-identical | — |
| `crlf.json` (`one.json`'s text with CRLF) | 1 | trimmed, exactly the `.json` message | byte-identical | none |
| `app.config` (`<configuration>⏎  <add key="pw"⏎       value="A"⏎  />⏎</configuration>⏎`) | 1 | trimmed, exactly `M("XML", path, "its name has '.config'")` | byte-identical | none |
| `web` (the same XML) | 1 | ends with `M("XML", path, "its content starts with '<'")` | byte-identical | at least one |
| `values.yaml` (the same XML) | 1 | ends with `M("XML", path, "its content starts with '<'")` (no YAML tail) | byte-identical | at least one |
| `missing.json` (not created) | 1 | holds `File not found:`, not `files are not supported` | (absent) | none |
| `two.yaml` (`{⏎  "pw": "A",⏎  "token": "B"⏎}⏎`) | 0 | pinned (the line 3 diff and the line 2 warning) | without `--dry-run`: exactly `{⏎  "pw": "A",⏎  "token": ""  # tswap: token⏎}⏎`; with it: unchanged | — |
| `app.toml` (`[db]⏎password = "A"⏎`) | 0 | pinned | without `--dry-run`: exactly `[db]⏎password = ""  # tswap: pw⏎` | — |
| `t.j2` (`{{ ansible_managed }}⏎pw: A⏎`) | 0 | pinned | without `--dry-run`: exactly `{{ ansible_managed }}⏎pw: ""  # tswap: pw⏎` | — |

For every row and mode: neither stdout nor stderr contains `A` or `B`. Compare stderr through `Lf` (as
`ToCommentContinuationCommandTests` does). Compare files as bytes (`File.ReadAllBytes`).

Break-it-once: (1) remove the `ByName` call: the `one.json` and `app.config` rows fail (exit 0, file changed). (2)
Remove the `ByContent` call: the `cfg`, `web` and `values.yaml` rows fail. (3) Move the `ByName` call after the
unlock: the `one.json` row's "no key challenges" fails. (4) Change one word of the message (or give the refusal exit
code 2): the `one.json` row fails. (5) Give XML the JSON tail: the `values.yaml` row fails. (6) Make `ByContent`
refuse every `[` start: the `app.toml` row fails; every `{` start: the `t.j2` row fails; ignore the YAML name for `{`:
the `two.yaml` row fails.

## Task 4: docs and release note

- `docs/commands.md`, outside the generated block (`:520-802`): in `:135` replace "Markers are not for JSON." with
  "Markers are not for JSON or XML: `tocomment` refuses such a file (below)."; after the paragraph at `:165-182`, a
  new paragraph: since 0.3.4 `tocomment` refuses a file that looks like JSON or XML, before changing anything and also
  with `--dry-run` (exit 1, the message's first sentence quoted), because neither has `#` comments. By name: a name
  part `.json`, `.jsonc`, `.json5`, `.jsonl`, `.ndjson`, `.json-seq`, or `.xml`, `.xsd`, `.xsl`, `.xslt`, `.dtd`, `.xaml`, the
  project and build files (`.csproj`, `.fsproj`, `.vbproj`, `.vcxproj`, `.props`, `.targets`, `.nuspec`, `.resx`),
  `.plist`, `.svg`, or a name ending in `.config`; unless the name ends in `.yaml` or `.yml`. By content: it starts,
  after white space and `//` or `/* */` comments, with a record separator U+001E (RFC 7464), with `{` (not a
  template tag `{{`, `{%`, `{#`), with `[` (not a
  template tag `[%`, and unless its first line is a TOML or INI table header and the file is not JSON), or with `<`
  and an XML start (`<?xml` or another processing instruction other than `<?php`, `<!--`, `<!DOCTYPE` and the other
  `<!` declarations, `<![CDATA[`, or an element name). HTML counts as XML here, and a PHP, ERB, Handlebars or Jinja
  view or a Vue, Svelte, Astro or JSX component that starts with HTML is refused on purpose: `#` is no comment in
  HTML or in their scripts either, so a marker would break them too. A file named `.yaml` or `.yml` that starts like
  JSON is processed as before (YAML reads the marker as a comment); one that starts like XML is refused (XML is not YAML). A refusal by content comes after
  the vault is unlocked (a key touch, PIN or password may be asked first), because `tocomment` reads the file only
  then; a refusal by name comes before. The known gaps, the known limitation (a marker inside a `//` or `/* */`
  comment of a JSONC or JSON5 file the rule lets through; the file still parses) and the known false refusals (as
  examples) from "The rule". In `:169`, "a comment" becomes "a `#` comment". What to do instead:
  the message's advice; a marker form for JSON is tracked in
  [#171](https://github.com/stevedcc/TokenSwap/issues/171).
- The same section: since 0.3.4 `tocomment` takes exactly one file and `--dry-run` once or more (before or after
  it); any other argument is refused with its usage line.
- In your report, the text of a release-note entry: `tocomment` on a pretty-printed JSON file (`.json`, or JSON
  without the extension) wrote a `# tswap:` marker after the last member of an object, and on an XML file after an
  attribute alone on its line, which left the file invalid (also after `apply`); since 0.3.4 it refuses JSON and XML
  files and changes nothing. Check JSON and XML files `tocomment` converted before for a `# tswap:` marker. Also:
  `tocomment` ignored extra arguments (a second file, or a mistyped `--dry-run`, which then wrote the file); it now
  refuses them.
- `TswapCore/Prompt.cs` and the skill eval's shim (`evals/skill/shims/shim.py`) stay as they are: the refusal message
  is the agent's guide.

## Out of scope

- A marker form for JSON or XML, or reading either structurally (#171).
- `check`, `apply`, `redact` and `run` on JSON or XML files.
- A folder mode for `tocomment`, and an option to override a refusal.
- `redact`, `check` and `apply` also take `args is not [var filePath, ..]` (`RedactCommand.cs:15`, `CheckCommand.cs:17`,
  `ApplyCommand.cs:17`) and ignore extra arguments silently: the same class as Task 2, for a follow-up issue. The skill
  eval's shim (`evals/skill/shims/shim.py:432-446`) keeps accepting shapes the CLI now refuses; its scenarios use only
  `tocomment config.yaml`.
- Other formats without `#` comments (JavaScript and TypeScript configs such as `webpack.config.js`, CSV). Their own
  issue if wanted.

## Amendment history

- Round 0 → 1 (controller rulings, 2026-12-04): XML refused too, by name and by content, with the same mechanism and
  the `.yaml`/`.yml` exemption (the XML reproduction moved from "Out of scope" into the evidence); `tocomment` refuses
  extra and unknown arguments with its usage line, matching `ingest` (new Task 2). The class became
  `CommentlessFiles` returning a format and a reason; the path and reason go into the message as given, since
  `CliRunner.PrintError` already makes it terminal-safe (round 0 said `Validation.Printable`).
- Round 1 → 2 (GLM r1 + MiMo r1): XML-shaped content is refused under a `.yaml`/`.yml` name too (MiMo F1; the YAML
  exemption now covers the `{` and `[` branches only), and the XML message has no YAML advice; the parse in rule (b)
  drops a leading U+FEFF (GLM I-1, probed: `'0xEF' is an invalid start of a value`), and invariant 1 parses without
  it; `//` comments end at U+2028/U+2029 too (MiMo F4); XML starts widened to any `<?name` except `<?php`, any `<!` +
  letter, `<![`, plus `.dtd` by name (MiMo F3, GLM M-7); `OrdinalIgnoreCase` stated for every comparison (GLM M-3);
  exact invariant counts (GLM M-4); Task 2 has its own accept-path tests, with `-x`, `--x`, `--` and a `--x` file (GLM
  M-1, M-2); more rows and break-it-once mutations (MiMo F5, GLM M-5); pinned stderr defined; `A`/`B` defined; the
  suggested command in backticks (GLM M-11); `two.json` evidence shows its braces (GLM M-10); known false refusals
  listed (GLM M-6, M-8; no override); the unlock-before-content-refusal sentence in the docs (GLM M-13); #171 named in
  the docs, not the message, a recorded divergence from #496's wording (MiMo F2, GLM M-14); sibling commands and the
  eval shim under out of scope (GLM M-12); the `JsonDocument` disposed (GLM M-9; the parse's transcoding cost is
  accepted, it runs only for TOML/INI-headed files).
- Round 2 → 3 (GLM r2 + MiMo r2): rule (b) parses the text from `c` on, after everything the skip passed, so neither a
  non-leading U+FEFF nor a `//` comment ended at U+2028/U+2029 reaches System.Text.Json (GLM I-1; its example
  `[1,`⏎… already failed (a) and was refused, but `// c` U+2028 `[1, 2]` and space-U+FEFF `[1, 2]` were not: three
  rows and break-it-once (8) reworded); the skip takes JSON5's whitespace (VT, FF, Zs, U+2028/U+2029) (GLM M-1); the
  false-refusal list corrected (`.pbxproj` and EDN don't take `#`), completed (Markdown with raw HTML, `[a."[b]"]`,
  `<`-rooted YAML scalars) and made the single list the docs copy (GLM M-2, M-3, MiMo D); `[%` (Template Toolkit)
  exempted like `{%` (GLM M-2: it was processed when header-shaped, refused otherwise); the YAML-name rule for `{`/`[`
  stated once (GLM M-3); `?php` is the whole processing-instruction name, as PHP's lexer reads it (GLM M-3, MiMo B);
  the docs say `--dry-run` "once or more" (GLM M-3, MiMo C); the XML background now points at the `<` branch, with
  `<![` and `<!` + letter (MiMo A); gaps added: HTML/XML templates starting with a template tag, supplementary-plane
  element names (GLM M-4, MiMo); GLM M-4's JSON5 header-shaped-array gap rejected: when (a) holds, the first line
  closes the top-level array, so no later line can hold a value of it (row `[1,`⏎… → `[` added as evidence); "tracked
  in #171", not "planned" (GLM M-5); `Mode` cited by its class, `ToCommentBlockScalarCommandTests` (MiMo).
- Round 3 → 4 (MiMo r3): **the round-3 rejection of GLM M-4 is reversed.** It claimed that a first line matching (a)
  closes the top-level array; round 3's pattern (`\[\[?…\]\]?`) also matched `[[1]` and `[1]]`, so the outer array
  stayed open and a later line could hold a value. MiMo's counterexamples, each processed by round 3's rule and given
  a marker: `[[1]`⏎`, {`⏎`    pw: '…'`⏎`  }]` (JSON5), the same in strict JSON nested 78 deep (the parse fails on
  its depth limit), and a JSON5 `//` comment ending at U+2028 after `[[1]`. Round 3's evidence row (`[1,`⏎…) never
  reached the disputed path. Fix: (a) is a balanced header with a small grammar (no brackets, braces, `\` or `/` in
  the key; quotes only as closed strings), so a matching line really closes the root; while checking, three more shapes
  that round 3's pattern also let through were found and are refused now (`["a] ;", {`, `["a\"] ;", {`,
  `[1, /* ] ;`⏎`*/ {`). All as rows, invariant 1 gains a `[[1]`-first-line root (540 texts), break-it-once (18)-(21).
  F2: `<?php` is excepted only when followed by ASCII whitespace or the end, as PHP opens a block (`<?php?>` is XML).
  F3: every character above U+007F is a name start after `<` (XML allows letter numbers, U+200C/U+200D and the
  supplementary planes); the supplementary-plane gap is gone; break-it-once (22). F4: the false-refusal list is
  examples, not complete, and gains Smarty/Mako-style `{include}`, Svelte, Astro and JSX/TSX, and the TOML/INI headers
  that (a) now refuses. Nits: the whitespace list is exact (not `char.IsWhiteSpace`); a U+2028 on line 1 stays in the
  line (harmless, it opens nothing).
- Round 4 → 5 (MiMo r4 + GLM r3, controller rulings): MiMo C1 (a marker inside a `//`/`/* */` comment of a JSONC or
  JSON5 file) is recorded as a known limitation with its reasoning (ruling 1: the file still parses, so not #496's
  corruption; no cheap fail-closed fix, since refusing `//` lines would refuse HCL and teaching `FillsBack` C-style
  comments changes every format); two rows pin it, and the docs say "a `#` comment". MiMo I1 rejected (ruling 2):
  HTML-rooted PHP/ERB/Handlebars/Jinja views and Vue/Svelte/Astro/JSX components are refused on purpose, since `#` is
  no comment in HTML or their scripts; said so in "The rule" and the docs. MiMo I2 (`.editorconfig` `[*.{js,ts}]`)
  kept refused and listed: braces in the key would undo (a)'s proof, and `.editorconfig` holds no secrets. GLM M-3:
  the header key now allows a `/` not starting `//` or `/*`, and `\` outside strings (neither opens anything in JSON
  or JSON5), so Unreal-style `[/Script/…]` (game-server `AdminPassword=` files), `[/path]`, `[a/b]` and
  `[Sessions\root@h]` are processed (probed); KDE `[a][b]`, shell `[[ … ]] &&`, `[db] // note` listed as false
  refusals. GLM M-1: U+001E (RFC 7464) and `.json-seq` refused; concatenated values a known gap. GLM M-2 rejected:
  `{/` can start JSONC/JSON5 (`{/* c */ "pw": "x"}`), so a Go template comment `{/* */}` stays refused (listed). GLM
  M-4: two rows pin "line 1 from `c`". MiMo M1: the YAML tail only on JSON refusals by content. MiMo M2: rows
  `a.config.json` and `--dry-run --dry-run values.yaml`. MiMo M3: the `<!DOCTYPE` root parsed in the round-1 probe.
  GLM nits: `*/` search from `i + 2`; mutation (18) names its other rows; `StartsWith("--", Ordinal)`; "last part" of
  a dot-less name defined. `.mvn/jvm.config` added. Mutations (23)-(25).
