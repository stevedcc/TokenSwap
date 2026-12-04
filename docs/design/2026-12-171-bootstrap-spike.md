# #171 bootstrap spike: parsers, source spans, NativeAOT, detection

Spike record for [#171](https://github.com/stevedcc/TokenSwap/issues/171) ("Bootstrap an existing project: ingest
inline plaintext secrets without anyone reading them"), 2026-12-04. It answers the load-bearing question of #171
("confirm the chosen YAML/JSON parser exposes reliable source spans before committing to it") with evidence, and
proposes the detection layer. It is design input for the brief, not a spec: nothing here is built.

**Recommendation, one line per format:**

- **YAML:** YamlDotNet 18.1.0 (MIT), its low-level `Parser` only, with a small `IScanner` decorator that records each
  scalar **token's** span (the event span includes anchors and tags). Exact UTF-16 offsets for every scalar style,
  0 AOT warnings, about 0.9 MB per binary. VYaml is not usable (no end positions, wrong start positions).
- **JSON:** `System.Text.Json.Utf8JsonReader` (no dependency). Exact UTF-8 byte spans, escapes included; JSONC through
  `JsonReaderOptions`. The marker has to be a whole-string value, `"# tswap: NAME"`, which needs a JSON-aware fill in
  `apply`/`run {{@file}}`.
- **XML:** defer to a later version. The BCL gives start positions only, the usual targets hold the secret inside a
  larger value (connection strings), and there is no marker form; v1 lists XML files as not read.

Helm: values files (`values.yaml`, `-f` overrides) are YAML and in scope; templates are Go templates and out of scope.

## Method

A throwaway console project outside the repository (since deleted), .NET SDK 11.0.100 as `global.json` pins, with
YamlDotNet 18.1.0 and VYaml 1.6.1. It ran each input below through the parser, printed the reported spans, the source
slice and the parsed value, then **rewrote** each convertible value at its span, checked that every character outside
the replaced spans is unchanged, **filled** the markers back with a copy of `apply`'s line rule
(`TswapCore/Apply.cs:10` `MarkerRegex`, `:20` `EmptyValueRegex`, `:216` `EscapeForDoubleQuotes`), and re-parsed the
result to compare every scalar with the original. Every value in it was an inert test string.

NativeAOT: `dotnet publish -c Release -r linux-x64 -p:PublishAot=true -p:TrimmerSingleWarn=false` (TswapCli's own
`TrimmerSingleWarn` setting, `TswapCli/TswapCli.csproj:22`). The published binary ran every probe and its output was
byte-identical to the JIT run's (`cmp`), for YAML, VYaml, JSON and XML.

Offsets below are `[start, end)`. Inputs are shown as the file holds them: `\u00e9` is six characters in the file, not é. `⏎` is a line feed, `␍` a carriage return, `⇥` a tab, and a backslash is a literal
backslash in the file.

## 1. YAML

### Candidates

| | YamlDotNet | VYaml |
|---|---|---|
| Version, date | 18.1.0, 2026-06-26 (17.1.0 2026-04, 18.0.0 2026-05) | 1.6.1, 2026-11-05 |
| Licence | MIT | MIT |
| Maintenance | active (last push 2026-12-01), 2.9k stars, about 650 M downloads | active (last push 2026-11-05), 0.5k stars, about 0.6 M downloads |
| Dependencies | none (`lib/net10.0` is what `net11.0` takes) | `VYaml.Annotations` |
| Low-level API | `Parser` (events), `Scanner` (tokens), public `IScanner` | `YamlParser` ref struct over UTF-8 bytes |
| Position data | `Start` and `End` `Mark` (line, column, index) on every event and token; `Scalar.Style`, `Scalar.IsKey` | one `CurrentMark` (position, line, column); no end, no style, no key flag |
| AOT (parser only) | 0 warnings | 0 warnings |

YamlDotNet's static (source-generated) serialiser is beside the point: extract needs events and spans, never object
binding. Its reflection serialiser must never be used: a probe that called `DeserializerBuilder().Build().Deserialize`
gave **35 trim/AOT warnings** (IL2026, IL2055, IL2057, IL2060, IL2067, among them `TypeDescriptor.GetConverter`,
`MakeGenericType`, `Type.GetType(string)`) and failed at run time. With `TrimmerSingleWarn` false, any such use shows
up in TswapCli's publish output.

**VYaml is rejected on evidence.** Its mark is the reader's position after look-ahead, not the scalar's: for
`pw: s3cr3t-plain  # note⏎` the value's mark is byte 25 (line 2, column 0, the end of the file), and for
`pw: first⏎  second line⏎next: x⏎` the multi-line value and the next key `next` report the same mark (byte 29). It also
returns a literal block read over CRLF as `x␍⏎y␍⏎`, where YAML folds line breaks inside scalars to `⏎` (YamlDotNet:
`x⏎y⏎`).

### What YamlDotNet reports

Event span = the `Scalar` event's `Start..End`; token span = the `Tokens.Scalar` that the decorator recorded (matched
on its `End`, which always equals the event's). Where only one span is given, the two are equal.

| Input | Span(s) | Source slice | Parsed value |
|---|---|---|---|
| `pw: s3cr3t-plain  # note⏎` | [4,16) | `s3cr3t-plain` | `s3cr3t-plain` |
| `pw: a#b c # d⏎` | [4,9) | `a#b c` | `a#b c` |
| `pw: 'it''s s3cr3t'⏎` | [4,18) | `'it''s s3cr3t'` | `it's s3cr3t` |
| `pw: "a\"b\\c\u00e9\n"⏎` | [4,21) | `"a\"b\\c\u00e9\n"` | `a"b\cé⏎` |
| `pw: "a⏎  b"⏎n: x⏎` (quoted, 2 lines) | [4,11) | `"a⏎  b"` | `a b` |
| `pw: first⏎  second line⏎next: x⏎` (plain, 2 lines) | [4,23) | `first⏎  second line` | `first second line` |
| `key: \|⏎  line1⏎  line2⏎next: x⏎` | [5,23) | `\|⏎  line1⏎  line2⏎` | `line1⏎line2⏎` |
| `key: \|-⏎  l1⏎⏎next: x⏎` | [5,14) | `\|-⏎  l1⏎⏎` | `l1` |
| `key: \|+⏎  l1⏎⏎⏎next: x⏎` | [5,15) | `\|+⏎  l1⏎⏎⏎` | `l1⏎⏎⏎` |
| `key: >+2⏎    folded a⏎  b⏎⏎next: x⏎` | [5,27) | `>+2⏎    folded a⏎  b⏎⏎` | `  folded a⏎b⏎⏎` |
| `k: \|2 # c⏎   x⏎n: y⏎` | [3,15) | `\|2 # c⏎   x⏎` (header comment inside) | ` x⏎` |
| PEM key under `tls.key: \|` (3 lines) | [12,113) | header and the three indented lines | the three lines, `⏎` after each |
| `"a#b": \|⏎  v⏎` (#470 shape 1) | [7,13) | `\|⏎  v⏎` | `v⏎` |
| `- &a !t >-⏎  w⏎` (second entry) | event [10,23), token [16,23) | event `&a !t >-⏎  w⏎`, token `>-⏎  w⏎` | `w` |
| `base: &x s3cr3t⏎` | event [6,15), token [9,15) | event `&x s3cr3t`, token `s3cr3t` | `s3cr3t` |
| `tagged: !!str 12345⏎` | event [33,44), token [39,44) | event `!!str 12345`, token `12345` | `12345`, tag `tag:yaml.org,2002:str` |
| `copy: *x⏎` | `AnchorAlias` event [22,24) | `*x` | (no scalar: the anchor's) |
| `db: {user: u, pw: s3cr3t}⏎` | [18,24) | `s3cr3t` | `s3cr3t` |
| `keys: [a1, "b2"]⏎` | [11,15) | `"b2"` | `b2` |
| `a: one⏎---⏎b: two⏎...⏎---⏎c: three⏎` | `c`: [29,34) | `three` | `three` (offsets are file-wide) |
| `pw: s3cr3t␍⏎lit: \|␍⏎  x␍⏎  y␍⏎end: z␍⏎` | `pw` [4,10), `lit` [17,30) | `s3cr3t`; `\|␍⏎  x␍⏎  y␍⏎` | `s3cr3t`; `x⏎y⏎` |
| U+FEFF then `pw: s3cr3t⏎` | [5,11) | `s3cr3t` | `s3cr3t`, but the **key** is U+FEFF `pw` |
| `pw:⇥s3cr3t⇥# c⏎` | [4,10) | `s3cr3t` | `s3cr3t` |
| `pw: é😀x⏎` | [4,8) | `é😀x` | `é😀x` (😀 counts 2: UTF-16 code units) |
| `a:⏎` | zero-length event [2,2), no token | (empty) | `` |
| `pw: one⏎pw: two⏎` | [4,7) and [12,15) | `one`, `two` | both, **no error** |

What this shows:

- **Offsets are exact and in UTF-16 code units**, file-wide across documents, so they index the decoded `string`
  directly. Line breaks, tabs, escapes, `''` and comments after values never shift them.
- **Use the token span, not the event span.** The event starts at the node's properties (`&x`, `!!str`, `&a !t`);
  replacing it would drop an anchor that an alias still names. The scanner decorator is about ten lines
  (`IScanner` is public: `Parser(IScanner)`).
- **Block scalars**: the span runs from the indicator through the header comment and every trailing line break and
  blank line (the chomping region). Indicators (`|2`, `>+2`, `|-`), properties and comments are all read by the
  parser, which is exactly what #470 asks `tocomment`'s regex reader to learn.
- **A BOM** passed in a `string` becomes part of the first key. Strip it before parsing and add one to every offset (or
  keep the bytes aside and write them back).
- **Duplicate keys** parse without error. Extract has to detect them itself (the probe's round trip showed why: both
  markers got the same name and one value).
- **Robustness**: the parser does not expand aliases (a 9 x 9 alias bomb is 118 events, 0 ms), and 100,000 `key: value`
  lines (2 MB) parse in 181 ms in the AOT binary. But 100,000 nested `[` took **52 s** unbounded (JIT, Release). Counting
  `ParsingEvent.NestingIncrease` and stopping past depth 64 stops the nested-`[` input (both sizes) after 65 events in under 10 ms in
  the AOT binary. Extract needs that depth cap, and a file-size cap like `ingest`'s.

### Is the slice enough for a surgical rewrite?

Yes, for each value that `apply` can fill back. The probe replaced the token span with `""  # tswap: NAME` (block
scalars: from the indicator to the end of the last non-blank content line, so the trailing blank lines and the line
break stay; a header comment is carried after the marker, `""  # tswap: k  # c`). In all 26 rewrites the text outside
the replaced spans was **byte-identical** (CRLF, BOM, tabs and comments included). After the simulated fill and a
re-parse, 25 gave exactly the original scalars; the 26th was the duplicate-key file, which must be refused. Converted
that way: plain, single- and double-quoted (escapes, `''`, control characters, bidi, NFD, `{{other}}&x`, a value
holding `# tswap: other`), quoted and plain scalars over several lines, literal and folded blocks with every header
form (`|`, `|-`, `|+`, `>+2`, `|2 # c`, `"a#b": |`), the PEM block, values inside a mapping under a sequence entry
(`- pw: x`), multi-document files and merge keys (`<<: *b`: the value inside the anchored mapping converts, the
alias is left alone).

Refused, each with the reason and location reported and the value left in place (14 in the probe):

| Shape | Why | Later? |
|---|---|---|
| inside a flow collection, `{pw: x}`, `[x]` (5) | the marker's `#` would comment out the rest of the line (`}` included) | no |
| a sequence entry, `- x`, `- \|` (3) | `apply`'s `EmptyValueRegex` needs `key:` or `KEY=` before `""` | if `apply` learns `- ""` |
| an anchor or tag before the value, `&x x`, `!!str 1` (2) | the same: `&x ""` is not `apply`'s form | if `apply` learns properties |
| the value not on its key's line: `pw:⏎  x`, `? k⏎: x`, `--- \|` (3) | `apply` fills on the key's line only | no |
| marker-shaped text before the value (a key holding `# tswap:`) (1) | as T50b rule (m) | no |
| an alias `*x` | not a value; its anchor's scalar is the one converted | no |
| duplicate keys in one mapping | which value the consumer uses is undefined | no |
| empty or null (`a:`, `""`, `~`, `null`) | nothing to ingest | no |

Two sharp edges the probe found beyond spans:

- **Types change.** `apply` always writes the value double-quoted (`Apply.cs` `EscapeForDoubleQuotes`), so a plain
  `pin: 1234` or `enabled: true` would come back a string. Extract converts only values that are strings already
  (quoted, or plain resolving to `str` in YAML 1.2's core schema) and reports the others.
- **Line endings.** The rewrite keeps CRLF; `apply`'s output turns every CRLF into LF (`Apply.cs`
  `content.Replace("\r\n", "\n")`), which is today's behaviour for every marker file.

### Where YamlDotNet sits in tswap

- One `PackageReference` in TswapCore with an exact version (`[18.1.0]`, as the other four packages), and the
  regenerated `packages.lock.json` files (AGENTS.md "Lock files").
- Size: on a JSON-and-Regex baseline published with `OptimizationPreference=Size` (TswapCli's setting), the binary
  grew from 1,729,160 to 2,664,400 bytes (+0.94 MB) with the parser in use. tswap's own binary will grow by about
  that much on each RID.
- The same parser can later replace `tocomment`'s regex block reader (`ToCommentProcessor.cs:142` `LiteralBlockKey`,
  `:245` `BlockStart`), which would close #470 properly.

## 2. JSON

`Utf8JsonReader.TokenStartIndex` is the byte offset of a string token's opening quote and `BytesConsumed`, read right
after it, the offset after its closing quote; `ValueIsEscaped` says whether the raw bytes differ from the value. The
offsets are UTF-8 bytes, so the rewrite works on the file's bytes.

| Input | Byte span | Raw slice | Value |
|---|---|---|---|
| `{"pw": "s3cr3t", "n": 1}` | [7,15) | `"s3cr3t"` | `s3cr3t` |
| `{"pw": "a\"b\\c\u00e9\n\/\ud83d\ude00"}` | [7,38), escaped | the whole quoted token | `a"b\cé⏎/😀` |
| `{"pw": "é😀x"}` | [7,16) (é 2 bytes, 😀 4) | `"é😀x"` | `é😀x` |
| `{"db": {"auth": {"password": "P-1"}}, "keys": ["k0", {"token": "t1"}]}` | [29,34), [47,51), [63,67) | `"P-1"`, `"k0"`, `"t1"` | as written |
| CRLF, pretty-printed | [11,19) | `"s3cr3t"` | `s3cr3t` |
| UTF-8 BOM then `{"pw": "s3cr3t"}` | reader throws (`'0xEF' is an invalid start of a value`); after skipping 3 bytes: [10,18) | `"s3cr3t"` | `s3cr3t` |
| `{"pw": "abc # tswap: other"}` | [7,27) | the quoted token | `abc # tswap: other` |
| JSONC: `// the db`, `/* inline */`, trailing commas | [22,30) with `CommentHandling = Skip`, `AllowTrailingCommas = true` | `"s3cr3t"` | `s3cr3t` |
| `{"pw": "one", "pw": "two"}` | [7,12) and [20,25), **no error** | | refuse: duplicate key |

Every rewrite left the bytes outside the spans identical (comments, trailing commas, CRLF and the BOM included) and
the file still valid JSON (or JSONC); a fill and re-parse gave the original values.

**tocomment and JSON today.** The docs say "Markers are not for JSON" (`docs/commands.md:135`). By its whole-value rules
(`ToCommentProcessor.FillsBack`, `ToCommentProcessor.cs:54`), a member followed by `,` or `}` is left in place with a
warning, but a **last member on its own line** (`  "pw": "s3cr3t"`, then a line break) qualifies and becomes
`  "pw": ""  # tswap: pw`, which is neither JSON nor JSONC. (Found by reading and by a copy of rule (b), not by running
tswap.) `apply` doesn't fill `"pw": "",  # tswap: x` either: `EmptyValueRegex` allows only white space between `""` and
the marker.

**Proposed JSON marker: the whole string is the marker**, `"password": "# tswap: db-password"`.

- It stays valid JSON and JSONC, so the file still loads (as a placeholder) and tools that validate it keep working.
- `check`'s marker search already finds it (`MarkerRegex` is line-based and quote-blind), so `check` needs only to
  learn that this form is filled as a whole string.
- `apply` and `run {{@file}}` need a JSON-aware fill: read with `Utf8JsonReader`, replace each string token whose
  value is exactly `# tswap: NAME[:suffix]` with the value JSON-encoded. The probe did that with `JsonEncodedText`
  and `JavaScriptEncoder.UnsafeRelaxedJsonEscaping`, which keeps é as is but writes 😀 as `\uD83D\uDE00`; equal as
  JSON. The default encoder escapes all non-ASCII.
- Only string values are converted; a number or boolean secret is reported, not turned into a string.
- Rejected: `""  /* tswap: NAME */` makes a strict JSON file JSONC; a `# tswap:` comment is not JSON at all.

## 3. XML

**Confirmed: start positions only.** `XmlReader` with `IXmlLineInfo` gives the line and 1-based position (UTF-16 code
units; line breaks normalised, so CRLF counts as one) of an attribute's **name**, a text node's first character and a
CDATA section's content. There is no end. `XDocument.Parse(..., LoadOptions.SetLineInfo)` gives the same start
positions on `XAttribute` and `XElement`, again with no end.

**A span can be derived, but it is our own code.** From a line-start table, the attribute's value runs from the quote
after `=` (`XmlReader.QuoteChar`) to the next same quote (XML forbids the delimiter raw inside a value); text runs to
the next `<`, CDATA to `]]>`. The probe got exact raw slices that way for all six inputs, with raw and value differing
as XML says they should:

| Input | Raw slice | Value |
|---|---|---|
| `<add name="Db" connectionString="Server=x;User Id=app;Password=P@ss;" />` (third line of an `app.config`; offsets are file-wide) | `Server=x;User Id=app;Password=P@ss;` [75,110) | the same |
| `<a k='x &amp; y &#x1F600; &quot;z' />` | `x &amp; y &#x1F600; &quot;z` | `x & y 😀 "z` |
| Maven `<password>s3cr3t&lt;1</password>` | `s3cr3t&lt;1` | `s3cr3t<1` |
| `<password><![CDATA[p<w]]></password>` | `p<w` | `p<w` |
| BOM, CRLF, tab, `v="é😀"` | `é😀` [13,16) after the BOM | `é😀` |
| `<a k="one⏎  two"/>` | `one⏎  two` | `one   two` (attribute normalisation) |

**Which XML matters, and why it doesn't fit v1:**

- .NET `app.config`/`web.config` `<connectionStrings>`: the secret is **part of** an attribute value
  (`Password=P@ss;`). Converting the whole value works only if the whole connection string becomes the secret, and
  XML has no comment that can sit inside an attribute, so the marker would have to be a sentinel value plus an
  XML-aware fill (escaping `&`, `<` and the quote).
- Maven `settings.xml` `<server><password>`: whole element text, the easy case, but Maven users usually encrypt it
  already (`settings-security.xml`).
- Spring: secrets live mostly in `application.yml` (covered by YAML) or `application.properties` (line-based, like
  `.env`); XML bean configuration with literal passwords is rare today.
- Modern .NET configuration is `appsettings.json` (JSON, covered).

**Recommendation: defer XML.** v1 reports each XML file it was given as not read ("XML is not supported yet; check it
by hand"), never as clean. A v2 would use the span-tracking above with `DtdProcessing.Prohibit` and no resolver, and
needs owner decisions on the marker form and on secrets inside a value.

## 4. Helm

- **In scope:** a chart's `values.yaml` and every override file passed with `-f` (`values-prod.yaml`,
  `secrets.yaml`): plain YAML, handled as in section 1. The result is used as tswap already supports:
  `tswap run helm upgrade --install app ./chart -f {{@values-prod.yaml}}`.
- **Out of scope:** `templates/*.yaml` and `_helpers.tpl` are Go templates; `{{ … }}` actions make them invalid or
  misleading YAML until rendered. Extract lists such files as not read. A literal secret inside a template is a bug
  to move into values by hand (`redact` masks it in the meantime).
- **Not secrets:** references a chart uses instead of a value: `existingSecret`, `secretName`, `secretKeyRef`,
  `passwordFile`, `${VAR}` and `{{ … }}` placeholders (detection rule X below).
- **Kubernetes `Secret` manifests** (also outside Helm): `stringData` values convert like any other; `data` values are
  base64 of the secret, and `check` already warns about a marker there (`data-not-base64`). Extract reports them and
  points to `stringData`.

## 5. Detection

### What tswap has today

| What | Where | Notes |
|---|---|---|
| Credential keyword heuristic (`redact`'s unknown-secret mask, T45/#389, T50a/#391) | `TswapCore/Redact.cs:23` (`CredentialHeuristic`), used by `MaskUnknownSecrets` at `:142`, called from `TswapCli/Commands/RedactCommand.cs:33` | keywords `password passwd token secret key apikey api_key pass`, matched as **substrings** (so `monkey: …` and `keyboard: …` match), then `:` or `=`, a value of 12+ characters; misses `credential`, `auth`, `dsn`, connection strings |
| Base64 shape | `TswapCore/ToCommentProcessor.cs:300` (`IsLikelyBase64`: 16+ characters, 95% base64 alphabet) | used only for continuation lines |
| Username by name | `ToCommentProcessor.cs:116` (`IsUsernameName`: `user`, `login`, `account`, `email`) | decided from the secret's name, never the value (T50b decision 6) |
| Short values | `TswapCore/Validation.cs:168` (`ShortValueLength = 8`), `TswapCli/ValueWarnings.cs:21` (`WarnIfShort`) | warning on store; boundary-only matching |
| TOTP seeds | `TswapCore/Totp/ValueKinds.cs:46` (`Classify`) | `otpauth:` values |
| Already-stored values | `TswapCore/Fingerprints/FingerprintIndex.cs:83` (`Scan`), through `SecretMatcher` | keyed fingerprints from metadata, no decryption (#220, closed) |
| Name rules | `TswapCore/Validation.cs:124`, `:135` (`ValidateName`: `[a-zA-Z0-9_-]`, 64 characters) | for derived names |
| Entropy | none | #9 is open |

### Proposed rules for v1 (design only)

Each value scalar the parser yields is decided once, from its **key path**, its **value** and its **position**.
Nothing about a value is ever printed; reports carry the file, line, key path, rule and reason.

1. **Key-name rule (K).** The last key of the path, split into words on `_`, `-`, `.` and camelCase and lowercased,
   holds one of the built-in words or pairs: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `secret`, `token`,
   `apikey`, `credential(s)`, `dsn`, `auth` (alone), or the pairs `api key`, `access key`, `secret key`,
   `private key`, `client secret`, `connection string`. Words, not substrings: `monkey` and `keyboard` no longer match,
   and `secretName` doesn't either (rule X).
2. **Value-shape rule (V)**, whatever the key: a PEM private key (`-----BEGIN … PRIVATE KEY-----`), a JWT (three
   base64url parts, the first starting `eyJ`), a known vendor prefix (`ghp_`, `gho_`, `github_pat_`, `glpat-`,
   `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AKIA` plus 16 upper-case letters and digits, `AIza`), a URL with a password in
   its user info (`scheme://user:pass@host`), and a connection string holding `Password=` or `Pwd=`. The whole value
   becomes the secret (a DSN or connection string included; owner question 5).
3. **Exclusions (X)** beat K and V: empty and null values; non-string values (type change, section 1); references,
   not secrets (`existingSecret`, `secretName`, `secretRef`, `secretKeyRef`, `*File`/`*Path` keys holding a path,
   `${…}`, `{{ … }}`, `vault:`/`ref+` style references); a value that already is a marker.
4. **Convert** (agent mode, no sudo) = (K or V), not X, in a convertible position, and at least `ShortValueLength`
   characters. A value whose fingerprint matches a stored secret reuses that name (`FingerprintIndex.Scan`, no
   decryption); the same value twice in one run becomes one entry.
5. **Report, never convert** (listed by location): K or V in a refused position (flow, sequence, next line, anchor or
   tag, duplicate key); K with a value shorter than `ShortValueLength`; K or V on a non-string value; and **suspicious
   values with no rule**: an entropy score above a threshold (proposal: Shannon entropy at least 3.5 bits per
   character over at least 20 characters, or a base64 or hex run of 32 or more), the spike's own proposal (#9 names Shannon entropy without numbers). Also
   every file or region not read (XML, templates, a document the parser refused, past the depth cap).
6. **The summary never says clean** while anything was reported (as T60 does for `tocomment`): converted N, reported
   M by reason, files not read K, and the git-history warning pointing at `burn`.

**Operator-extensible lists** (the owner's preference from T68b, `docs/briefs/t68b-broker-subcommand-allowlist.md`,
"Operator shapes"): the built-in lists stay small, and the operator adds to them in tswap's own configuration, changed
only through sudo commands (`sudo tswap extract rule add key-word <word>`, `… add prefix <text>`, `… add exclude-key
<word>`, `… remove …`), validated on load and failing closed like `broker.json` (a malformed entry refuses the run and
names the entry). The grammar is literal words and prefixes, not regular expressions. Two directions differ in risk:

- **Widening** (more key words, more prefixes) can only cause false positives, which are recoverable. A
  repository-local file could be allowed to widen (#15 proposed `.tswap/rules.json`), since an agent writing it can
  only make extract convert more.
- **Narrowing** (exclusions, ignored paths) creates false negatives, the costly direction #171 names. It lives only in
  the sudo-changed configuration, never in a file an agent can write in the repository.

## Open questions for the owner

1. **JSON marker form:** `"key": "# tswap: NAME"` as a whole-string sentinel, with a JSON-aware fill in `apply`,
   `run {{@file}}` and `check`. How does the fill choose JSON mode: by extension (`.json`, `.jsonc`), by content, or
   by a flag?
2. **Sequence entries and anchored or tagged values:** extend `apply`'s line form (`- ""  # tswap: x`,
   `&a ""  # tswap: x`) in v1, or refuse and report them?
3. **Where operator rules live:** a new file in the config folder, or a section of `config.json`; and is a vault-user
   file changed only through sudo commands (the `broker.json` model) the trust level wanted? Should a repository-local,
   widen-only rules file exist at all?
4. **Non-string secrets** (`pin: 1234`): report only (proposed), or convert and accept that `apply` writes a string?
5. **Secrets inside a larger value** (connection strings, DSNs, URLs with a password): the whole value as one secret
   in v1 (proposed), or a marker inside a value later?
6. **XML deferred** to a later version: agreed?
7. **Binary size:** YamlDotNet adds about 0.9 MB to each NativeAOT binary. Acceptable?
8. **tocomment on JSON:** a last member on its own line becomes `"pw": ""  # tswap: pw`, which isn't JSON. Should
   `tocomment` refuse JSON files until the JSON marker exists (a separate issue)?
9. **Reuse in tocomment:** switch `tocomment`'s YAML block reading to the same parser (closing #470) in the same
   release, or keep extract separate first?

## Amendment history

- 2026-12-04, review round 1 (GLM, MiMo): the escape rows now show the `\u` escapes the files held (the slices had been
  printed decoded, so the offsets didn't add up); the JSON nesting row shows its input; the XML row says its offsets
  are file-wide; the depth-cap sentence names the input it stopped; the entropy thresholds are the spike's proposal,
  not #9's. The design document supersedes this record wherever they differ.
