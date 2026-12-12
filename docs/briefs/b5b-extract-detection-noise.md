# Brief B5b: extract's first report on real configs is low-noise and trustworthy (#557, #171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4: the gate before `v0.4.0-rc.2` (#552). Base **`origin/main` at cbcc4e2**; branch `brief/b5b`. Every
citation is at cbcc4e2.

**Owner's goals (2026-12-12, on #557):**
- People take their existing config files and import their secrets into tswap with `extract`, and it has to work well.
- Key-word detection that is too broad, with known false positives, must be brought under control.
- **Trying extract must never burn a secret.** A dry run or a real run on someone's real files never prints a value, so
  nobody has to rotate a secret because they tried the tool.
- A setting-shaped value is **suggested, not stored** (owner decision on GLM r1 C1).
- Selecting suggestions to convert (IDs, `--convert`, a prompt) is **brief B5d**, which builds on this brief's item 1
  after B5b, B5a and B5c have merged (owner decision 2026-12-12, the split).

**Merge order: B5b → B5a → B5c → B5d.** B5b merges first. The others merge `origin/main` into their branches after
each lands (never rebase) and verify again. Their lines, for reference:
- **B5a** (naming): `ExtractNaming.cs`, `KeyPathText.cs`, `OutputRedaction.cs`; in `ExtractScan.cs`, `:221-227`, `:547`,
  `:564-579`, `:273-274` and `:279`.
- **B5c** (compose list form, embedded YAML):
  - `ScannedModel.cs`, `ExtractPlan.cs`, `ExtractFields.cs:98-101`, the marker fill, and the new `EnvEntries.cs` and
    `EmbeddedConfig.cs`;
  - in `ExtractScan.cs`, `:465-472`, `:485-493`, `:525`, new lines after `:325`, and `Advice` `:628-652`;
  - in `ExtractCommand.cs`, a new arm before `:618`, and `:694`;
  - in `ExtractReportTemplates.cs`, a constant after `:37`, one line in `Real`, and one line after `:250`;
  - in `SettingShapes.cs`, one condition on the `:210` arm of the note at `:207-211` (B5c Task 7, after B5b lands).
  - in `ExtractScan.cs`, one new line directly after B5b's `DemoteSettings` call: `EnvEntries.CheckNames(judged, vault);`
    (B5c D3, after B5b lands). Keep `DemoteSettings` a single call on its own line so that line can follow it.

## File ownership

You may edit only the files and lines below:
- `TswapCore/Extract/Detection.cs`, `CapabilityUrls.cs`, `ValueShapes.cs`, `Exclusions.cs`, `KeyWords.cs`,
  `ElsewhereScan.cs` and `SettingShapes.cs`, all of each (B5c later changes one line of `SettingShapes.cs`, after
  B5b has merged).
- `TswapCore/Extract/AttachFields.cs`, only the `FieldSkippedSecret` branch `:100-104` (item 1's internal error).
  Nobody else edits this file.
- In `TswapCore/Extract/ExtractScan.cs`, these lines only (B5a and B5c own the rest):
  - the `ExtractSuggestion` record `:134-138`: one new member, `TargetName`;
  - one new line after `:219` (`RuleF(judged, vault);`), calling the new private method `DemoteSettings`;
  - the new private method `DemoteSettings`, placed after `RuleF` (after `:536`);
  - the comment loop `:495-501` (item 8). B5c's `:494` is unchanged, between B5c's `:485-493` and this.
- In `TswapCli/Commands/ExtractCommand.cs`, these lines only:
  - the per-file item list `:496` (leave out `Setting` items);
  - the settings block `:523-530`;
  - new lines between `:691` and `:692` in the JSON items loop (a `Setting` item's `would-attach` items, then
    `continue`). B5c's `:694` is untouched;
  - the settings JSON `:711-713`.
- In `TswapCli/ExtractReportTemplates.cs`, these lines only:
  - `SettingsHeading` and `SettingLine` `:66-68`, plus two new constants `NoTargetNote` and `NoTargetLine` beside
    them;
  - `Shapes` `:217` (`"kubernetes-type"`);
  - the `BuildLines` list `:236-238`: add `NoTargetLine` after `RuleLine` on `:238`.
- `TswapCli/CliJson.cs`: `ExtractSettingJson` `:91-92` (`Name` nullable, always written).
- Tests:
  - new test files under `TswapTests/Extract/`;
  - in existing test files, only the assertions and plants that "Existing assertions that change" (item 1) lists;
  - `TswapTests/EndToEndTests.cs`, only the assertions of the tests that use `AttachChart` (`:2997`).
- Docs: the "Detection" section of `docs/design/2026-12-171-bootstrap-design.md` (`:453-689`), its settings section
  (`:690` on) and its amendment history; the extract sections of `docs/commands.md` (`:952` and `:1253` on).

Anything else is a stop-and-report. Don't reach into another brief's lines.

Read AGENTS.md and CLAUDE.md first, then:
- `docs/design/2026-12-171-bootstrap-design.md:453-690` (Detection: K, V, X, rule C and its fallback `:556-612`, the
  precedence table `:633-660`), and `:690` on (settings beside a secret, suggest-only);
- `TswapCore/Extract/Detection.cs`:
  - `ItemAction` `:30`, `Judgement` `:57-66`;
  - `Judge` `:93-115` (F is added at `:98-99`, after `HitsOf`), `HitsOf` `:118-137`;
  - `CellOf` `:150-165`, `Outcome` `:168-191`, `JudgeKey` `:210-222`, `JudgeComment` `:228-268`;
- `TswapCore/Extract/CapabilityUrls.cs`: `CapabilityStems` `:26-27`, `Judge` `:47-59`, `IsStringScalar` `:91-98`,
  `HasCapabilityWord` `:101-102`;
- `TswapCore/Extract/KeyWords.cs` (all of it); `TswapCore/Extract/Exclusions.cs` (all of it);
- `TswapCore/Extract/ValueShapes.cs`: `Copies` `:89-93`, `BuiltInKind` `:168-182`, `Hits` `:185`, `Matches`, `Pem`
  `:227-249`, `Entropy` `:332-353`; `TswapCore/Extract/PlainScalarTypes.cs:14` (`IsLeadingZeroInteger`);
- `TswapCore/Extract/SettingShapes.cs`:
  - `SettingWords` `:20-25`, `NumberWords` `:27-28`, `Identifiers` `:32-37`, `PinWords` `:39`;
  - `Shape` `:54-68`, `IsUrl` `:72-99`, `WordShaped` `:135-137`;
  - `Run` `:186-218`, `CandidateOf` `:220-228`, `NeverSuggest` `:231-260`, `ContainsAny`, `Targets` `:288`,
    `AttachTargets` `:348`;
  - `LocationVerdict` `:382-392`, `ScalarAt` `:398-400`, `Verdicts` `:435-462`;
- `TswapCore/Extract/ExtractScan.cs`: `Run` `:176-375` (RuleF `:219`, `Collect` `:223-224`, the redaction `:227`,
  verdicts `:289-290`, attach `:292-293`, the attach settle from `:300`, settings `:363-364`), `AttachTentatively` `:416-445`,
  `JudgeFile` `:477-503`, `RuleF` `:509-536`, `Collect` `:547-592`;
- `TswapCore/Extract/ElsewhereScan.cs:136-150` (an `elsewhere` item replaces a suspicious one);
- `TswapCore/Extract/AttachFields.cs:85-110` and `Revert` `:177-185`; `TswapCore/Fields/FieldSecretCheck.cs` (`Refusal`
  `:34`, `LooksRandom` `:70`);
- `TswapCli/Commands/ExtractCommand.cs:490-531` (the text report), `:633-643` (`Counts`), `:675-715` (`Json`);
  `TswapCli/ExtractReportTemplates.cs:60-72`, `:210-240`;
- tests: `TswapTests/Extract/DetectionTests.cs` (`JudgeYaml`, `Describe`, `ReadYaml`, `Ghp` `:15`),
  `CapabilityUrlTests.cs`, `SettingShapesTests.cs`, `AttachRunTests.cs` (`NoValue` `:58`), `ExtractCommandTests.cs`
  (`ScanFixture`), `ExtractInvariantTests.cs` (`:257`, `FixedValues` `:395-408`, `Properties` `:410-420`, `RuleNotes`
  `:486-487`, the floors `:648`);
- #557, body and every comment (`gh issue view 557 --comments`). The owner's decisions are in the comments.

**How to work.**
- Item 0 first. Then one commit per item, test first: write the test, run it and quote the failure, then write the code.
  A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the
  evidence.
- Do a break-it-once check per key test: name in the commit message the exact edit you made and the test that failed.
- Run `./runtests.sh --unit` after each item, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never
  sleep.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit explicit paths. No push, merge or
  rebase.
- `TswapTests/Docs/SpellingTests.cs` scans `.cs` and `.yaml` files: write UK spellings in every fixture and comment.
- Stop and report when the brief can't be built as written.

**Existing tests.**
- Only items 1 and 2 change outcomes that existing tests pin. "Existing assertions that change", under item 1, lists
  every one by file and line.
- In each commit message, list every assertion you changed: file:line, old → new, and which rule of this brief moved it.
- A changed assertion that isn't on that list is a stop-and-report.

## No value is ever printed (applies to every item)

- No new text contains a scanned value or any part of one: report line, note, `--json` field, error or exception
  message.
- No length is printed anywhere (it leaks a secret's length).
- Items, suggestions and notes name only file, line, column, key path, document, duplicate, action, reason, shape, and
  secret or target name, as today.
- Tests use fixtures whose values are unique marker strings (e.g. `B5B-MARK-<n>-` padded to the shape the case needs).
  Every command-level test asserts `Assert.True(!text.Contains(marker), "<row>")` over stdout, stderr and the `--json`
  output (`AttachRunTests.NoValue` `:58` is the pattern).
- Never `Assert.Equal` over output text: its failure message prints the actual text.
- **Direction.** A value moves from stored to not stored only in the exact shapes this brief lists. Where it says
  "suspicious", it means suspicious, even though that is noisier: suspicious is the fail-closed outcome for a value that
  may be real.

## What is wrong (evidence)

**The owner's rc.1 testing** (#557 comments): synthetic Helm, Kubernetes, compose and JSON files, and a public-chart
scan (`extract --dry-run --json` over 182 `values.yaml` from bitnami, grafana, prometheus-community and argo-helm).
- 1,074 items in files that hold no real secrets: 71 converted, 788 suspicious, 191 `elsewhere`, 24 other left in place.
- Every Bitnami file exits 2 or 3.

**Reproduced on cbcc4e2** (the rc.1 build) with `tswap extract --dry-run --json` on a synthetic file (values fake):

| Value | Outcome today | Finding |
|---|---|---|
| `auth.adminPasswordKey: postgres-password` | converted | 10 |
| `tls.privateKeySecret: my-secret`, `tls.secret: ca-certs-secret`, `tls.secretType: kubernetes.io/tls` | converted | 10 |
| `ingress.annotations."nginx.ingress.kubernetes.io/auth-url": "https://auth.example.com/oauth2/auth"` | converted | 4 |
| `gcp.token_uri: "https://oauth2.googleapis.com/token"` | converted, then suggested as a setting | 9 |
| `cass.numTokens: 256` | converted | 11 |
| `mq.auth: "none"`, `mq.auth_method: plain`, `mq.sslClientAuth: "required"` | converted | 11 |
| `mq.cookieSecret: "XXXXXXXXXXXXXXXX"`, `mq.apiToken: "YourPingdomApiToken"`, `mq.password: "<REQUIRED>"`, `mq.pass: changeme` | converted | 11 |
| `notifications.logFormat: text`, `sharding.mode: replicaset`, `securityContext.capabilities.drop: ["ALL"]` | suspicious | 12 |
| `metadata.labels."argocd.argoproj.io/secret-type": repository` | converted; in a flow mapping, left in place with exit 3 | 7 |
| `users[0].user.client-key-data: <base64 PEM private key>` | suspicious only by luck; silent when the base64 holds `/` | 6 |
| `## -----BEGIN RSA PRIVATE KEY-----` (header only) | suspicious comment | 13 |

**Causes, confirmed in code:**
- **12, the C fallback.**
  - `CapabilityUrls.Judge` (`:58`) returns `Fallback` for every string scalar when `HasCapabilityWord(s.Path)` holds.
  - That check looks at every word of **every segment of the path** (`:101-102`) for a stem prefix from
    `CapabilityStems` (`:26-27`).
  - `CellOf` makes `Fallback` suspicious with no exclusion (`Detection.cs:162`) and in the built-in exclusion row
    (`:161`).
  - So `capab` matches `capabilities` (413 of the 788), `notif` matches a whole `notifications:` block, `shar` matches
    `sharding:` and `shared…:`, and `hook` matches `helm.sh/hook`.
  - The design accepted this cost (`design:603-605`). rc.1 shows it is far too broad.
- **6.**
  - K has no word for `client-key-data`.
  - `Entropy` returns false for a value holding `/`, `.` or `:` (`ValueShapes.cs:340`); standard base64 nearly always
    holds `/`.
  - `Pem` sees raw text only: `Copies` (`:89-93`) decodes percent escapes and format characters, not base64.
- **10, 11, 4, 9.** K fires on a key word, and nothing asks whether the value can be a secret. The values are:
  - references to a Secret or its key;
  - types;
  - credential-free URLs;
  - placeholders;
  - configuration words;
  - counts.

  The built-in key exclusion is only the word `existing` or a last word `name`, `ref`, `file` or `path`
  (`Exclusions.cs:63-67`).
- **9, the settings collision (GLM r1 C1).**
  - `SettingShapes` (`:10-13`, `CandidateOf` `:220-228`) suggests a value only after it is stored: it requires
    `item.Stored`, a K hit, row None, a setting key and a setting shape.
  - So `token_uri: https://…` is stored and also suggested, which is what the owner reported.
- **7.** Label and annotation keys are matched like any other key.
- **13.**
  - The values wrongly planned under 10 and 11 become planned values, and `ElsewhereScan` flags every other token holding
    them. `userPasswordKey: password` plans `password`.
  - `Pem` (`:227-249`) matches a `-----BEGIN … PRIVATE KEY-----` line on its own.

**Not a cause.** `ElsewhereScan`'s matching is right: a stored or planned value elsewhere is a real exposure. It stays.

## Item 0: the in-suite chart corpus and its baseline (first)

**Design.**
- New test file `TswapTests/Extract/ChartShapesTests.cs` holding six synthetic charts as C# string constants:
  - a Bitnami-style PostgreSQL;
  - a Bitnami-style Redis;
  - a Grafana;
  - a kube-prometheus-stack excerpt;
  - an Argo CD;
  - a Keycloak **without** an `extraEnv: |` block (that is B5c's).
- No tracked `.yaml` files. Build any V-shaped token in code (`DetectionTests.Ghp` style), never a literal: GitHub push
  protection and `SpellingTests` both apply.
- **Together they hold every no-secret shape in #557's comments:**
  - `capabilities.drop: ["ALL"]`, `type: RuntimeDefault`, `type: ClusterIP`, `size: 8Gi`, `logFormat: text`,
    `path: /api/webhook`, `helm.sh/hook: post-install, pre-upgrade` (under `metadata.annotations`), `resourcesPreset`,
    `externalTrafficPolicy`;
  - every reference of item 2 except `secretType` (it is listed below as a setting);
  - every placeholder and configuration word of item 5, under keys that are **not** setting keys;
  - the `## @param` and `## ref:` comments, and an example PEM header block (`## -----BEGIN RSA PRIVATE KEY-----`,
    `## ...`, `## -----END RSA PRIVATE KEY-----`).
- **Exactly five converted secrets**, each a unique marker, at these key paths:
  1. `auth.postgresPassword`;
  2. `grafana.ini.database.password`;
  3. `alertmanager.config.global.smtp_auth_password`;
  4. `users[0].user.client-key-data`: the base64 of a fixture PEM private key built in code, its encoding holding a `/`;
  5. `apiToken`: a `ghp_` fixture built in code.
- **Exactly three settings** (item 1), each a `possiblySettings` entry and not an item:
  1. `auth.generic_oauth.token_url: https://idp.example.com/oauth2/token` (shape `url`);
  2. `alertmanager.config.global.smtp_auth_port: 587` (shape `number`: K by `auth`, setting word `port`);
  3. `tls.secretType: kubernetes.io/tls` (shape `kubernetes-type`, item 2).
- No other value in the corpus has a K hit under a setting key. If the baseline or a later item shows another, it is a
  corpus bug: fix the fixture and say so in the commit.
- The test copies the six files into a `ScanFixture` root, runs `extract --dry-run --json`, and asserts:
  - exactly the five converted key paths above, and no other item of any action;
  - exit 0;
  - `possiblySettings` holds exactly the three key paths above;
  - `NoValue` over stdout, stderr and JSON for all five markers.

**Baseline.** Before any other item, run this test at cbcc4e2 (it fails) and quote, in item 0's commit, the converted,
suspicious, left in place and `possiblySettings` counts, and the key paths of the suggestions. Commit the test with
`[Fact(Skip = "B5b: green after item 9")]`. Item 9 removes the skip.

## Item 1: setting-shaped values are suggested, not stored (finding 9, owner decision on C1)

**Design: a new outcome, `ItemAction.Setting`.**
- Add `Setting` to `ItemAction` (`Detection.cs:30`): a value kept in place because it is a setting.
  - It is an item (`IsItem`), so `Collect` passes it on and `SettingShapes` sees it.
  - It is **not stored**: `Judgement.Stored` (`:61`) is false for it, so it gets no name and no planned value.
  - It is not a converted, left-in-place or suspicious item, so it changes no summary count (`ExtractCommand.cs:633-643`)
    and no exit code.
- Add an init property `Judgement.StoredOutcome` (`Judgement?`). For a `Setting` judgement it holds the full judgement
  the scalar would have had without this rule. Demotion uses it here, and B5d uses it too.
- Add `SettingShapes.Effective(ExtractItem item)` = `item.Judgement.StoredOutcome ?? item.Judgement`. `CandidateOf`,
  `NeverSuggest` and `LocationVerdict` read hits and row from it, so a `Setting` item is judged on the hits it really
  has (R2-I2).

**Where the decision is made.** In `Detection.Judge`, after F is added (`:98-99`) and after `Outcome` (`:113`):
- **Condition:** `hits == RuleHits.K` exactly, `row is TableRow.None`, and the outcome is one of:
  - `Converted`;
  - `LeftInPlace` with reason `flow`, `position`, `block` or `ambiguous-number`.

  Not `marker-text`, `not-storable`, `excluded-shape` or `k8s-data`: each of those keeps today's outcome.
- **Shape:** the last key is a setting key (`SettingShapes.IsSettingKey`) and `SettingShapes.Shape(value, words)` is not
  null.
- **Item-local never-suggest causes don't hold:**
  - `FieldSecretCheck.LooksRandom(value)` is false;
  - no path segment has a `PinWords` word;
  - `CapabilityUrls.HasCapabilityWord(path)` is false (path-wide, as `NeverSuggest` `:245` does today).
- **Result:** when all hold, `Judge` returns
  `new Judgement(RuleHits.None, TableRow.None, TableCell.Silent, ItemAction.Setting, null, false) { StoredOutcome = <the judgement it would have returned> }`.
- `Hits` is **None** on purpose. `Collect` (`ExtractScan.cs:565-579`) then puts the value in N (whole-token
  redaction), not S (containment). A setting value such as `basic` or `required` must not redact every key that
  contains it.
- Kubernetes Secrets: a `stringData`/`data` value has a Kubernetes hit, so it is never K-only and is stored as today.

**Demotion (fail-closed), a fixed point.** The new private method `DemoteSettings(judged, vault)`, called on the new
line after `ExtractScan.cs:219`, sends a `Setting` judgement back to its `StoredOutcome` when any of these holds:
- its value, or one of its `ValueShapes.Copies`, holds a stored vault value (`FieldSecretCheck.Refusal` against
  `vault.Index`, as `NeverSuggest` `:240` does);
- it holds, or equals, a value this run stores or flags: the stored values of every stored judgement (a demoted
  `Setting` included), and every suspicious value. Check with an in-process fingerprint index, as
  `SettingShapes.ContainsAny` does;
- any segment of its key path, or `AttachFieldName(lastKey)`, holds such a value or a stored vault value.

Repeat until a pass demotes nothing (at most as many passes as there are `Setting` judgements; M2). So a setting that
holds another demoted setting's value is demoted too. Put the predicates in `SettingShapes` as one internal static
method shared with `NeverSuggest`, so the two can't drift. A demoted value is stored. It doesn't feed this run's F pass
(that has run); its repeats elsewhere are caught by `ElsewhereScan` through the planned matcher.

**`elsewhere` beats `Setting` (R2-C5).** `ElsewhereScan.cs:141`: an `elsewhere` item replaces an `ItemAction.Suspicious`
**or `ItemAction.Setting`** item on the same token. The fixed-point demotion makes this rare. When it happens (the
elsewhere matcher sees a spelling the containment check did not), the token is reported once, left in place as
`elsewhere`, and is no longer a suggestion: fail-closed.

**What `SettingShapes` does with it** (`SettingShapes.cs`):
- `CandidateOf` (`:220-228`) takes **only** `item.Action is ItemAction.Setting` items, with hits and row from
  `Effective(item)`. A stored item is never a candidate again.
- `Run` (`:186-218`): **every `Setting` item gets a suggestion**, so nothing extract decides not to store under a key
  word is hidden. Only its rule line varies:
  - `NeverSuggest` holds (`:199-200`): the note `(no rule can be printed for this location)` (`NoRuleNote`), in place of
    the rule line;
  - no targets (`:202-203`): the new note `(no secret beside it to attach to)`, in place of the rule line;
  - otherwise the rule line or rule note, as today.
- `ExtractSuggestion` gains `RedactedText? TargetName`: the first target in file order (`targets.FirstOrDefault()`),
  or null.
- `LocationVerdict` (`:382-392`) keeps its order (`not-a-setting-key`, `never-suggest`, `no-shape`), with hits and row
  from `Effective(item)`. So a `Setting` item that `NeverSuggest` rejects still gives `never-suggest` to `rule add
  attach-setting` and to `Verdicts` (R2-I2).
- `AttachTentatively` (`ExtractScan.cs:416-445`) works on a `Setting` item unchanged: its `ProvisionalName` holds the
  `Setting` judgement, and `AttachFields.Revert` (`:177-185`) returns it to `Setting`, not stored: the value stays in the
  file, as it would have.
- **A `FieldSkippedSecret` note on a `Setting` item is an internal error** (`AttachFields.cs:100-104`): throw
  `InvalidOperationException("A setting holding a secret value reached attach.")` before `Note`. The run stops before
  any write. Demotion uses the same vault and planned checks, so it is unreachable. Pin it with a test that forces it
  with a direct unit call to `AttachFields.Plan` (below). The seam `SettingShapes.DemoteForTests = false` stays only
  for the `elsewhere`-beats-`Setting` row.

**The report.**
- **Text** (`ExtractReportTemplates.cs:66-68`, `ExtractCommand.cs:496`, `:523-530`):
  - `SettingsHeading`: `"Possibly settings (left in the file, not stored as secrets; the rule shown lets the operator keep one as a field on the secret beside it):"`.
  - `SettingLine` becomes `"  <x> line <n>: <x> ({0})"`: file, line, location key, shape. There is no `-> <name>`,
    because nothing is stored. B5d adds the ID to it.
  - Each suggestion prints, in this order:
    1. `SettingLine`;
    2. the rule line, or one note: `RuleNoteLine` with the rule note, `NoRuleNote`, or the new
       `NoTargetLine`. Two constants, as `NoRuleNote` and `RuleNoteLine` work today (GLM r3 M1):
       `NoTargetNote = "(no secret beside it to attach to)"` is the JSON `ruleNote` and the `RuleNotes` entry, and
       `NoTargetLine = "    " + NoTargetNote` is the text line;
    3. in a dry run, each `WouldAttach` line for that item (`result.WouldAttach.Where(w => w.Setting == item)`), using
       today's `ReportTemplates.WouldAttach` template.
  - `Setting` items are not item lines: `:496` leaves them out of `items`. Their `would-attach` lines therefore move
    from the file block to the settings block (R2-C2).
- **JSON** (`ExtractCommand.cs`, between `:691` and `:692`; `:711-713`; `CliJson.cs:91-92`):
  - for `i.Action is ItemAction.Setting`, add its `would-attach` items exactly as `:695-697` does, then `continue`.
    The `Setting` item itself is not in `items`. The `would-attach` items stay, so `ExtractInvariantTests.cs:648`'s floor
    holds (R2-C2);
  - `ExtractSettingJson.Name` becomes `string?`: the suggestion's `TargetName`, or null. Give it
    `[property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]`, as `Rule` has, so it is always written:
    `"name": null` when there is no target (GLM r3 M2; `CliJson.cs:100` would otherwise omit it). The no-target test
    row asserts `name` is present with JSON `null`.
- The summary is unchanged.

**Tests** (new `SettingNotStoredTests.cs`; `ScanFixture`, dry run, `--json`):
- **Not stored, one suggestion each:**
  - `client_secret: <marker>` beside `token_url: https://idp.example.com/oauth2/token` → 1 converted
    (`client_secret`), `token_url` not in `items`, 1 suggestion (`url`, `name` = `client_secret`'s name), exit 0;
  - `token: <marker>` beside `token_ttl: 300` → suggestion (`number`);
  - `token: <marker>` beside `token_type: bearer` → suggestion (`identifier`);
  - `token: <marker>` beside `auth_host: idp.example.com` → suggestion (`host`);
  - `token_uri: https://oauth2.googleapis.com/token` alone → 0 items, 1 suggestion with `name` null and the
    `NoTargetLine` in text, exit 0.
- **Stored as today:**
  - `token_url: https://idp.example.com/cb?t=abc` (`?` is not a setting shape) → converted;
  - `token_url: https://idp.example.com/cb#frag` → converted;
  - `token_url: https://user@idp.example.com/token` → converted;
  - `token_ttl: <24-character random fixture>` (`LooksRandom`) → converted;
  - `pin_length: 6` (a `PinWords` segment) → converted;
  - `webhook_url: https://chat.internal/incoming/x` → converted (a C trigger, not K-only).
- **Demotion:**
  - a vault holding value `secretword`, and `token_url: https://idp.example.com/secretword` → converted;
  - `auth_host: <the value of a planned secret in the same file>` → converted (F);
  - fixed point (MiMo r3 N2, GLM r3 I1: one setting can be demoted only by the other's demotion):
    `password: secretword2`, `auth:\n  secretword2_token_url: https://idp.example.com/zzz` and
    `mirror_token_url: https://idp.example.com/zzz` → all three values converted (the two URLs share one secret) and
    no suggestion. The key token `secretword2_token_url` itself holds the stored `secretword2` (and is high-entropy),
    so it gets one `elsewhere` item and the run exits 3; the row asserts exactly that item and that exit code (MiMo r4
    N4). Worked through the rules:
    - both URL keys have a K word (`token`), the setting word `url` last, and a `url`-shaped value, so both start as
      `Setting` (MiMo's `secretword2_url` and `mirror_url` have no K word and would never be settings);
    - pass 1: `secretword2_token_url` is demoted by the key-path rule (its segment holds the stored `secretword2`);
      `mirror_token_url` is not (its value and path hold no stored value yet);
    - pass 2: `mirror_token_url`'s value equals the demoted setting's stored value, so it is demoted too.
- **`elsewhere` beats `Setting`:** through a seam that skips demotion, a `Setting` token that the planned matcher hits →
  one `elsewhere` item, no suggestion for it.
- **Internal error** (MiMo r3 N1: through the scan it can't be reached, because `LocationVerdict` keeps `never-suggest`
  and `AttachTentatively` then never attaches): a unit row in `AttachFieldsTests.cs`, built like the existing
  `field-skipped-secret` case (`:240-262`): the tentatively attached item's value holds a planned value
  (`PlannedIndex` with it), **and** its provisional judgement, the one `AttachFields.Revert` (`:177-185`) restores, is
  `ItemAction.Setting` → `AttachFields.Plan` throws `InvalidOperationException`. The existing `field-skipped-secret`
  row of `Skipped_Each` (`AttachFieldsTests.cs:241`) scans `Chart`, whose `token_url` is now a `Setting`, so its
  provisional judgement is `Setting` too and it would throw. Change that row's `Change` lambda to also set a non-`Setting`
  provisional judgement, `ProvisionalName = i.ProvisionalName! with { Judgement = i.ProvisionalName!.Judgement.StoredOutcome! }`.
  It then still gives the `field-skipped-secret` note, and pins that the throw is only for `Setting` (GLM r4 I1).
- **Would-attach:** a dry run with an attach entry at `token_url` → the text report shows the `would attach` line under
  the suggestion, and `--json` `items` holds one `would-attach` item for it.
- **Real run:**
  - the file keeps `token_url` byte-identical;
  - the vault gains only the `client_secret` record;
  - with an attach entry at `token_url` whose MAC matches, it is attached as a field (as `AttachRunTests` does today);
  - with a MAC that differs, `value-changed`, and the value stays in the file, not stored.
- `NoValue` on every row.

**Break-it-once:**
- drop the `Setting` branch in `Judge`; the `token_url` row must fail (converted);
- drop the vault containment check from demotion; the `secretword` row must fail;
- make demotion a single pass; the fixed-point row must fail on `mirror_token_url`'s own outcome (not the exit code,
  which is 3 either way): it is not converted (it stays a
  `Setting`, and `ElsewhereScan` then finds the planned value on it, so it becomes an `elsewhere` item, exit 3);
- drop the `Setting` arm in the JSON loop; the would-attach row must fail.

**Existing assertions that change** (item 1). List each in the commit, old → new:
1. `SettingShapesTests.cs`:
   - the `token_url` rows `:41-47`, `password_length: 12` `:54`, `token_type: bearer` `:56`: converted (or suggested
     with its own name) → not stored, suggested, `name` = target's name;
   - `TheIssuerAndTheUrl` `:133-138`: `["token_issuer"]` → `["token_url", "token_issuer"]`. `token_issuer` is no longer
     stored, so `NeverSuggest` no longer rejects `token_url` for holding its value;
   - `TwoSettingsBothTwelve_NeitherSuggested_FromEachOthersPlannedValue` `:145-148`: `Empty` → two suggestions, both
     targeting `token`. Neither `12` is stored, so neither gets F. Rename it `TwoSettingsBothTwelve_BothSuggested` and
     rewrite its doc comment;
   - `Targets` `:164-167`: the first row (no secret) → 2 suggestions with the no-target note; the second (the secret in
     another document) → 1 with the no-target note; the third stays `Single`; the fourth (`x:previous` marker) → 1 with
     the no-target note;
   - unchanged: `ARedactedParentSegment_NeverSuggested` `:126-130` (its path segment `auth` equals a stored value, so it
     is demoted) and `AFallbackSuspiciousValue_IsNeverSuggested` `:152` (its value holds a suspicious value, so it is
     demoted).
2. Attach tests (`AttachRunTests`, `AttachReportTests`, `AttachFieldsTests`, `AttachLocationReadTests`,
   `AttachRuleAddTests`, `AttachRuleMoveTests`, `ExtractRealRunTests.cs:132`, `ExtractJsonRealRunTests.cs:296-430`):
   - an assertion that the setting is converted or stored when no entry attaches it (absent, `value-changed`,
     reverted). Now it stays in the file, not stored;
   - converted counts and summary numbers that counted it;
   - the settings heading text, `SettingLine`'s shape, and the position of `would attach` lines (now under the
     suggestion).

   - `AttachFieldsTests.cs:241` (`Skipped_Each`, the `field-skipped-secret` row): the `Change` lambda also sets a
     non-`Setting` provisional judgement, as in item 1's internal-error bullet. Its expected note is unchanged.

   Attached outcomes themselves must not change.
3. `ExtractInvariantTests.cs`:
   - `:257`: the `token_url` plant expected `converted` becomes a setting. If the plant machinery can't express "a
     `possiblySettings` entry at this key path, or attached when its entry attaches it", extend it to (it is the same
     file's test helper);
   - `FixedValues` `:395-408`: add `"kubernetes-type"`;
   - `RuleNotes` `:486-487`: add `NoTargetNote` (no leading spaces; `CheckJson` `:444-445` compares it to `ruleNote`);
   - `CheckJson`: `possiblySettings[].name` may be null.

   `ExtractRealRunInvariantTests.cs`: the converted floors `:237-247` and counters `:274-281`, and
   `ExtractJsonRealRunInvariantTests.cs`'s floors `:436-451`, keep their assertions (other plants still give `KeyLine` and the rest). The attach invariant `:366-375`
   is unchanged. If a floor does fail, stop and report.
4. `EndToEndTests.cs` tests using `AttachChart` (`:2997`): the same categories as 2.

**Design doc:** in the settings section (`:690` on), "suggest-only" becomes "suggested and not stored". Add
`ItemAction.Setting`, the fixed-point demotion, `elsewhere` beating `Setting`, and the report lines.

## Item 2: references to Secrets and their keys are not stored (finding 10)

**Design.**
- `Exclusions.IsReferenceShaped(string value)` is true when all of these hold:
  - the value matches `\A[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?\z` (`CultureInvariant | NonBacktracking`);
  - each part between `-`, `.` and `_` is all ASCII letters or all ASCII digits;
  - no part is longer than 24 characters.
- Two K-only silencers, applied in `Judge` after F and **after** item 1's `Setting` branch. Each applies only when
  `hits == RuleHits.K`; any V, F, Kubernetes, C or entropy hit keeps today's outcome. When one holds, `Judge` returns
  `Judgement.Nothing` (`Hits` None: the value goes to N, not S).
  - **Strong suffix** (silent when the value is reference-shaped). The last key's words end in either:
    - `password key`, `passwd key`, `pwd key`, `pass key`, `passphrase key` or `token key` (`adminPasswordKey`,
      `userPasswordKey`); or
    - `secret key` where **the word before `secret` is one of** `password`, `passwd`, `pwd`, `pass`, `passphrase`,
      `token` or `id`. So `keyPasswordSecretKey` and `hostedGrafanaIdSecretKey` match; `secretKey`, `minioSecretKey`,
      `s3SecretKey`, `awsSecretKey` and `jwtSecretKey` don't (GLM r1 C4).
  - **Weak suffix** (silent only when the value is reference-shaped, has at least two parts, and its last part is one of
    `secret`, `secrets`, `tls`, `cert`, `certs`, `creds`, `credentials`). The last key's words are exactly `secret`, or
    end in `secret` with at least one word before it where the last two words are not a built-in pair (`client secret`
    stays K).
    - `privateKeySecret: my-secret`, `secret: ca-certs-secret`, `tlsSecret: web-tls` → silent.
    - `jwtSecret: mysupersecret`, `adminSecret: my-pass`, `secret: hunter2`, `secret: app-key` → converted (`key`,
      `keys` are not in the list: `app-key` may be a passphrase).
- `secret name`, `secret ref`, `key ref`: no rule is needed. Their last words `name` and `ref` are already
  `BuiltInLastWords` (`Exclusions.cs:63`).
- **Add `method`, `scheme`, `provider` and `prefix` to `BuiltInLastWords`**, with no value gate (owner decision
  2026-12-12 on MiMo r1 I6). None is a `SettingWords` entry. They are the same class as `name`, `ref`, `file` and
  `path`: the built-in row silences a K-only hit, while V, F, the Kubernetes rule, C and entropy still apply through
  `CellOf` (`:158-161`). So `authMethod: md5` is silent, and `authMethod: <ghp_ fixture>` is still left in place
  (`excluded-shape`). Don't add any `SettingWords` entry: `type`, `kind`, `mode`, `format`, `version` and `algorithm`
  keys are item 1's settings.
- `secretType: kubernetes.io/tls`: add a `"kubernetes-type"` shape to `SettingShapes.Shape`, checked **only when the last
  key's last word is `type` or `kind`** (R2-M2): the value matches `\Akubernetes\.io/[a-z0-9]+(?:[-.][a-z0-9]+)*\z`, or
  is `Opaque`. It is then a setting (item 1), not stored, and suggested. Add `"kubernetes-type"` to
  `ReportTemplates.Shapes` (`:217`), or `BuildLines` (`:264-265`) has no `SettingLine` template for it (R2-C3).

**Tests** (new `ReferenceTests.cs`, `JudgeYaml` rows; settings rows via the command):
- **Silent:**
  - `adminPasswordKey: postgres-password`, `userPasswordKey: password`, `keyPasswordSecretKey: key-password`,
    `hostedGrafanaIdSecretKey: grafana-id`;
  - `privateKeySecret: my-secret`, `secret: ca-certs-secret`, `tlsSecret: web-tls`;
  - `authMethod: md5`, `tokenProvider: vault`, `secretPrefix: myapp`.
- **Setting:** `secretType: kubernetes.io/tls` → `Setting`; `password_url: Opaque` → converted (`url` is not `type` or
  `kind`).
- **Converted:**
  - `secretKey: minio-secret-123`, `minioSecretKey: minio-secret-123`, `jwtSecretKey: correct-horse-battery-staple`;
  - `adminPasswordKey: S3cr3t!x`;
  - `jwtSecret: mysupersecret`, `secret: hunter2`, `clientSecret: my-secret`;
  - `privateKeySecret: hunter2-secret` (`hunter2` mixes letters and digits).
- **V keeps its outcome:**
  - `userPasswordKey: ghp_abcdefghijkl` (reference-shaped, with a V hit) → converted;
  - `authMethod: <ghp_ fixture>` → left in place, `excluded-shape`.

**Break-it-once:**
- make `IsReferenceShaped` always true; `adminPasswordKey: S3cr3t!x` and `privateKeySecret: hunter2-secret` must fail;
- drop the "word before `secret`" list; `minioSecretKey: minio-secret-123` must fail;
- drop the `type`/`kind` gate on `kubernetes-type`; `password_url: Opaque` must fail.

**Design doc** (MiMo r3 M4/N3(a)): in X (`:494-500`), the key-exclusion bullet (`:499`) gains `method`, `scheme`,
`provider` and `prefix`, and the strong and weak reference suffixes are added as K-only silencers with
`IsReferenceShaped`; in the precedence table, the built-in key exclusion row (`:637`) lists the four new last words; in
the settings section (`:690` on), the `kubernetes-type` shape is added under `type`/`kind` last keys.

## Item 3: the C fallback looks at the last key, and at a capability path with a generic last key (finding 12)

**Design.**
- `CapabilityUrls.FallbackWords`, compared as whole words of the **last key** (D3's `Words`), each also with one `s`
  added: `hook`, `webhook`, `callback`, `topic`, `invite`, `share`, `presign`, `presigned`, `signature`, `capability`.
- **`CapabilityUrls.GenericLastWords`**: `key`, `keys`, `value`, `data`, `cred`, `creds` (owner decision
  2026-12-12 on MiMo r1 I4; `secret` dropped in r4, see below).
- The fallback fires for a string scalar (`IsStringScalar`) holding no white space, when **either**:
  1. the last key has a `FallbackWords` word; or
  2. some key on the path **above** the last key has a word that starts with a `CapabilityStems` stem (as
     `HasCapabilityWord` does, but over the ancestors only), **and** the last key has a `GenericLastWords` word,
     **and** the scalar has no K hit (neither its last key nor its pair name). Branch 2 exists for keys K can't see
     (`signing.key`); a K-worded key is already judged by K, and adding `Fallback` to it would undo K's exclusions and
     item 2's silencers (GLM r3 I2: `notifications.existingSecret: my-secret` would turn suspicious, and
     `sharding.privateKeySecret: my-secret` converted, because `key` is a generic word too).

  So `signing.key: hunter2`, `trigger.value: hunter2` and `callback.data: hunter2` stay suspicious, while
  `capabilities.drop: ["ALL"]`, `notifications.logFormat: text` and a bare `value: x` are silent.
- Triggers 1 to 3 are unchanged. Trigger 3 keeps the path-wide `HasCapabilityWord` and the full `CapabilityStems`; it
  needs a URL-shaped value, which is the fail-closed side.
- **`CellOf` is unchanged.** `(BuiltInExclusion, Fallback)` stays suspicious, so `webhook_path: /services/T000/B000/XXX`
  (last word `path`) stays suspicious (GLM r1 C2).
- Residual, stated in the design doc: a bare word under a capability path whose last key is neither a fallback word nor
  a generic word (`signing.hint: hunter2`, which has no K word) is silent where rc.1 reported it suspicious.
  This reverses the design's "never silent" call (`design:566-570`) for that class, by owner decision.

**Tests** (`CapabilityUrlTests.cs`, new theory `Fallback_Narrowed`):
- **Silent:**
  - `securityContext:\n  capabilities:\n    drop: ["ALL"]\n`;
  - `notifications:\n  logFormat: text\n`;
  - `sharding:\n  mode: replicaset\n`;
  - `webhook:\n  replicas: x2\n`;
  - `signing:\n  enabled: yes-please\n`;
  - `trigger: on_push\n`;
  - `value: plain-word\n` (no capability ancestor);
  - `helm.sh/hook: post-install, pre-upgrade\n` (white space);
  - `notifications:\n  existingSecret: my-secret\n` and `sharding:\n  privateKeySecret: my-secret\n` (K hit, so no
    branch 2; the built-in exclusion and item 2's weak suffix keep them silent).
- **Suspicious:**
  - `topic: my-private-topic\n`;
  - `webhook_path: /services/T000/B000/XXX\n`;
  - `webhook_name: my-hook\n` (built-in row, unchanged);
  - `slackWebhook: T000B000XXXX\n`;
  - `invite_code: a1b2c3d4\n`;
  - `alerts:\n  topics:\n    - team-alerts-7f3a\n`;
  - `signing:\n  key: hunter2\n`, `trigger:\n  value: hunter2\n`, `callback:\n  data: hunter2\n`.
- **Unchanged:** `Triggers`, `Converted` (all 18 rows), `TheResidual_NoItem`, `Fallback_IsSuspicious`,
  `TypedValues_NoItem`, `OperatorExclusions`, `ValueExclusion_SilencesTheFallback`.

**Break-it-once:**
- go back to `HasCapabilityWord(s.Path)` for the fallback; the `capabilities.drop` and `notifications.logFormat` rows
  must fail;
- drop branch 2; the `signing.key` row must fail;
- drop branch 2's "no K hit" condition; the `sharding.privateKeySecret` row must fail.

**Design doc:** in `:556-612`, the fallback paragraph (both branches and the residual), the capability-words bullet
(trigger 3 keeps its list) and the cost bullet `:603-605`. In the precedence table, `(BuiltInExclusion, C fallback)`
stays suspicious, unchanged.

## Item 4: label keys, and qualified annotation keys, are not key-word matched (finding 7, and 4's annotation case)

**Design** (owner decision 2026-12-12 on MiMo r1 I5).
- **Finding the parent key.** Walk `s.Path` from the end, skipping index segments, to the scalar's own key segment (the
  one `LastKey` returns). From that segment's `Parent`, skip index segments again to the next key segment. If there is
  none, or that segment is complex, an alias or undecodable, the rule doesn't apply.
- A value scalar is a **label entry** when its parent key's last word is `labels` (`metadata.labels.app`,
  `podLabels.x`, `commonLabels.y`).
- It is a **qualified annotation entry** when its parent key's last word is `annotations` **and** its own key is
  qualified: it holds a `/` with at least one character before and after the first `/`
  (`nginx.ingress.kubernetes.io/auth-url`, `vault.hashicorp.com/agent-inject-secret-db`, `helm.sh/hook`).
- For a label entry or a qualified annotation entry, K is not applied (neither by the last key nor by `PairName`), and
  neither is the C fallback. V, F, entropy, the Kubernetes data rule and C triggers 1 to 3 still apply.
- An **unqualified** annotation key (`annotations: {db-password: hunter2}`) is judged exactly as today.

**Tests:**
- **Silent:**
  - `metadata:\n  labels:\n    argocd.argoproj.io/secret-type: repository\n`;
  - `podLabels:\n  db-password: blue\n` (labels: any key);
  - `ingress:\n  annotations:\n    nginx.ingress.kubernetes.io/auth-url: "https://auth.example.com/oauth2/auth"\n`.
- **Command test (dry run), flow form:**
  `podAnnotations: {vault.hashicorp.com/agent-inject-secret-db: "database/creds/app"}` → no item, exit 0. Today it is
  left in place, exit 3; its key ends in no excluded or setting word, so only this item silences it (GLM r1 I1).
- **Converted:**
  - `metadata:\n  annotations:\n    db-password: <marker>\n` (unqualified);
  - `metadata:\n  annotations:\n    note: <ghp_ fixture>\n` (V);
  - `annotations:\n  hook: https://hooks.slack.com/services/T/B/X\n` (C trigger 1).

**Break-it-once:**
- remove the label and annotation check; the flow-form command test must fail with exit 3;
- drop the "qualified" condition for annotations; the `db-password: <marker>` row must fail.

**Design doc:** add the rule to D3 (K), beside the key exclusions.

## Item 5: placeholders, configuration words and counts are not stored (finding 11)

All three are **K-only silencers** in `Judge`: after F, after item 1's `Setting` branch and item 2's rules, only when
`hits == RuleHits.K`, returning `Judgement.Nothing`. They are **not** value exclusions, so entropy, V, Kubernetes and C
still fire on such a value (GLM r1 C5).

**Placeholders.** The whole value, untrimmed, is one of:
- one character from `X`, `x`, `*`, `.`, `#`, `?`, `-` repeated, at least 4 times, ASCII only: `XXXXXXXXXXXXXXXX`,
  `********`, `xxxx`, `----`. Mixed (`XXxx`) does not match;
- `<` + an ASCII letter + 0 to 60 of `[A-Za-z _-]` + `>`: `<REQUIRED>`, `<your-token>`, `<API Key>`. No digits or other
  symbols;
- at most 64 characters of `[A-Za-z _-]` only (no digits), and either:
  - `your`, `Your` or `YOUR` followed by `-`, `_` or a space (`your-api-key`, `YOUR_API_KEY`, `your token here`); or
  - `your` or `Your` followed by an ASCII upper-case letter (`YourPingdomApiToken`, `yourApiKey`).

  `YOURPASSWORD`, `YOURPASSWORD123`, `yourock` and `your_aB3dE6gH9jK2` do not match;
- one of these, compared ignoring case after removing `-`, `_` and spaces: `changeme`, `changeit`, `replaceme`, `todo`,
  `tbd`, `fixme`, `placeholder`, `redacted`, `notset`.

**Configuration words.** The whole value, ignoring case, is one of:
- `none`, `required`, `optional`, `disabled`, `enabled`, `plain`;
- `basic`, `bearer`, `digest`, `oauth`, `oauth2`, `oidc`, `ldap`, `saml`, `kerberos`, `ntlm`, `jwt`, `md5`,
  `scram-sha-256`, `scram-sha-1`, `trust`, `peer`, `ident`, `cert`, `tls`, `ssl`, `mtls`, `anonymous`;
- `internal`, `external`, `default`, `auto`, `local`, `any`, `all`.

Under a setting key these are item 1's settings (`token_type: bearer`), which come first.

**Counts.** All three hold:
- the value is a JSON number (`s.JsonType is JsonTokenType.Number`), or a YAML plain scalar that
  `PlainScalarTypes.IsTyped` reads and that is not `IsNullOrBool`;
- the last key's last word is **not** a setting word (those are item 1's);
- the last key has one of: `num`, `number`, `max`, `min`, `size`, `limit`, `length`, `len`, `age`, `retries`,
  `attempts`, `bits`, `rounds`, `iterations`, `cost`, `workers`, `threads`, `capacity`.

So `numTokens: 256` and `maxTokens: 4096` are silent, while `pin: 1234`, `password: 12345678` and `otp: 123456` are
converted.

**`secret_pw`** (MiMo r1 M1): #557 finding 11 lists `pass: "secret_pw"` among values stored today. The owner's own
description of placeholders ("all X, `Your…`, `<…>`, `changeme`") does not cover it, and it is a plausible real weak
password. It stays converted; this is recorded for the owner.

**`user: guest`** in the owner's scan: at cbcc4e2 the only ways to store it are F (a sibling `password: guest`) and a
Kubernetes Secret's data (GLM r1 I11). Nothing to build here; item 7 pins the F case.

**Tests** (new `PlaceholderTests.cs`, `JudgeYaml` rows):
- **Silent**, each under `password:`, `apiToken:` and `cookieSecret:`:
  - `XXXXXXXXXXXXXXXX`, `********`, `<REQUIRED>`, `YourPingdomApiToken`, `your-api-key`, `YOUR_API_KEY`, `changeme`,
    `CHANGE_ME`, `none`, `required`, `plain`;
  - `auth: none`, `auth_method: plain`, `sslClientAuth: required`;
  - `numTokens: 256`, `maxTokens: 4096`.
- **Converted:**
  - `password: "0000"` (quoted: a plain `0000` is `ambiguous-number`, `Detection.cs:182-183`, MiMo r1 I1),
    `password: secret_pw`, `password: yourock`, `password: yourock12`, `password: YOURPASSWORD`,
    `password: YOURPASSWORD123`, `password: X1X1X1X1`, `password: XXxx`;
  - `password: changeme2024`, `apiKey: your_aB3dE6gH9jK2mN5pQ8rS`, `password: "<aB3dE6gH9jK2mN5pQ8rS>"`;
  - `pin: 1234`, `otp: 123456`.
- **Unchanged:** `password: 0000` (plain) → left in place, `ambiguous-number`.
- **Kubernetes Secret:** `kind: Secret` / `stringData:\n  password: "<REQUIRED>"` → stored as today (a Kubernetes hit).
- **Entropy:** `apiKey: <a 24-character high-entropy fixture>` → suspicious or converted exactly as today.

**Break-it-once** (exact edits; R2-I4, MiMo r1 I2):
- replace the "followed by `-`, `_`, a space, or an upper-case letter" check with "anything may follow `your`"; the
  `password: yourock` row must fail;
- allow `YOUR` followed by an upper-case letter; the `password: YOURPASSWORD` row must fail;
- drop the quantity-word condition; `pin: 1234` must fail.

**Design doc:** add the three silencers to the X section, as K-only.

## Item 6: a kubeconfig private key is caught (finding 6)

**Design.**
- Add `key data` to `BuiltInPairs` (`KeyWords.cs:16-20`). `public-key-data` then also hits K; that is accepted,
  fail-closed.
- **A base64 PEM view, in `ValueShapes.Hits` only.** Not in `Matches`, which `JudgeComment` calls (`Detection.cs:250`,
  `:259`), and not in `Copies`. It runs for value scalars only: `JudgeKey` also calls `Hits`, so pass a flag, or add
  `HitsValue` and call it from `HitsOf` (`Detection.cs:127`).
  - The value is 40 or more characters of base64: `[A-Za-z0-9+/_-]`, with optional `=` padding. It is rejected when it
    holds a character only standard base64 has (`+` or `/`) **and** one only URL-safe base64 has (`-` or `_`). A value
    of letters and digits only is valid in both (MiMo r1 M5b).
  - Padding is optional, but if present it is correct; `length % 4 == 1` is rejected; there is no white space.
  - Decode it without throwing. If the bytes are valid UTF-8 and `Pem` finds a private key in them, that is a V hit
    whose match is the whole raw value.
- `BuiltInKind` (`ValueShapes.cs:168-182`) checks the same view, so the record's kind is `private-key`.
- `client-certificate-data` and `certificate-authority-data` get no hit from this view: `certificate data` is not a
  pair, and the decoded text holds a CERTIFICATE label. Whether they are silent depends on entropy, as today: an
  encoding holding `/` is silent (`ValueShapes.cs:340`), one without may be suspicious. That residual is unchanged and
  stated in the design doc (MiMo r1 I3).

**Tests:**
- **Converted:**
  - `client-key-data: <base64 of a fixture PEM private key, encoding holds "/">`;
  - the same value under `blob:` (V, no K);
  - `client-key-data: <marker, no PEM>` → converted by K. Assert `j.Hits.HasFlag(RuleHits.K)`.
- **Silent** (each fixture's encoding holds a `/`, checked by an assertion in the test before it is judged):
  - `client-certificate-data: <base64 of a fixture CERTIFICATE PEM>`;
  - `blob: <base64 of 60 bytes of fixture text>`;
  - `blob: <base64 with both + and _>` (mixed alphabets).
- **Comment:** `# <base64 of a fixture PEM private key>` → no suspicious comment from this view (comments unchanged).
- The PEM is built in code from a fixed byte pattern.

**Break-it-once:**
- remove `key data`; the `<marker, no PEM>` row must fail;
- remove the base64 view; the `blob:` PEM row must fail.

**Design doc:** add the base64 view to V (D4), value scalars only.

## Item 7: no new `elsewhere` cascade from common words (finding 13, first half)

**Design.** No change to `ElsewhereScan`'s matching. Pin that the cascade has gone, with one YAML file:
- `auth:\n  userPasswordKey: password\n`;
- 20 comments holding `password` (`## @param auth.password Password for the user`);
- `db:\n  password: <marker>` and one comment repeating `<marker>`;
- `cache:\n  user: guest\n  password: guest\n`, the F case.

**Test (plan level):**
- converted: `db.password`, `cache.password`, and `cache.user` (F: the same value as a stored one);
- exactly one `elsewhere` item, the comment with `<marker>`;
- no other item.

**Break-it-once:** revert item 2's strong suffix; the item count must jump (an `elsewhere` per comment).

## Item 8: an example PEM header in a YAML comment is not suspicious on its own (finding 13, second half)

**Design.**
- New method `Detection.JudgeComments(IReadOnlyList<ScannedComment> comments, string? yamlText, DetectionRules rules)`.
  Call it at `ExtractScan.cs:495-501` once per file, with `entry.YamlText`, in place of the per-comment loop.
  - For JSON(C) (`yamlText` null) it returns exactly `JudgeComment`'s judgements, so a `/* … */` comment is unchanged
    (GLM r1 C3).
- **YAML.**
  - A comment is **own-line** when every character of `yamlText` from its line's start to `comment.Start` is a space or
    a tab. On line 1, a leading `U+FEFF` (`\uFEFF`) at index 0 is skipped (R2-M1: spans include the BOM, `ScannedModel.cs:76-77`).
    `ScannedComment` has no inline flag; this is how to tell.
  - A **block** is a run of own-line comments on consecutive lines.
  - A comment whose matches, V and C trigger 1 together, are only a PEM private-key header (I8) is suspicious only if
    its block holds a body line.
  - A **body line** is a comment whose text, after leading `#` characters are removed and white space is trimmed from
    both ends, is 40 or more characters of `[A-Za-z0-9+/=]`.
  - An inline comment (`k: v # -----BEGIN RSA PRIVATE KEY-----`) keeps today's judgement.
- Every other judgement is `JudgeComment`'s, unchanged.

**Tests:**
- **No suspicious comment:**
  - `## -----BEGIN RSA PRIVATE KEY-----\n## ...\n## -----END RSA PRIVATE KEY-----\nk: v\n`;
  - the same block indented two spaces under a key;
  - the same block as the first lines of a file with a UTF-8 BOM.
- **Suspicious:**
  - the same block with three 64-character base64 fixture lines → 1 suspicious comment, the header;
  - the same, indented;
  - a body line with trailing spaces → still suspicious;
  - `k: v # -----BEGIN RSA PRIVATE KEY-----` → suspicious (inline);
  - `# -----BEGIN RSA PRIVATE KEY----- https://ntfy.sh/topic` → suspicious (C trigger 1);
  - a JSONC file with `/* -----BEGIN RSA PRIVATE KEY-----\nMIIE…(fixture)…\n-----END RSA PRIVATE KEY----- */` →
    suspicious (unchanged).
- A header, a code line, then a comment with a base64 run → no suspicious comment (different blocks).

**Break-it-once:** make the body check always true; the first row must fail.

**Design doc:** update D4's comment rule (`:684`): an own-line PEM header with no body line in its block is not
suspicious.

## Item 9: the corpus is green

Remove item 0's `Skip`. The test must pass:
- exactly the five converted key paths;
- no other item;
- `possiblySettings` exactly `auth.generic_oauth.token_url`, `alertmanager.config.global.smtp_auth_port` and
  `tls.secretType`;
- exit 0.

Quote the counts and say which items moved which count since item 0's baseline.

## Out of scope

- Suggestion IDs, `--convert` and the prompt: brief B5d.
- Naming (B5a), compose list form and embedded YAML (B5c), XML input (#558).
- Trigger 3, the capability-host list, `ElsewhereScan`'s matching, the operator rules file format.
- Judging documentation comments (`## @param`) differently, beyond item 8.
- A summary count for settings.

## For the owner after merge

- Rerun the public-chart scan in `~/rc040/pub` on the router VM, and post the before-and-after counts on #557.
- #552 section 3 now reads "change the value: `value-changed`, the value stays in the file and is suggested", not
  "stored".
- Cross-brief (both already in their briefs' r2 or to be confirmed there):
  - B5a's secret-member rule must exclude `ItemAction.Setting` (B5a r2 decides on `Hits`, which is None for a
    `Setting`).
  - **B5c's `EmbeddedConfig` must not count `ItemAction.Setting` items** as secret-bearing (R2-I6): check
    `judgement.IsItem && judgement.Action is not ItemAction.Setting`. An embedded block holding only a setting is not
    flagged `embedded`.
- `secret_pw` stays converted (item 5); say if it should not be.

## Amendment history

- 2026-12-12 r4b: MiMo r4 N4, the fixed-point row expects the key token's `elsewhere` item and exit 3, and its break-it-once tells the cases apart by `mirror_token_url`'s outcome; B5c's post-demotion line added to the parallel list. GLM r4 I1, the `Skipped_Each` `field-skipped-secret` row gets a non-`Setting` provisional judgement, listed under changed assertions.

- 2026-12-12: written from #557's findings 4, 6, 7, 9 to 13 and the owner's goals on #557.
- 2026-12-12, r2: folded GLM review r1 and three owner decisions.
  - **Owner decisions:**
    - C1: suggest, don't store. New item 1, `ItemAction.Setting`. It replaces r1's credential-free-URL rule, the counts
      rule for setting keys and the setting words in `BuiltInLastWords`.
    - Selectable suggestions with IDs and `--convert` (item 10).
    - The space-separated prompt (item 11).
  - **GLM r1 findings, each checked at cbcc4e2:**
    - **C1:** confirmed (`SettingShapes.cs:223`, the 13 test files). Resolved by item 1.
    - **C2:** confirmed (`webhook_path`'s last word `path` is a built-in exclusion). `CellOf` is left unchanged.
    - **C3:** confirmed (`ScannedModel.cs:92` has no inline flag; a JSONC `/* */` comment is one comment). Item 8 now
      works from YAML text and leaves JSON as it is.
    - **C4:** confirmed. Narrowed to a word-before list.
    - **C5:** confirmed (`Detection.cs:154`: a value exclusion silences entropy and Kubernetes). Placeholders are K-only
      silencers with tight shapes.
    - **C6:** confirmed. The rule is replaced by item 1, whose `SettingShapes.IsUrl` takes only word-shaped path
      segments.
    - **I1:** confirmed. New flow-form test.
    - **I2:** confirmed. Row changed to `hunter2-secret`.
    - **I3:** confirmed. Redundant suffixes dropped, and the V row uses a reference-shaped fixture.
    - **I4:** confirmed. `\A…\z`.
    - **I5:** confirmed. Break-it-once rewritten.
    - **I6:** confirmed (`Detection.cs:250`, `:259` call `Matches`). The view is in `Hits` only; there is a K test row.
    - **I7:** moot (item 4 was replaced); item 1 has V-free rows for `?`, `#` and user info.
    - **I8:** confirmed. "V and C trigger 1 together".
    - **I9:** confirmed (`:98-99`). Placement and `Hits` are stated.
    - **I10:** confirmed. Traversal specified.
    - **I11:** confirmed (`PairName` only for `value`, `YamlScalarReader.cs:346`). The investigation is dropped.
    - **I12:** confirmed. Item 0, C# fixtures, `SpellingTests`, `ScanFixture`.
    - **M1:** citations fixed (`Outcome :168-191`, the loop `:495-501`).
    - **M2:** design doc tasks per item.
    - **M3:** folded into items 5 and 6.
- 2026-12-12, r3: folded GLM review r2, MiMo review r1, their cross-examination, and four owner decisions. Neither
  reviewer withdrew a finding; every finding agreed or undisputed is fixed. Severity disputes didn't matter.
  - **Owner decisions:**
    - MiMo I4 (disputed): the fallback also fires on a capability ancestor with a generic last key (item 3, branch 2).
    - MiMo I5 (disputed): labels skip K for every key; annotations only for qualified `prefix/name` keys (item 4).
    - MiMo I6 (disputed): `method`, `scheme`, `provider`, `prefix` join `BuiltInLastWords` without a value gate.
    - **The split:** items 10 and 11 (IDs, `--convert`, the prompt) moved to brief B5d, which runs after B5b, B5a and
      B5c have merged. With them went their ownership (`ExtractRequest`, `Options`, `HelpUsage`, `:105`, `:127-150`,
      `NoteTexts`, `BuildExceptions`/`ScanUsage`, `HeldOutput`) and their findings: GLM R2-C1, R2-C4, R2-I3, R2-I5,
      MiMo I9, M5a and M5c, and the `--convert` half of R2-C5.
  - **Fixed here:**
    - **GLM R2-C2:** `Setting` items keep their `would-attach` lines (under the suggestion) and JSON items (before the
      `continue`).
    - **GLM R2-C3:** `AttachFields.cs:100-104`, `ReportTemplates.Shapes` `:217`, the `BuildLines` list and
      `ExtractSuggestion.TargetName` are now owned or specified; the `ExtractInvariantTests` changes are listed. The
      `ExtractCommand.cs:105`, `BuildExceptions` and `HeldOutput` parts went to B5d.
    - **GLM R2-C5 / MiMo M2:** demotion is a fixed point, and `elsewhere` replaces a `Setting` item on the same token.
    - **GLM R2-I1 / MiMo C1:** the corpus names its five converted keys and its three settings exactly, with a K-worded
      `smtp_auth_port`.
    - **GLM R2-I2 / MiMo I7:** `TheIssuerAndTheUrl`, `TwoSettingsBothTwelve`, `Targets` listed; `Effective(item)` keeps
      `NeverSuggest` in `LocationVerdict` for `Setting` items; the "existing tests" line says items 1 and 2.
    - **GLM R2-I4 / MiMo I2:** break-it-once edits are exact; `YOURPASSWORD` and `yourock` rows added.
    - **GLM R2-I6:** B5c's `EmbeddedConfig` must exclude `Setting` (For the owner, and to be confirmed in B5c).
    - **GLM R2-M1:** the BOM on line 1. **GLM R2-M2:** `kubernetes-type` only under `type`/`kind`; design-doc tasks for
      items 2, 4, 5, 6 and 8.
    - **MiMo I1:** `password: "0000"` quoted; the plain form pinned as `ambiguous-number`.
    - **MiMo I3:** silent base64 fixtures must hold `/`; the certificate-data residual stated.
    - **MiMo I8:** the real-run invariant citations corrected (converted floors `:237-247`, counters `:274-281`;
      `ExtractJsonRealRunInvariantTests.cs:436-451`; `:366-375` is the attach invariant, unchanged).
    - **MiMo M1:** `secret_pw` stays converted, recorded for the owner. **MiMo M3:** ownership states line ranges only.
      **MiMo M5b:** the base64 alphabet rule defined. **Citation drift:** `HitsOf :118-137`, `Run :176-375`,
      `AttachTentatively :416-445`, `RuleF :509-536`, `Collect :547-592`.
- 2026-12-12, r4: folded GLM review r3 and MiMo review r3 (both agreed on the two Importants).
  - **GLM R3-I1 / MiMo N2:** the fixed-point row now needs a second pass (`auth.secretword2_token_url` demoted by its
    key path, then `mirror_token_url` by the first's stored value). MiMo's fixture had no K word on either URL key, so
    neither would have been a setting; `token` was added to both keys. The single-pass break-it-once now fails
    (`mirror_token_url` becomes `elsewhere`, not converted).
  - **GLM R3-I2 / MiMo N3(c), controller refinement of the owner's I4 ruling** (same intent, catching non-K generic
    keys under a capability path): `secret` dropped from `GenericLastWords` (a `secret` last key always gets K), and
    branch 2 now needs the scalar to have no K hit. Dropping `secret` alone was not enough: `key` is a generic word, so
    `sharding.privateKeySecret: my-secret` would still have got `Fallback` and lost item 2's weak-suffix silencer.
    Rows and a break-it-once added.
  - **MiMo N1:** the internal error is pinned by a direct `AttachFields.Plan` unit row (provisional judgement
    `Setting`), since through the scan `LocationVerdict`'s `never-suggest` stops attach first.
  - **MiMo M4 / N3(a):** item 2's design-doc bullet added.
  - **GLM R3-M1:** `NoTargetNote` (JSON and `RuleNotes`) and `NoTargetLine` (text). **R3-M2:** `Name` is always
    written, `null` with no target. **R3-M3:** the BOM is written `U+FEFF`.
  - **MiMo N3(b):** B5c's reserved `SettingShapes.cs` line is in the parallel list and the ownership note.
  - Also: item 3's residual example was `signing.passphrase_hint`, which has a K word (`passphrase`); now
    `signing.hint`.
