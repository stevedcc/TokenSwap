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
- The user can **select suggestions to convert** to secrets anyway, by short ID, at a prompt or with `--convert`.

Runs in parallel with:
- B5a (naming): `ExtractNaming.cs`, `KeyPathText.cs`, `OutputRedaction.cs`, and in `ExtractScan.cs` `Collect` `:547-590`,
  `:227`, `:273-274` and `:279`;
- B5c (compose list form and embedded YAML): `ExtractScan.cs` (`JudgeFile` `:477-503` around `:482`, the env entries),
  `YamlScalarReader.cs`, `ExtractPlan.cs`, the marker fill, `ScannedModel.cs`, `ExtractCommand.cs` `:618` and `:694`, and
  `ExtractReportTemplates.cs` `:36-37` and `:237`.

## File ownership

You may edit only the files and lines below:
- `TswapCore/Extract/Detection.cs`, `CapabilityUrls.cs`, `ValueShapes.cs`, `Exclusions.cs`, `KeyWords.cs`,
  `ElsewhereScan.cs`, and **`SettingShapes.cs`**.
- In `TswapCore/Extract/ExtractScan.cs`, only:
  - the `ExtractRequest` record `:6-30` (one new property);
  - the `ExtractSuggestion` record `:134-138` (two new members);
  - **one new line after `:219`** (`RuleF(judged, vault);`), calling the new private method below;
  - **a new private method placed after `RuleF` (after `:537`)**;
  - the `SettingShapes.Run` call `:363-364` (one new argument);
  - the comment loop `:495-501` (item 8).

  B5a and B5c own the rest of that file. Don't touch their lines.
- In `TswapCli/Commands/ExtractCommand.cs`, only:
  - `HelpUsage` `:17-18`;
  - the scan between `:127` and `:150` (pass the new request property; item 10's prompt);
  - `Options` `:328-370`;
  - the per-file item list `:496` (skip `Setting` items);
  - the settings block `:519-530`;
  - the JSON items loop head `:681-683` (skip `Setting` items);
  - the settings JSON `:711-713`.

  B5c owns `:618` and `:694`.
- In `TswapCli/ExtractReportTemplates.cs`, only:
  - `SettingsHeading`, `SettingLine`, `RuleLine` and `RuleNoteLine` `:66-70`, plus new template constants beside them;
  - the `NoteTexts` and `LocationRefusalTexts` maps `:183-205` (one new reason);
  - **the template list `:237`, appending only**. B5c appends there too, so whichever merges second resolves an
    append-only conflict.
- `TswapCli/CliJson.cs`: `ExtractSettingJson` `:91-92`.
- `TswapTests/Extract/`, new test files there, and `TswapTests/EndToEndTests.cs`, but only the assertions of the tests
  that use `AttachChart` (`:2997`) and that item 1 changes.
- The "Detection" section of `docs/design/2026-12-171-bootstrap-design.md` (`:453-689`) and its amendment history; the
  extract sections of `docs/commands.md` (`:952` and `:1253` on).

Anything else is a stop-and-report. Don't reach into another brief's files or lines.

Read AGENTS.md and CLAUDE.md first, then:
- `docs/design/2026-12-171-bootstrap-design.md:453-690` (Detection: K, V, X, rule C and its fallback `:556-612`, the
  precedence table `:633-660`), and `:690` on (settings beside a secret, suggest-only);
- `TswapCore/Extract/Detection.cs`:
  - `Judgement` `:57-66`;
  - `Judge` `:93-115` (F is added at `:98-99`, after `HitsOf`), `HitsOf` `:118-136`;
  - `CellOf` `:150-165`, `Outcome` `:168-191`, `JudgeKey` `:210-222`, `JudgeComment` `:228-268`;
- `TswapCore/Extract/CapabilityUrls.cs`: `CapabilityStems` `:26-27`, `Judge` `:47-59`, `IsStringScalar` `:91-98`,
  `HasCapabilityWord` `:101-102`;
- `TswapCore/Extract/KeyWords.cs` (all of it); `TswapCore/Extract/Exclusions.cs` (all of it);
- `TswapCore/Extract/ValueShapes.cs`: `Copies` `:89-93`, `BuiltInKind` `:168-182`, `Hits` `:185`, `Matches`, `Pem`
  `:227-249`, `Entropy` `:332-353`;
- `TswapCore/Extract/SettingShapes.cs`:
  - `SettingWords` `:20-25`, `NumberWords` `:27-28`, `Identifiers` `:32-37`, `PinWords` `:39`;
  - `Shape` `:54-68`, `IsUrl` `:72-99`;
  - `Run` `:186-218`, `CandidateOf` `:220-228`, `NeverSuggest` `:231-260`, `Targets` `:288`, `AttachTargets` `:348`;
  - `LocationVerdict` `:382-392`, `ScalarAt` `:398-400`, `HoldsMarker` `:407`, `Verdicts` `:435-462`;
- `TswapCore/Extract/ExtractScan.cs`: `Run` `:176-370` (RuleF `:219`, `Collect` `:223-224`, the redaction `:227`, naming
  `:233-286`, verdicts `:288-291`, settings `:363`), `AttachTentatively` `:416-442`, `JudgeFile` `:477-503`, `RuleF`
  `:509-537`, `Collect` `:547-590`;
- `TswapCore/Extract/AttachFields.cs:160-185` (`Revert`), `TswapCore/Extract/AttachEntry.cs` (`Print` `:182`, the
  location grammar), `TswapCore/Fields/FieldSecretCheck.cs` (`Refusal` `:34`, `LooksRandom` `:70`);
- `TswapCli/Commands/ExtractCommand.cs:100-160` (the scan), `:328-370` (`Options`), `:496-530`, `:575-620`, `:681-713`;
  `TswapCli/IConsole.cs`; `TswapCli/CommandContext.cs:340-360` (an existing ask on a terminal);
- tests: `TswapTests/Extract/DetectionTests.cs` (`JudgeYaml`, `Describe`, `ReadYaml`, `Ghp` `:15`),
  `CapabilityUrlTests.cs`, `SettingShapesTests.cs`, `AttachRunTests.cs` (`NoValue` `:58`), `ExtractCommandTests.cs`
  (`ScanFixture`), `ExtractInvariantTests.cs:250-260`;
- #557, body and every comment (`gh issue view 557 --comments`). The owner's decisions are in the comments.

**How to work.**
- Item 0 first. Then one commit per item, test first: write the test, run it and quote the failure, then write the code.
  A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the
  evidence.
- Do a break-it-once check per key test: name in the commit message the line you changed and the test that failed.
- Run `./runtests.sh --unit` after each item, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never
  sleep.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit explicit paths. No push, merge or
  rebase.
- `TswapTests/Docs/SpellingTests.cs` scans `.cs` and `.yaml` files: write UK spellings in every fixture and comment.
- Stop and report when the brief can't be built as written.

**Existing tests.**
- Only items 1, 2 and 11 change outcomes that existing tests pin (see "Existing assertions that change", under item 1).
- In each commit message, list every assertion you changed: file:line, old → new, and which rule of this brief moved it.
- A changed assertion that doesn't fall in a category this brief names is a stop-and-report.

## No value is ever printed (applies to every item)

- No new text contains a scanned value or any part of one: report line, prompt, note, `--json` field, error or
  exception message.
- No length is printed anywhere (it leaks a secret's length).
- Items, suggestions and notes name only file, line, column, key path, document, duplicate, action, reason, shape, ID,
  and secret or target name, as today.
- An ID is a hash of the location, never of the value (item 10).
- A location the user types (`--convert`) is printed back only through the redaction rules. If any part of it holds a
  stored or planned value, it is replaced by `(location not shown: it holds a secret value)`.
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
  - every reference of item 2, every placeholder of item 5, and the `## @param` and `## ref:` comments;
  - an example PEM header block (`## -----BEGIN RSA PRIVATE KEY-----`, `## ...`, `## -----END RSA PRIVATE KEY-----`);
  - two settings beside secrets: `auth.generic_oauth.token_url: https://idp.example.com/oauth2/token` beside
    `client_secret`, and `smtp.port: 587` beside `smtp.password`.
- **Plus exactly five fixture secrets** at known locations, each a unique marker:
  - `auth.postgresPassword`;
  - `grafana.ini.database.password`;
  - `alertmanager.config.global.smtp_auth_password`;
  - a kubeconfig-style `client-key-data`, the base64 of a fixture PEM private key built in code, its encoding holding a
    `/`;
  - an `apiToken` with a `ghp_` fixture built in code.
- The test copies the six files into a `ScanFixture` root, runs `extract --dry-run --json`, and asserts:
  - exactly 5 converted;
  - 0 suspicious and 0 left in place;
  - exit 0;
  - exactly 2 entries in `possiblySettings`;
  - `NoValue` over stdout, stderr and JSON for all five markers.

**Baseline.** Before any other item, run this test at cbcc4e2 (it fails) and quote the converted, suspicious, left in
place and possiblySettings counts in item 0's commit. Commit the test with `[Fact(Skip = "B5b: green after item 9")]`.
Item 9 removes the skip.

## Item 1: setting-shaped values are suggested, not stored (finding 9, owner decision on C1)

**Design: a new outcome, `ItemAction.Setting`.**
- Add `Setting` to `ItemAction` (`Detection.cs:30`): a value kept in place because it is a setting.
  - It is an item (`IsItem`), so `Collect` passes it on unchanged and `SettingShapes` sees it.
  - It is **not stored**: `Judgement.Stored` (`:61`) is false for it, so it gets no name and no planned value.
  - It is never a converted, left-in-place or suspicious item: it changes no count and no exit code.
- Add an init property `Judgement.StoredOutcome` (`Judgement?`). For a `Setting` judgement it holds the full judgement
  the scalar would have had without this rule. Items 10 and 11 use it.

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
- **B5a coordination (for the owner):** B5a's D2 makes "secret members" every `IsItem` value. It must exclude
  `Action is ItemAction.Setting`. Raise this in the report; don't edit B5a's files.
- Kubernetes Secrets: a `stringData`/`data` value has a Kubernetes hit, so it is never K-only and is stored as today.

**Run-wide demotion (fail-closed).** The new private method `SettingsAndConvert(judged, vault, request)`, called on the
new line after `ExtractScan.cs:219`, runs first. Every `Setting` judgement goes back to its `StoredOutcome` when any of
these holds:
- its value, or one of its `ValueShapes.Copies`, holds a stored vault value (`FieldSecretCheck.Refusal` against
  `vault.Index`, as `NeverSuggest` `:240` does);
- it holds, or equals, a value this run stores or flags. Take those values from the judged scalars: stored judgements'
  stored values, and suspicious values. Check with an in-process fingerprint index, as `SettingShapes.ContainsAny`
  does;
- any segment of its key path, or `AttachFieldName(lastKey)`, holds such a value or a stored vault value.

Put the predicates in `SettingShapes` as one internal static method shared with `NeverSuggest`, so the two can't drift.
A demoted value is stored. It doesn't feed this run's F pass (that has run); its repeats are caught by `ElsewhereScan`
through the planned matcher.

**What `SettingShapes` does with it** (`SettingShapes.cs`):
- `CandidateOf` (`:220-228`) takes **only** `item.Action is ItemAction.Setting` items, and uses the item's
  `StoredOutcome` for the hit and row checks. A stored item is never a candidate again.
- `NeverSuggest` stays as the last gate. A `Setting` item it still rejects (e.g. through an N whole-token redaction) is
  still listed, with its ID and the note `(no rule can be printed for this location)` in place of the rule line.
- **Every `Setting` item gets a suggestion**, with or without targets:
  - with targets: the line and the `rule add attach-setting` line, as today;
  - without targets: the line and the note `(no secret beside it to attach to)`.

  Nothing extract decides not to store under a key word is hidden.
- `LocationVerdict` (`:382-392`):
  - `item.Action is ItemAction.Setting` passes to the targets check;
  - an item with `Judgement.Forced` (item 10) gives the new reason `convert-option`;
  - otherwise the existing reasons apply, unchanged.

  `rule add attach-setting` and `Verdicts` use it as they do today.
- `AttachTentatively` (`ExtractScan.cs:416-442`) works on a `Setting` item unchanged: its `ProvisionalName` holds the
  `Setting` judgement.
  - `AttachFields.Revert` (`:177-185`) returns it to `Setting`, which is not stored: the value stays in the file, as it
    would have.
  - **A revert with note `field-skipped-secret` of a `Setting` item is an internal error.** Throw
    `InvalidOperationException`; the run stops before any write. Demotion makes it unreachable. Pin that with a test
    through a seam.

**The report** (`ExtractReportTemplates.cs:66-70`, `ExtractCommand.cs:519-530`, `:711-713`):
- **Heading:** `"Possibly settings (left in the file, not stored as secrets; convert any of them with --convert, or keep it beside its secret with the rule shown):"`.
- **`SettingLine`** becomes `"  <x> line <n>: <x> [<x>] ({0})"`: file, line, location key, the suggestion's ID
  (item 10) and the shape. There is no `-> <name>`: nothing is stored.
- The rule line is unchanged. New lines beside it:
  - `NoTargetLine` = `"    (no secret beside it to attach to)"`;
  - `ConvertLine` = `"    store it as a secret instead: --convert <x>"`, the ID.
- **JSON:** `ExtractSettingJson` gains `string Id` and a `string? Convert` (the same option text). `Name` becomes the
  nearest target's name, or `null` when there is none. Keep the member, nullable.
- `Setting` items are not item lines (`ExtractCommand.cs:496`: filter them out of `items`) and are not in `--json`
  `items` (`:681-683`: `continue` for them). They appear only under the settings block.
- The summary is unchanged.

**Tests** (new `SettingNotStoredTests.cs`; `ScanFixture`, dry run, `--json`):
- **Not stored, one suggestion each:**
  - `client_secret: <marker>` beside `token_url: https://idp.example.com/oauth2/token` → 1 converted, 1 suggestion
    (`url`), exit 0, `token_url` not in `items`;
  - `token_ttl: 300` → suggestion (`number`);
  - `token_type: bearer` → suggestion (`identifier`);
  - `auth_host: idp.example.com` → suggestion (`host`);
  - `token_uri: https://oauth2.googleapis.com/token` with no secret beside it → 0 items, 1 suggestion with the no-target
    note, exit 0.
- **Stored as today:**
  - `token_url: https://idp.example.com/cb?t=abc` (`?` is not a setting shape) → converted;
  - `token_url: https://idp.example.com/cb#frag` → converted;
  - `token_url: https://user@idp.example.com/token` → converted;
  - `token_ttl: <24-character random fixture>` (`LooksRandom`) → converted;
  - `pin_length: 6` (a `PinWords` segment) → converted;
  - `webhook_url: https://chat.internal/incoming/x` → converted (a C trigger, not K-only).
- **Demotion:** a vault holding value `secretword`, and `token_url: https://idp.example.com/secretword` → converted;
  `auth_host: <value equal to a planned secret in the same file>` → converted (F).
- **Real run:**
  - the file keeps `token_url` byte-identical;
  - the vault gains only the `client_secret` record;
  - with an attach entry at `token_url` whose MAC matches, it is attached as a field (as `AttachRunTests` does today);
  - with a MAC that differs, `value-changed`, and the value stays in the file, not stored.
- `NoValue` on every row.

**Break-it-once:**
- drop the `Setting` branch in `Judge`; the `token_url` row must fail (converted);
- drop the vault containment check from demotion; the `secretword` row must fail.

**Existing assertions that change** (item 1). Expected categories; list every one in the commit:
1. `SettingShapesTests.cs`: rows that assert a setting-shaped K value is converted, or suggested with its own name
   (e.g. the `token_url` rows `:41-47`, `password_length: 12` `:54`, `token_type: bearer` `:56`). Now: not stored,
   suggested, `name` = target. `AFallbackSuspiciousValue_IsNeverSuggested` (`:152`) keeps its assertion.
2. Attach tests (`AttachRunTests`, `AttachReportTests`, `AttachFieldsTests`, `AttachLocationReadTests`,
   `AttachRuleAddTests`, `AttachRuleMoveTests`, `ExtractRealRunTests.cs:132`, `ExtractJsonRealRunTests.cs:296-430`):
   - an assertion that the setting is converted or stored when no entry attaches it (absent, `value-changed`,
     reverted). Now it stays in the file, not stored;
   - converted counts and summary numbers that counted it;
   - the settings heading text and `SettingLine` shape.

   Attached outcomes themselves must not change.
3. `ExtractInvariantTests.cs:257` (`token_url` planted as `converted`) and the real-run invariant floors that count
   `token_url` (`ExtractRealRunInvariantTests.cs:369-375`, `ExtractJsonRealRunInvariantTests.cs` where it counts them).
   Plant it as a setting.
4. `EndToEndTests.cs` tests using `AttachChart` (`:2997`): the same categories as 2.

Any other changed assertion is a stop-and-report.

**Design doc:** in the settings section (`:690` on), "suggest-only" becomes "suggested and not stored". Add
`ItemAction.Setting`, demotion and the report lines.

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
- Add `method`, `scheme`, `provider` and `prefix` to `BuiltInLastWords` (none is a `SettingWords` entry). Don't add any
  `SettingWords` entry: `type`, `kind`, `mode`, `format`, `version` and `algorithm` keys are item 1's settings.
- `secretType: kubernetes.io/tls`: the last word `type` is a setting word, and the value gets a shape. Add
  `"kubernetes-type"` to `SettingShapes.Shape`: the value matches `\Akubernetes\.io/[a-z0-9]+(?:[-.][a-z0-9]+)*\z`, or is
  `Opaque`. It is then a setting (item 1), not stored, and suggested.

**Tests** (new `ReferenceTests.cs`, `JudgeYaml` rows; settings rows via the command):
- **Silent:**
  - `adminPasswordKey: postgres-password`, `userPasswordKey: password`, `keyPasswordSecretKey: key-password`,
    `hostedGrafanaIdSecretKey: grafana-id`;
  - `privateKeySecret: my-secret`, `secret: ca-certs-secret`, `tlsSecret: web-tls`;
  - `authMethod: md5`, `tokenProvider: vault`, `secretPrefix: myapp`.
- **Setting:** `secretType: kubernetes.io/tls` → `Setting`.
- **Converted:**
  - `secretKey: minio-secret-123`, `minioSecretKey: minio-secret-123`, `jwtSecretKey: correct-horse-battery-staple`;
  - `adminPasswordKey: S3cr3t!x`;
  - `jwtSecret: mysupersecret`, `secret: hunter2`, `clientSecret: my-secret`;
  - `privateKeySecret: hunter2-secret` (`hunter2` mixes letters and digits).
- **V keeps its outcome:** `userPasswordKey: ghp_abcdefghijkl` (reference-shaped, with a V hit) → converted.

**Break-it-once:**
- make `IsReferenceShaped` always true; `adminPasswordKey: S3cr3t!x` and `privateKeySecret: hunter2-secret` must fail;
- drop the "word before `secret`" list; `minioSecretKey: minio-secret-123` must fail.

## Item 3: the C fallback looks at the last key only, with whole capability words (finding 12)

**Design.**
- `CapabilityUrls.FallbackWords`, compared as whole words of the **last key** (D3's `Words`), each also with one `s`
  added: `hook`, `webhook`, `callback`, `topic`, `invite`, `share`, `presign`, `presigned`, `signature`, `capability`.
- The fallback fires only when the last key has one of these words **and** the value is a string scalar
  (`IsStringScalar`) holding no white space.
- Triggers 1 to 3 are unchanged. Trigger 3 keeps the path-wide `HasCapabilityWord` and the full `CapabilityStems`; it
  needs a URL-shaped value, which is the fail-closed side.
- **`CellOf` is unchanged.** `(BuiltInExclusion, Fallback)` stays suspicious, so `webhook_path: /services/T000/B000/XXX`
  (last word `path`) stays suspicious (GLM r1 C2).

**Tests** (`CapabilityUrlTests.cs`, new theory `Fallback_LastKeyOnly`):
- **Silent:**
  - `securityContext:\n  capabilities:\n    drop: ["ALL"]\n`;
  - `notifications:\n  logFormat: text\n`;
  - `sharding:\n  mode: replicaset\n`;
  - `webhook:\n  replicas: x2\n`;
  - `signing:\n  enabled: yes-please\n`;
  - `trigger: on_push\n`;
  - `helm.sh/hook: post-install, pre-upgrade\n` (white space).
- **Suspicious:**
  - `topic: my-private-topic\n`;
  - `webhook_path: /services/T000/B000/XXX\n`;
  - `webhook_name: my-hook\n` (built-in row, unchanged);
  - `slackWebhook: T000B000XXXX\n`;
  - `invite_code: a1b2c3d4\n`;
  - `alerts:\n  topics:\n    - team-alerts-7f3a\n`.
- **Unchanged:** `Triggers`, `Converted` (all 18 rows), `TheResidual_NoItem`, `Fallback_IsSuspicious`,
  `TypedValues_NoItem`, `OperatorExclusions`, `ValueExclusion_SilencesTheFallback`.

**Break-it-once:** go back to `HasCapabilityWord(s.Path)` for the fallback; the `capabilities.drop` and
`notifications.logFormat` rows must fail.

**Design doc:** in `:556-612`, the fallback paragraph, the capability-words bullet (trigger 3 keeps its list) and the
cost bullet `:603-605`. In the precedence table, `(BuiltInExclusion, C fallback)` stays suspicious, unchanged.

## Item 4: label and annotation keys are not key-word matched (finding 7, and 4's annotation case)

**Design.**
- A value scalar is a **metadata entry** when its parent key's last word is `labels` or `annotations`.
- **Finding the parent key.** Walk `s.Path` from the end, skipping index segments, to the scalar's own key segment (the
  one `LastKey` returns). From that segment's `Parent`, skip index segments again to the next key segment. If there is
  none, or that segment is complex, an alias or undecodable, it is not a metadata entry.
  - `metadata.labels.app`, `podLabels.x`, `commonAnnotations.y`, `ingress.annotations.z` and
    `metadata.annotations.list[0]` are metadata entries. The last one's own key is `list`, whose parent is
    `annotations`.
- For a metadata entry, K is not applied, neither by the last key nor by `PairName`, and neither is the C fallback.
- V, F, entropy, the Kubernetes data rule and C triggers 1 to 3 still apply.

**Tests:**
- **Silent:**
  - `metadata:\n  labels:\n    argocd.argoproj.io/secret-type: repository\n`;
  - `ingress:\n  annotations:\n    nginx.ingress.kubernetes.io/auth-url: "https://auth.example.com/oauth2/auth"\n`.
- **Command test (dry run), flow form:**
  `podAnnotations: {vault.hashicorp.com/agent-inject-secret-db: "database/creds/app"}` → no item, exit 0. Today it is
  left in place, exit 3; its key ends in no excluded or setting word, so only this item silences it (GLM r1 I1).
- **Converted:**
  - `metadata:\n  annotations:\n    note: <ghp_ fixture>\n` (V);
  - `annotations:\n  hook: https://hooks.slack.com/services/T/B/X\n` (C trigger 1).

**Break-it-once:** remove the metadata-entry check; the flow-form command test must fail with exit 3.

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

**`user: guest`** in the owner's scan: at cbcc4e2 the only ways to store it are F (a sibling `password: guest`) and a
Kubernetes Secret's data (GLM r1 I11). Nothing to build here; item 0's corpus pins the F case through item 7.

**Tests** (new `PlaceholderTests.cs`, `JudgeYaml` rows):
- **Silent**, each under `password:`, `apiToken:` and `cookieSecret:`:
  - `XXXXXXXXXXXXXXXX`, `********`, `<REQUIRED>`, `YourPingdomApiToken`, `your-api-key`, `YOUR_API_KEY`, `changeme`,
    `CHANGE_ME`, `none`, `required`, `plain`;
  - `auth: none`, `auth_method: plain`, `sslClientAuth: required`;
  - `numTokens: 256`, `maxTokens: 4096`.
- **Converted:**
  - `password: 0000`, `password: secret_pw`, `password: yourock12`, `password: YOURPASSWORD123`, `password: X1X1X1X1`,
    `password: XXxx`;
  - `password: changeme2024`, `apiKey: your_aB3dE6gH9jK2mN5pQ8rS`, `password: "<aB3dE6gH9jK2mN5pQ8rS>"`;
  - `pin: 1234`, `otp: 123456`.
- **Kubernetes Secret:** `kind: Secret` / `stringData:\n  password: "<REQUIRED>"` → stored as today (a Kubernetes hit).
- **Entropy:** `apiKey: <a 24-character high-entropy fixture>` → suspicious or converted exactly as today.

**Break-it-once:**
- drop the delimiter or upper-case check after `your` (any value starting `your` matches); `yourock12` must fail;
- allow `YOUR` + upper-case; `YOURPASSWORD123` must fail;
- drop the quantity-word condition; `pin: 1234` must fail.

## Item 6: a kubeconfig private key is caught (finding 6)

**Design.**
- Add `key data` to `BuiltInPairs` (`KeyWords.cs:16-20`). `public-key-data` then also hits K; that is accepted,
  fail-closed.
- **A base64 PEM view, in `ValueShapes.Hits` only.** Not in `Matches`, which `JudgeComment` calls (`Detection.cs:250`,
  `:259`), and not in `Copies`. It runs for value scalars only: `JudgeKey` also calls `Hits`, so pass a flag, or add
  `HitsValue` and call it from `HitsOf` (`Detection.cs:127`).
  - The value is 40 or more characters of either standard base64 (`[A-Za-z0-9+/]`) or URL-safe base64
    (`[A-Za-z0-9_-]`), never both alphabets.
  - Padding is optional, but if present it is correct; `length % 4 == 1` is rejected; there is no white space.
  - Decode it without throwing. If the bytes are valid UTF-8 and `Pem` finds a private key in them, that is a V hit
    whose match is the whole raw value.
- `BuiltInKind` (`ValueShapes.cs:168-182`) checks the same view, so the record's kind is `private-key`.
- `client-certificate-data` and `certificate-authority-data` stay silent: `certificate data` is not a pair, and the
  decoded text holds a CERTIFICATE label.

**Tests:**
- **Converted:**
  - `client-key-data: <base64 of a fixture PEM private key, encoding holds "/">`;
  - the same value under `blob:` (V, no K);
  - `client-key-data: <marker, no PEM>` → converted by K. Assert `j.Hits.HasFlag(RuleHits.K)`.
- **Silent:**
  - `client-certificate-data: <base64 of a fixture CERTIFICATE PEM>`;
  - `blob: <base64 of 60 bytes of fixture text>`;
  - `blob: <base64 with mixed alphabets>`.
- **Comment:** `# <base64 of a fixture PEM private key>` → no suspicious comment from this view (comments unchanged).
- The PEM is built in code from a fixed byte pattern.

**Break-it-once:**
- remove `key data`; the `<marker, no PEM>` row must fail;
- remove the base64 view; the `blob:` PEM row must fail.

## Item 7: no new `elsewhere` cascade from common words (finding 13, first half)

**Design.** No change to `ElsewhereScan`. Pin that the cascade has gone, with one YAML file:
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
    a tab. `ScannedComment` has no inline flag; this is how to tell.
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
  - the same block indented two spaces under a key.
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

## Item 9: the corpus is green

Remove item 0's `Skip`. The test must pass:
- 5 converted;
- 0 suspicious, 0 left in place;
- 2 possiblySettings;
- exit 0.

Quote the counts and say which items moved which count since item 0's baseline.

## Item 10: suggestion IDs and `--convert` (owner, 2026-12-12)

**IDs.**
- Each suggestion has an ID: `s-` + the first 4 hex characters (lower case) of SHA-256 over the UTF-8 of
  `realPath + "\n" + KeyPathText.Canonical(path) + "\n" + document + "\n" + duplicate`.
  - It is never computed from the value.
  - No line, column or length is used.
- **Collisions.** When two suggestions of the run share a 4-hex ID, every suggestion in that collision group gets 8 hex
  characters instead (`s-3f9a01bc`). If 8 still collide (only through a test seam), use 16.
- Test seam: `SettingShapes.IdHashForTests` (`Func<string, byte[]>?`).
- **When IDs are computed.** Once, in `SettingsAndConvert`, over the `Setting` judgements after demotion and before any
  conversion. Carry them to `SettingShapes.Run` through the new argument at `ExtractScan.cs:363-364` (a
  `IReadOnlyDictionary<ScannedScalar, string>`). So a dry run and a real run over unchanged files print the same IDs,
  and converting one suggestion doesn't change the others' IDs.
- `ExtractSuggestion` gains `string Id` and `RedactedText? Convert` (the `--convert <id>` text).

**The option.**
- `--convert <value>`, repeatable, no sudo. Each value is either:
  - **a full location**, when it starts with `/`: one location in the attach grammar (`AttachEntry.Print`'s form,
    `<file>#<key part>`), checked with `AttachEntry.LocationReason`;
  - **`all`**, alone: every suggestion of this run;
  - **IDs**: split on commas and runs of spaces or tabs, empties ignored (`s-3f9a,s-0b12`, `"s-3f9a s-0b12"`).
- `all` mixed with anything else is a usage error. The same ID or location twice is ignored.
- `ExtractRequest` gains `IReadOnlyList<string> Convert` (raw values; parsing lives in `SettingShapes`).
- **Resolving**, in `SettingsAndConvert`, after the IDs:
  - an ID must name a suggestion of this run;
  - a full location must name a value scalar the scan read (`SettingShapes.ScalarAt` over the entry whose `RealPath`
    is the file) that holds no marker (`HoldsMarker`). It may be any value scalar: silent, suspicious, setting or
    already stored. Adding protection is the safe direction.
- **Errors**, thrown as `TswapException`, exit 1, before anything is written (the vault write comes after the scan):
  - `--convert: no suggestion has the ID <id> in this run (an ID changes when the file or key path changes; run extract --dry-run to see the current IDs)`;
  - `--convert: <location> names no value in the files read`;
  - `--convert: <location> holds a tswap marker already`.

  An ID is safe to print. A location goes through the rule in "No value is ever printed".
- **Applying.** A matched scalar's judgement becomes:
  - for a `Setting` judgement, its `StoredOutcome`;
  - otherwise `Detection.ForceConvert(scalar, context, current)`, a new public method. It returns `current` when that is
    already stored. Otherwise: `Hits = current.Hits | RuleHits.K`, row None, cell Converted, and the action and reason
    from `Outcome` (so a flow or block position is still left in place, stored, exit 3).

  Both get the new init flag `Judgement.Forced = true`.
- A forced item is converted under the usual derived name. It is never a suggestion: `CandidateOf` takes only `Setting`
  items. An attach entry at the same location gives the note `convert-option`:
  - `NoteTexts["convert-option"]` = `"--convert stores the value there as a secret in this run"`;
  - the same text in `LocationRefusalTexts`.

  **`--convert` wins** for that run, and no field is written.
- `--dry-run --convert …` shows the converted items as `would convert`, with those suggestions gone.

**Text:** `HelpUsage` (`ExtractCommand.cs:17-18`) gains `[--convert <ids|all|location>]`. `docs/commands.md` (extract,
`:952` and the `:1253` section) documents IDs, the option, the prompt and the errors. The agent prompt
(`TswapCore/Prompt.cs:164`) lists no extract options, so it doesn't change.

**Tests** (new `ConvertTests.cs`; `ScanFixture`; a chart with `client_secret: <m1>`, `token_url: <setting>`,
`token_ttl: 300`, `topic: my-private-topic`, `image: nginx`):
- **IDs:**
  - stable across a dry run and a real run: the same IDs in text and `--json`;
  - the ID changes when the key path changes (`token_url` → `token_uri`), and not when only the line changes (a comment
    inserted above);
  - collision widening: the seam makes two locations collide on 4 hex characters → both get 8, the others keep 4.
- **Dry run:**
  - `--convert <token_url's id>` → `token_url` would be converted, 1 suggestion left (`token_ttl`), exit 0;
  - `--convert all` → both would be converted;
  - `--convert "<id1> <id2>"` and `--convert <id1>,<id2>` → the same.
- **Real run:** `--convert <token_url's id>` → stored under its derived name, a marker written, and
  `tswap run sha256sum {{@file}}` gives the original file's SHA-256 (fill round trip).
- **Full location:**
  - `--convert '<file>#image'` (a silent value) → converted;
  - `--convert '<file>#topic'` (suspicious) → converted.
- **Errors**, each exit 1, with the file's SHA-256 and the vault's record count unchanged:
  - unknown ID `s-0000`; a stale ID (the key renamed after the dry run);
  - a location naming nothing;
  - a location naming a marker;
  - `all` with an ID → usage error.
- **Attach:** an attach entry with a matching MAC at `token_url`, plus `--convert <its id>` → converted, the
  `convert-option` note, no field written.
- **Printing:** a location argument whose key part spells a stored value → the error prints
  `(location not shown: it holds a secret value)`.
- `NoValue` everywhere.

**Break-it-once:**
- drop `ForceConvert`'s application; the `#image` row must fail;
- drop the unknown-ID check; the `s-0000` row must fail (it must not exit 0);
- compute the ID from the value instead of the location; the "ID changes when only the line changes" row passes but the
  key-path row must fail.

## Item 11: choosing suggestions at a prompt (owner, 2026-12-12)

**When.** All of these hold:
- a real run (no `--dry-run`);
- no `--json` and no `--convert`;
- `ctx.Console.IsInputRedirected` and `IsOutputRedirected` are both false;
- the scan has at least one suggestion.

An agent or a pipe never sees the prompt.

**Where.** In `ExtractCommand.Scan`, after `ExtractScan.Run` (`:135`) and before `Render` and the vault write (`:139`,
`:149`).
1. Flush the held lines (`FlushAll`, as the dry-run path does at `:143`). If the held-output design (D1) can't take a
   flush here and the later ones in `AfterCommit`, stop and report.
2. Write the settings block (the same lines the report prints) to **stderr**, so stdout stays the report.
3. Write the question to stderr: `Convert any of these to secrets? IDs separated by spaces, 'all', or Enter for none: `.
4. Read one line with `ctx.Console.ReadLine()`.
5. Trim leading and trailing white space, then split on runs of spaces or tabs:
   - empty: none, so the run goes on as today;
   - `all`: every suggestion;
   - otherwise IDs. One unknown ID (or `all` mixed with IDs) asks again once:
     `Not an ID in this list: <id>. IDs separated by spaces, 'all', or Enter for none: `. A second bad line stops the run
     with exit 1, `No suggestion was converted; nothing was written.`, and nothing written.
6. With a selection, dispose the first result's `Planned` and run `ExtractScan.Run` again with `Convert` set to the
   chosen IDs. A file changed in between gives the stale-ID error, exit 1, nothing written. Then go on as today with the
   second result.
- End of input (`ReadLine` returns null) means none.
- Ctrl-C throws `OperationCanceledException`, as everywhere: nothing is written.

**Tests** (fake console, as `CommandContext` tests script input):
- the prompt accepts `s-aaaa s-bbbb` (with extra spaces and a tab) → both converted;
- `all` → every suggestion converted;
- an empty line → none, the run as today;
- end of input → none;
- `s-0000` then `s-aaaa` → converted after one re-ask;
- `s-0000` twice → exit 1, no file changed, the vault unchanged;
- **No prompt:**
  - stdin redirected → no prompt text in stderr, no `ReadLine` call (the fake console counts reads);
  - stdout redirected → the same;
  - `--json` on a terminal → the same;
  - `--convert` given → the same;
  - `--dry-run` → the same;
  - no suggestions → the same.
- `NoValue` over stdout and stderr in every row; the prompt text holds no value.

**Break-it-once:**
- drop the `IsInputRedirected` check; the stdin-redirected row must fail;
- drop the re-ask limit; the `s-0000`-twice row must fail (it must stop, not loop).

## Out of scope

- Naming (B5a), compose list form and embedded YAML (B5c), XML input (#558).
- Trigger 3, the capability-host list, `ElsewhereScan`'s matching, the operator rules file format.
- Judging documentation comments (`## @param`) differently, beyond item 8.
- A summary count for settings.

## For the owner after merge

- Rerun the public-chart scan in `~/rc040/pub` on the router VM, and post the before-and-after counts on #557.
- #552 section 3 now reads "change the value: `value-changed`, the value stays in the file and is suggested", not
  "stored".
- B5a's secret-member rule must exclude `ItemAction.Setting` (item 1).

## Amendment history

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
