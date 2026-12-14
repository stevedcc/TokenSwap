# Brief B5a: extract's secret names and key paths keep the key word (#557 findings 1, 2, 8)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4, gate for **v0.4.0-rc.2** (owner, 2026-12-10, on #557: "all of these go before rc.2"). One of three
briefs run in parallel on #557: **B5a** (this one: naming), **B5b** (detection noise: findings 4, 6, 7, 9-13) and
**B5c** (findings 3 and 5: compose list form, embedded YAML). Base **`origin/main` at cbcc4e2**; branch `brief/b5a`.
Every citation is at cbcc4e2.

**Merge order: B5b, then B5a, then B5c** (owner, 2026-12-12). B5a is built in parallel with B5b, but it lands after it.
- When `origin/main` has moved (at the start, or before Task 5), merge it into this branch with
  `git merge --no-edit origin/main`, run the suites again, and say so in the next commit message. A citation that no
  longer holds is then the merged code's.
- Never rebase. Accept needs your commits unchanged.

Owner goals (2026-12-12), which decide every trade-off below:
1. Users can take existing config files and import their secrets with `tswap extract`, and the names it gives are names
   a person would choose.
2. **Running extract on real configs never exposes a value**, dry run or real, so no secret ever needs burning because
   someone ran extract. In this brief that means a secret name, a printed key path or a report line never holds value
   text. Redaction is relaxed only for key segments that are ordinary key names. A segment whose text could itself be a
   value stays redacted.

Read AGENTS.md and CLAUDE.md first, then:
- issue #557, body and comments (`gh issue view 557 --comments`), findings 1, 2 and 8;
- `TswapCore/Extract/OutputRedaction.cs`, all of it. In particular:
  - the constructor `:101-112` and `Add` `:114-123`;
  - `Matches` `:156-170`, `MatchesMasked` `:173-190` and `Find` `:193-215`;
  - `KeyPath` `:258-302`, `Finish` `:314-322` and `NameParts` `:329-372`;
- `TswapCore/Extract/ExtractNaming.cs`, all of it (`Name` `:47-69`, `Shorten` `:72-87`, `Hash` `:90-91`);
- `TswapCore/Extract/KeyPathText.cs` (the canonical text, which is unchanged: duplicates are counted on it);
- `TswapCore/Extract/ExtractScan.cs`:
  - `Run`'s redaction and naming, `:220-286`: the S, N and raw lists `:221-223`, the `Collect` loop `:224-225`, the
    constructor call `:227`, `NameParts` `:272-274`, `Name` `:277-280`;
  - `Collect` `:547-592` (signature `:547`; how S and N are filled, `:564-580`);
  - `RawItem` `:453-461`;
- `TswapCore/Fingerprints/TokenBoundary.cs:36-40` (`IsWordChar`: letters, digits, `_` and `-` are word characters;
  `.` and `Break` are not);
- `TswapCore/Extract/Detection.cs`: `Judgement` (`Stored` `:61`, `IsItem` `:63`) `:57-67`, `HitsOf` `:118-137` (how
  `PairName` gives K, `:124`). Read it only: B5b owns this file;
- `TswapCore/Extract/YamlScalarReader.cs:325-348` and `JsonScalarReader.cs:296`: `PairName` is the value of a `name`
  or `key` sibling, set on a `value` scalar in the same mapping. Read only: no brief edits the readers;
- B5b's brief (`git show origin/brief/b5b:docs/briefs/b5b-extract-detection-noise.md`), item 1 only: its new
  `ItemAction.Setting` (Task 5 below);
- the tests:
  - `TswapTests/Extract/ExtractNamingTests.cs`, all of it;
  - `TswapTests/Extract/ExtractCommandTests.cs`: `ScanFixture` `:25`, `At`/`Row` `:392-407`, `OutputRule_KeyPaths`
    `:413-450`, `OutputRule_CaseAndNameForms` `:459-467`, `OutputRule_PerPart_ThenWhole` `:469-475`,
    `OutputRule_TheShorteningHash_IsNeverJudged` `:512-527`;
  - `TswapTests/Extract/ExtractInvariantTests.cs`: the generator's N-member plant `:232-238`, `CheckRecorded` (the
    I4 oracle) `:470-482`, I7 `:628-637`;
  - `TswapTests/EndToEndTests.cs:282-320`, the pair-name fixture;
- the docs: `docs/commands.md:1341-1343` ("Names") and `:1380-1387` ("No value is printed").

**How to work.**
- One commit per task, test first: write the task's tests, run them and quote the failures, then write the code. A
  test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the
  evidence.
- One break-it-once check per key test: the commit message names which line you changed and which test failed.
- `./runtests.sh --unit` after each task, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never
  sleep.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit explicit paths
  (`git commit -F msg -- <paths>`). No push and no rebase. The only merge is the merge of `origin/main` described
  above.
- Every new regular expression is anchored `\A…\z` (never `^…$`: in .NET `$` also matches before a trailing line
  feed) with `RegexOptions.CultureInvariant | RegexOptions.NonBacktracking`, as every regex in `TswapCore/Extract/` is.
- Fixture values are fake and obviously so (`zq9-fake-…`). An assertion over a key path or name that could hold a
  fixture value uses `Assert.True(expected == actual, "<case name>")`, never `Assert.Equal` (its failure message prints
  the actual text). `Assert.Equal` is fine only where both sides are ordinary key names.
- Stop and report when the brief can't be built as written.
- **No existing test's assertion changes except those listed under "Existing tests".** Any other is a stop and report.

## No value is ever printed

This brief changes what extract prints, so these rules bind every task. A reviewer checks each one.

- A key segment is printed as itself only when (a) it is an **ordinary key** (D1) and no *secret member* (D2) or
  stored vault value matches it, or (b) no member matches it at all, as today.
- A segment whose text could be a value stays redacted. That covers:
  - a key that equals or contains a value this run stores, leaves in place or flags as suspicious, by containment at any
    length, as today;
  - a key that itself hits V, entropy or F (such keys are S members already, `ExtractScan.cs:557-558`);
  - a key holding a stored vault value (`containsStored`);
  - a key that isn't letters-only (`hunter2`, `Pj4-YQ`, `db123`) and matches any member, as today.
- The re-check over the whole rendered component still runs for secret members across every segment, ordinary ones
  included. A secret split across two segments is still caught.
- A pair name (D3) goes into a name only under the same rule, and the positional form is used otherwise.
- A part cut by shortening (D4) is re-checked after the cut. A cut can create new token boundaries.
- `Judged`, `VaultName`, `Entry` and every other caller of `Matches` keep today's behaviour exactly. Only `KeyPath`
  and `NameParts` gain the relaxation.
- Each relaxation has a test showing that a value-shaped segment is still redacted, with its own break-it-once
  (Tasks 1-3).

The residuals this adds, documented in Task 4 (today's stay as listed at `docs/commands.md:1383-1387`):
1. **An ordinary key that spells a value tswap doesn't treat as secret.** The value is either undetected (no hit), or
   has a hit that is silenced (a value exclusion such as `${VAR}`, or a built-in or operator key exclusion: the quiet
   list). The value is made only of ASCII letters, with single `.`, `_` or `-` between runs, at most 40 characters,
   and a key's raw text **or its name form** (`NameForm`) spells it: it appears as a whole token inside a key segment
   (`grafana.ini` beside `nameOverride: grafana`), or the key's name form equals it (`DB.Password`, whose name form is
   `db-password`, beside `note: db-password`). That key is then printed as itself in the key path, and its name form
   in the secret's name: the second example's name is `r-db-password-password`, where today it is `r-key-password`.
2. **A pair name (D3)** is a `name:` or `key:` sibling, up to 64 characters of letters and digits with `.`, `_` or `-`
   between. When it is itself an undetected secret, it is printed in the secret's name. An example is a 19-character
   password with digits: below entropy's 20-character minimum, with no key word, beside a `value:` that is detected.
3. **A plain value spelled across two or more segments, where the span includes an ordinary segment.** D2's plain
   pass masks ordinary segments and the separators beside them, and doesn't run at all when every segment is ordinary.
   So the whole re-check no longer catches:
   - a mixed span: an undetected value such as `hunter2.password`, beside keys `hunter2` and `password`. `hunter2` is
     printed, where today the path is `[key]`;
   - an all-ordinary span: an undetected `db.pass` (or `db-pass`) beside keys `db` and `pass`. The path prints
     `db.pass` and the name holds `db-pass`, the value's text, where today they are `[key]` and `key`.

Each is an undetected or silenced value; none involves a value this run stores, flags or leaves in place, or a stored
vault value.

## What is wrong (evidence)

Reproduced on 2026-12-12 with the installed `tswap 0.4.0-rc.1` (`extract --dry-run --json`) on synthetic files with
fake values:

| Input | `keyPath` printed | `name` given |
|---|---|---|
| `chart/values.yaml`: `nameOverride: grafana`, `auth: {userPasswordKey: password, password: Zq8…}`, `grafana.ini: {database: {password: Zq8…}}` | `auth.[key]`, `[key].database.[key]` | `chart-values-auth-key`, `chart-values-key-database-key` |
| `compose.yaml`: `app.environment.DB_PASS: ${POSTGRES_PASSWORD}`, `db.environment.POSTGRES_PASSWORD: Zq8…` | `services.db.environment.[key]` | `compose-services-db-environment-key` |
| `env: [{name: DATABASE_URL, value: postgres://app:Zq8…@db:5432/app}]` | `env[0].value` | `chart-values-env-0-value` |
| `datasources.datasources.yaml.datasources[0].secureJsonData.basicAuthPassword: Zq8…` | (full path) | `chart-values-datasources-datasources-yaml-datasources-0-e8b18f49` |

**Cause of findings 1 and 8a (confirmed).** Every key segment is judged by `Matches` (`OutputRedaction.cs:280`,
`:346`). `Matches` finds two kinds of member:
- S, the value of every scalar with any hit, by containment at any length (`ExtractScan.cs:566-575`);
- N, the value of every scalar with no hit, as a whole token at any length (`:576-579`, `Find` `:209`).

So an ordinary value elsewhere in the file redacts every key that spells it:
- `nameOverride: grafana` is in N, and `grafana` is a whole token of `grafana.ini` (the `.` is a boundary). So
  `grafana.ini` prints as `[key]`.
- `${POSTGRES_PASSWORD}` under `DB_PASS` has a K hit but is a value exclusion. Its cell is Silent, so it is no item
  (`Detection.cs:154`, the value-exclusion row's K cell), but it is still in S. Its `NameForm` `postgres_password` equals the segment's, so
  `POSTGRES_PASSWORD` prints as `[key]`.
- `userPasswordKey: password` stores the word `password` (#557 finding 10, B5b's to fix), so `password` is in S and
  every key containing it is redacted.

Findings 1 and 8a are one bug. The issue's "secret names lose the key word" is this rule firing on ordinary words.

**Cause of finding 2 (confirmed).** The name is built from the path only (`ExtractScan.cs:274`). The reader already
records the sibling `name:`/`key:` as `PairName` (`YamlScalarReader.cs:333-346`, `JsonScalarReader.cs:296`), and K
uses it (`Detection.cs:124`), but naming ignores it.

**Cause of finding 8b (confirmed).** `Shorten` keeps the first 55 characters and appends `-<8 hex>`
(`ExtractNaming.cs:72-87`). The last key, which says what the secret is, is the part cut away.

## Design decisions

### D1. Ordinary key

`OutputRedaction.IsOrdinaryKey(string segmentText)` is true when the text matches
`\A[A-Za-z]+(?:[._-][A-Za-z]+)*\z` (ASCII letters, with single `.`, `_` or `-` between runs) **and** the text is at
most 40 characters long (owner decision 2026-12-12: the cap narrows the letters-only-passphrase residual; a longer key
is redacted as today). This is checked on the segment's raw text, before escaping or `NameForm`.
- Ordinary: a 40-letter key (40 `a`, the cap), `grafana.ini`, `POSTGRES_PASSWORD`, `basicAuthPassword`, `api-token`,
  `DB.Password`, `stringData`.
- Not ordinary:
  - a 41-letter key (41 `a`, over the cap);
  - `"hunter\n"` (a trailing line feed: the `\z` anchor);
  - `hunter2`, `db123`, `v3`, `oauth2`, `Pj4-YQ`;
  - `"ÄÖÜ"` (build it from code points in the test; never type a non-ASCII character into a source
    file);
  - `a b`, `db..x`, `-x`, the empty text.

A digit, a non-ASCII letter, a space or any other character makes a segment non-ordinary. It is then judged exactly as
today. Index segments, `[complex]`, `[alias]` and undecodable segments are unchanged.

### D2. Secret members and plain members

The members split in two:
- **Secret members** are what this run treats as secret. That means:
  - the value of every value scalar **with a hit** (`Hits` is not `None`) whose judgement `IsItem` (converted, left in
    place, suspicious or attached), with its `ValueShapes.Copies` and its decoded `data:` value (today's S additions at
    `ExtractScan.cs:568-574`);
  - every key text with a hit (`:557-558`);
  - every comment match text (`:587`);
  - the vault's stored values (`containsStored`).
- **Plain members** are the rest:
  - N, the value scalars with no hit (`Hits` is `None`), still matched as whole tokens. This is today's branch,
    `:576-579`, and it holds whatever the judgement's action is;
  - the new **quiet** list: values with a hit whose judgement is not an item (`!IsItem`, a Silent cell: value
    exclusions such as `${VAR}`, built-in and operator key exclusions). These are matched by containment, as S matches
    them today.

`Collect` decides on `Hits` first, as today. A value with a hit goes into S when `judgement.IsItem`, and into the new
quiet list otherwise, **together with the same additions S takes today** (`:568-574`): its `ValueShapes.Copies`, and
its decoded `data:` value when it has a Kubernetes hit under `data`. That case is reachable on a Silent scalar at
cbcc4e2: a plain `TRUE` under a Secret's `data` is a value exclusion (`PlainScalarTypes.IsNullOrBool`) whose strict
base64 decodes to valid UTF-8, so `Matches` would change if the quiet side dropped it. A value with no hit goes into N, as today, whatever its action.
- The constructor gains a fourth parameter, `IEnumerable<string>? quiet = null` (after `containsStored`, `:101`), and
  keeps S's meaning: secret members, matched by containment.
- Every member's forms (`Forms`, `NameForm`) are built as today. A form in both classes counts as secret.

**B5b's `ItemAction.Setting`** (B5b item 1: a setting-shaped value that is suggested, not stored) is an item with
`Hits` `None` by design. Under the rule above it lands in N and is never a secret member, so B5a's code needs no
reference to it and builds the same whether or not B5b has landed. A setting value such as `basic` or `required`
therefore never redacts an ordinary key that contains it. Task 5 pins this once B5b is on `origin/main`.

Matching:
- `Matches(component)` (used by `Judged`, `VaultName`, `SettingShapes`, `AttachFields` and the rest) checks every
  member as today: S and quiet by containment, N by token, plus `containsStored`. **This is unchanged behaviour.**
- In `KeyPath` and `NameParts`, a text segment for which `IsOrdinaryKey` is true is checked against secret members and
  `containsStored` only. A non-ordinary segment is checked with `Matches`, as today. The same applies to `NameParts`'
  second check on the part's `NameForm` (`:354`).
- The whole re-check (`MatchesMasked`, `:316`, `:369`) becomes two passes. Either pass hitting gives today's whole
  replacement (`[key]`, or the single `key` part).
  - **The secret pass:** secret members and `containsStored` over today's masked text, with every segment visible,
    ordinary ones included.
  - **The plain pass:** plain members over a second masked text, `plainMasked`, built alongside `masked`. It is built
    as follows:
    - Every character of an ordinary segment is `Break`. That includes the escape `\` that `KeyPath` writes inside one
      (`grafana\.ini`), and in `NameParts` the part's whole `NameForm` text.
    - A separator is `Break` unless the segments on **both** sides are non-ordinary text segments printed as
      themselves (`File`). The separator is the `Fixed` `.` in `KeyPath`, or the `-` in `NameParts`, the `-` before a
      D3 pair-name part included.
    - Generated text is `Break`, as in `masked`.
    - Every other character is as in `masked`.

    **When no non-ordinary `File` segment is left, the plain pass doesn't run.** That is only a shortcut: such a
    text is all `Break`.

    Why the separators: `-` is a word character to `TokenBoundary.IsWordChar` (`TokenBoundary.cs:36-40`), and `.` is
    a delimiter. A separator left visible between two masked segments would stand alone as a whole token. A plain
    value `-` (`args: ["-"]`) or `.` (`build: {context: .}`) would then match it and collapse the path or name.

Expected after D1 and D2:
- `grafana.ini` beside `nameOverride: grafana` prints as itself.
- `POSTGRES_PASSWORD` beside `DB_PASS: ${POSTGRES_PASSWORD}` prints as itself.
- `hunter2` beside `note: hunter2` stays `[key]`: not ordinary.
- `password` beside a stored value `password` stays `[key]`: a secret member. B5b's finding 10 stops storing
  `userPasswordKey: password`. B5a's tests don't depend on that.
- `services.db.environment.POSTGRES_PASSWORD` beside `args: ["-"]` keeps the name
  `compose-services-db-environment-postgres_password` (today's name too). Every segment is ordinary, so the plain pass
  doesn't run.
- The same path beside `build: {context: .}` prints as itself. Today it is `[key]`, because the `.` separators match the
  plain value `.`.

### D3. Names from the sibling `name:` or `key:` (finding 2)

`NameParts(KeyPath path, string? pairName = null)`. When all of these hold, the name uses the pair name instead of the
position:
1. `pairName` is not null, and the last segment is a text segment equal to `value` (`OrdinalIgnoreCase`, as the
   reader matches it);
2. `pairName` matches `\A[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*\z`, at most 64 characters. Digits are allowed
   here (`AWS_S3_BUCKET`, `OAUTH2_SECRET`): a `name:` value is a variable's name;
3. no secret member and no stored vault value matches `pairName` or its `NameForm`. The pair name's own scalar is
   normally an N member that equals it, which is why plain members are not checked here. A pair name whose own scalar
   has a hit (an entropy-shaped `name:`, say) is a secret member and fails this rule. `containsStored` is asked of the
   raw `pairName` as well as its `NameForm`. The vault's check is case-sensitive, so a mixed-case stored value inside
   the pair name is caught only on the raw text: the whole re-check sees the lower-cased `NameForm`.

The parts are then:
- the path without its last segment, and without the segment before that when it is an index;
- a `Fixed` `-`, **only when at least one part precedes it** (a root-level `{name: …, value: …}` or
  `[{name: …, value: …}]` has none);
- the pair name's `NameForm` as a `File` part.

The whole re-check (D2's two passes, the pair-name part counted as ordinary) runs over the result. If any condition
fails, or the re-check hits, the name is today's positional form, built exactly as now.

`ExtractScan.cs:274` passes `r.Scalar?.PairName`. The key-item branch (`:273`) passes null. The printed `keyPath`, the
`consumers` lines and the advice key are unchanged: only the name changes.

| Input (file) | Name |
|---|---|
| `deploy.yaml`: `spec.template.spec.containers[0].env[0]` = `{name: DATABASE_URL, value: postgres://app:zq9fakeC3@db:5432/app}` | `deploy-spec-template-spec-containers-0-env-database_url` (7 + 48 = 55 characters) |
| `app/values.yaml`: `extraEnvVars[0]` = `{name: SMTP_PASSWORD, value: zq9-fake-D4}` | `app-values-extraenvvars-smtp_password` |
| `svc.yaml`: `settings[1]` = `{key: api_token, value: zq9-fake-E5}` | `svc-settings-api_token` |
| `svc.yaml`: `x` = `{name: OAUTH2_SECRET, value: zq9-fake-G7}` (no index) | `svc-x-oauth2_secret` |
| `svc.yaml`: `password: OAUTH_TOKEN_X` (stored), then `env[0]` = `{name: OAUTH_TOKEN_X, value: zq9-fake-H8}` | `svc-env-0-value` (rule 3) |
| `svc.yaml`: `env[0]` = `{name: token_aB3dE6gH9jK2mN5pQ8rS, value: zq9-fake-J9}` (the name hits entropy, so it is a suspicious item and a secret member; the value has K through the pair name's `token`) | `svc-env-0-value` (rule 3) |
| `svc.yaml`: `env[0]` = `{name: "db pass", value: postgres://app:zq9fakeK1@db:5432/app}` (the value hits V) | `svc-env-0-value` (rule 2) |
| `svc.yaml`, vault holds `MySec999`: `env[0]` = `{name: MySec999_TOKEN, value: zq9-fake-M2}` | `svc-env-0-value` (rule 3, the raw `containsStored` check) |
| `svc.yaml`: root mapping `{name: API_TOKEN, value: zq9-fake-N3}` | `svc-api_token` (no leading `-` before the pair name) |

Two entries with the same pair name in one list get `-2` from the existing collision loop (`ExtractScan.cs:277-280`).

### D4. Shortening keeps the last key (finding 8b)

The limit stays 64 (`Validation.cs:132`). Definitions:
- `P` is the prefix part plus `-docN` when present.
- `K` is the key-derived parts, in order. A part is one `NameParts` entry (a segment's `NameForm`, an index's number,
  `key` or `x`) and is never split, except by rule 3 below.
  - An **index part** is the number `NameParts` writes for an index segment: a `Generated` part.
  - A mapping key `"0"` gives a `File` part `0`, which is not an index part.
- `L` is the last part of `K` that is not an index part.
- `C` is `""` or `-N` (the collision suffix).
- `H` is today's 8 hex digits of SHA-256 over the whole unshortened name, `C` included (`Hash`, `:90`).
- The whole name is `P + "-" + join("-", K) + C`. When it is at most 64 characters it is unchanged.

Otherwise, when `K` holds at least one non-index part:
1. `T` is the longest run of whole parts taken from the right of `K` with `|P| + 1 + 8 + 1 + |T| + |C| ≤ 64` (the
   `-` between parts counted). Index parts at the start of `T` are then dropped.
2. If `T` is empty:
   - `K'` is `K` up to and including `L` (the index parts after `L` are dropped);
   - `P` is cut from its right to `P' = P[..min(|P|, max(12, 64 - 10 - |C| - |L|))]`, with a trailing `-` trimmed;
   - step 1 runs again over `K'` with `P'`.

   Whenever `|P'| + 10 + |C| + |L| ≤ 64`, this gives a non-empty `T` ending in `L`.
3. Only if `T` is still empty, which happens exactly when `|L| > 64 - 10 - |C| - |P'|` (then `|P'|` is at most 12, so
   the budget is at least `42 - |C|`):
   - `T` is the last `64 - 10 - |C| - |P'|` characters of `L`, with leading `-` and `_` trimmed;
   - if the cut text then matches under `Matches` (the full check, not the relaxed one), `T` is `key`;
   - if it is empty, `T` is `x`.
4. The name is `P' + "-" + H + "-" + T + C`. `P'` is `P` when step 2 didn't run.

When `K` is empty, or holds only index parts (a long `--prefix`; a root-level sequence or array):
- the name is `P[..min(|P|, 64 - 9 - |C|)]`, with a trailing `-` trimmed, then `"-" + H + C`. The `min` matters:
  with only index parts, `P` can be short while the whole name is over 64 (a deep root-level sequence), and
  `P[..(64 - 9 - |C|)]` alone would throw `ArgumentOutOfRangeException`.

`Name` gains a fifth parameter, `OutputRedaction? redaction = null` (null means `OutputRedaction.Empty`), for rule 3.
`ExtractScan.cs:279` passes `redaction`.

Part kinds when shortened:
- `P'` is one `Path` part, `-docN` included. Unshortened, `-docN` is `Fixed` plus `Generated`. As one `Path` part it is
  printed as it is, which is safe: `docN` is text tswap generates.
- `H` is `Generated`.
- The parts of `T` keep their kinds, except rule 3's `key` and `x` replacements, which are `Generated` (as
  `NameParts` writes them, `OutputRedaction.cs:351`, `:356`).

The arithmetic, one example per rule:
- **Rule 1.** `grafana/values.yaml`,
  `datasources.datasources\.yaml.datasources[0].secureJsonData.basicAuthPassword`:
  - The whole name is
    `grafana-values-datasources-datasources-yaml-datasources-0-securejsondata-basicauthpassword`, 14 + 12 + 17 + 12 + 2
    + 15 + 18 = 90 characters.
  - The budget for `T` is 64 - 14 - 10 = 40. Taking parts from the right: 17 (`basicauthpassword`), 32
    (`securejsondata-…`), 34 (`0-…`), then 46 > 40, so stop. The leading `0` is dropped, leaving
    `T = securejsondata-basicauthpassword` (32).
  - The name is `grafana-values-<H>-securejsondata-basicauthpassword`, 14 + 1 + 8 + 1 + 32 = 56 characters.
- **Rule 3.** `db.yaml`, one key of 100 `a`:
  - The budget is 64 - 2 - 10 = 52 < 100. Rule 2 gives `P' = db` (min(2, max(12, -46))).
  - `T` is the last 52 `a`, so the name is `db-<H>-aaaa…` (52 `a`), 2 + 1 + 8 + 1 + 52 = 64 characters.
- **Rule 2.** `--prefix` of 60 `p`, key `password`:
  - The whole name is 60 + 1 + 8 = 69 characters. The budget is 64 - 60 - 10 = -6 < 8.
  - `P'` is the first min(60, max(12, 64 - 10 - 0 - 8 = 46)) = 46 `p`, so the name is 46 + 1 + 8 + 1 + 8 = 64
    characters.
- **Collision.** `db.yaml`, one key of 61 `b`, with collision 2:
  - The whole name is `db-` + 61 `b` + `-2`, 66 characters. The budget is 64 - 2 - 10 - 2 = 50 < 61, and `P'` is `db`.
  - The name is `db-<H>-` + the last 50 `b` + `-2`, 2 + 1 + 8 + 1 + 50 + 2 = 64 characters, with `H` over the
    66-character whole.
- **A trailing index (rule 2 with `K'`).** `--prefix` of 60 `p`, path `db[0]`, so `K` = `db`, `0`, with the
  redaction `n: ["db"]` (an ordinary key, so `NameParts` keeps `db`; the member makes rule 3's full re-check bite under
  the break-it-once):
  - The whole name is 60 + 1 + 2 + 1 + 1 = 65 characters. Step 1's budget is 64 - 60 - 10 = -6, so `T` is empty.
  - `L` is `db` and `K'` is `db`. `P'` is the first min(60, max(12, 64 - 10 - 0 - 2 = 52)) = 52 `p`.
  - Step 1 again, budget 64 - 52 - 10 = 2: `db` fits. The name is 52 `p` + `-<H>-db`, 52 + 1 + 8 + 1 + 2 = 64
    characters. In r1 this case came to 65 and threw in `Validation.ValidateName`.
  - Why `n: ["db"]`: with the index parts kept after `L` (Task 3's break-it-once), step 1 can't fit `db-0`, so rule 3
    cuts `L` = `db` and re-checks it with `Matches`. With no members the cut passes and the name is the same 64
    characters, so the mutation would go unseen. With `n: ["db"]` the cut becomes `key`: 52 `p` + `-<H>-key`, 65
    characters, and `ValidateName` throws.
- **Only index parts.** `--prefix` of 63 `p`, a root-level sequence, so `K` = `0`:
  - The whole name is 63 + 1 + 1 = 65 characters.
  - The name is the first 55 `p` + `-<H>`, 55 + 1 + 8 = 64 characters.
- **Only index parts, short prefix.** `db.yaml` holding 32 nested root-level sequences (`[[[…]]]`, within `MaxDepth`
  64), whose innermost scalar is an item, so `K` is 32 index parts `0`:
  - The whole name is `db` + 32 × `-0`, 2 + 64 = 66 characters.
  - The name is `db[..min(2, 55)]` + `-<H>` = `db-<H>`, 2 + 1 + 8 = 11 characters. Without the `min`, `"db"[..55]`
    throws.

## Tasks

### Task 1: ordinary keys and the two member classes (D1, D2)

Code: `OutputRedaction.cs` (`IsOrdinaryKey`, the member classes, `KeyPath`, `NameParts`, the two-pass re-check) and
`ExtractScan.cs` `:221-227` and `Collect` (`:547`, `:564-580`): the quiet list.

Tests, unit (`ExtractNamingTests.cs`, over `OutputRedaction` directly):
- **`IsOrdinaryKey`, a table:** every D1 example, both columns, including the 40-letter row (ordinary) and the
  41-letter row (not).
  - Break-it-once: remove the 40-character cap; the 41-letter row fails.
  - Break-it-once: anchor the pattern with `^…$`; the `"hunter\n"` row fails.
- **Relaxed:** with `n: ["grafana"]`, `KeyPath(P("grafana.ini", "database", "password"))` is
  `grafana\.ini.database.password`, and the name parts are `grafana-ini-database-password`. With `quiet:
  ["${POSTGRES_PASSWORD}"]`, `P("services", "db", "environment", "POSTGRES_PASSWORD")` prints as itself.
  - Break-it-once: make `IsOrdinaryKey` return false; both fail.
- **Separators (the plain pass, D2):**
  - with `n: ["-"]`, the name parts of `P("services", "db", "environment", "POSTGRES_PASSWORD")` are
    `services-db-environment-postgres_password`, as at cbcc4e2;
  - with `n: ["."]`, its `KeyPath` is `services.db.environment.POSTGRES_PASSWORD` (at cbcc4e2 it is `[key]`);
  - with `n: ["-"]`, the name parts of `P("services", "db1", "environment", "POSTGRES_PASSWORD")` are
    `services-db1-environment-postgres_password`. `db1` is non-ordinary, so the plain pass runs. The separators
    beside ordinary segments are masked, so `-` never stands alone;
  - with `n: ["a1.b2"]`, `KeyPath(P("a1", "b2", "password"))` is `[key]`: the separator between two non-ordinary
    segments stays visible.
  - Break-it-once: leave every separator visible in `plainMasked`; the `db1` row fails (`key`). The all-ordinary rows
    don't fail under this mutation, because the plain pass doesn't run for them.
  - The skip when no non-ordinary `File` segment is left only saves work: with the separators masked, the plain pass
    over such a path sees only `Break`. It has no break-it-once of its own.
  - Break-it-once: leave every separator visible **and** run the plain pass for all-ordinary paths; the `n: ["-"]` and
    `n: ["."]` rows fail. This is r1's design, which is the regression these rows pin.
- **The stated residuals, pinned (D2, residuals 1 and 3):**
  - with `n: ["db.pass"]`, `KeyPath(P("db", "pass"))` is `db.pass` (at cbcc4e2 `[key]`); with `n: ["db-pass"]`, the
    name parts of `P("db", "pass")` are `db-pass` (at cbcc4e2 `key`). Residual 3, all-ordinary span;
  - with `n: ["db-password"]`, the name parts of `P("DB.Password", "password")` are `db-password-password` (at
    cbcc4e2 `key-password`). Residual 1, the name-form case.
  - Break-it-once for the residual-3 rows: build the plain pass over `masked` (today's whole re-check, every segment
    and separator visible) and run it for every path. Both rows fail (`[key]`, `key`). Removing only the
    all-ordinary skip is **not** enough: the plain pass would then run over an all-`Break` text and still pass.
  - Break-it-once for the residual-1 row: leave `NameParts`' second check on the part's `NameForm` (`:354`)
    unrelaxed. The row fails (`key-password`). (That mutation also fails the `n: ["db-x"]` row below, which is why the
    relaxation is needed.)
- **Still redacted (the safety tests), each with `Assert.True`:**
  - `n: ["hunter2"]`, `P("hunter2", "password")` gives `[key].password`, and the name parts are `key-password`;
  - `n: ["zq9fakeTok"]`, `P("zq9fakeTok")` gives `[key]`;
  - `quiet: ["hunter2"]`, `P("db", "hunter2")` gives `db.[key]` (a quiet member still redacts a non-ordinary
    segment);
  - `s: ["password"]`, `P("auth", "password")` gives `auth.[key]` (a secret member still redacts an ordinary
    segment);
  - `s: ["grafana"]`, `P("grafana.ini")` gives `[key]` (containment);
  - `containsStored: t => t.Contains("grafana", OrdinalIgnoreCase)`, `P("grafana.ini")` gives `[key]`;
  - `s: ["db.password"]`, `P("db", "password")` gives `[key]` (the secret pass of the whole re-check sees ordinary
    segments);
  - `n: ["db-x"]`, `P("db-x")` prints as itself, but `n: ["db-x9"]`, `P("db-x9")` gives `[key]`.
  - Break-it-once: make ordinary segments skip secret members **in both the per-segment check and the secret pass of
    the whole re-check** (in the secret pass, mask them as the plain pass does). The `s: ["password"]` and
    `s: ["db.password"]` rows fail.
- **`Matches` unchanged:** for every member class, `Matches("grafana.ini")` gives the same answer as at cbcc4e2 (a
  table over n, quiet and s).
  - Break-it-once: route `Matches` through the ordinary path; the n and quiet rows fail.

Tests, through the command (a new file `TswapTests/Extract/ExtractNamingShapesTests.cs`, with `ScanFixture`, non-generic
stems or a named subfolder so the prefix is fixed):
- **Grafana:** `grafana/values.yaml` = `nameOverride: grafana\ngrafana.ini:\n  database:\n    password: zq9-fake-A1\n`
  gives keyPath `grafana\.ini.database.password` and name `grafana-values-grafana-ini-database-password`.
- **Compose:** `compose.yaml` = `services:\n  app:\n    environment:\n      DB_PASS: ${POSTGRES_PASSWORD}\n  db:\n
  environment:\n      POSTGRES_PASSWORD: zq9-fake-B2\n` gives keyPath
  `services.db.environment.POSTGRES_PASSWORD` and name `compose-services-db-environment-postgres_password`.
  - Break-it-once: put non-item hit values back into S in `Collect`; this row fails.
- **Separators, through the command:** `compose.yaml` = `services:\n  app:\n    args: ["-"]\n    build: {context: .}\n
  db:\n    environment:\n      POSTGRES_PASSWORD: zq9-fake-B3\n` gives keyPath
  `services.db.environment.POSTGRES_PASSWORD` and name `compose-services-db-environment-postgres_password`.
- **Safety, through the command:** `note: hunter2\nhunter2:\n  password: zq9\n` still gives `[key].password`
  (`OutputRule_KeyPaths` pins it too).

### Task 2: names from the pair name (D3)

Code: `NameParts(path, pairName)`, and `ExtractScan.cs:273-274`.

Tests (`ExtractNamingShapesTests.cs`): every row of D3's table except the `MySec999` row, as a YAML fixture through
the command. Add the `DATABASE_URL` row as JSON too (`deploy.json`, the same structure), since `JsonScalarReader` sets
`PairName` as well.
- Break-it-once: drop the index-segment removal; the `deploy` row fails (`…-env-0-database_url`).
- Break-it-once: always emit the `-` before the pair name; the root-mapping row fails (`svc--api_token`).
- **Safety:** the `OAUTH_TOKEN_X`, `token_aB3d…` and `"db pass"` rows give the positional name.
- **Safety, rule 3 on its own** (unit, `ExtractNamingTests.cs`):
  - The redaction is `new OutputRedaction([], ["MySec999_TOKEN"], t => t.Contains("MySec999", StringComparison.Ordinal))`.
    The stand-in vault check is case-sensitive, as the vault's is.
  - `NameParts(P("env", 0, "value"), "MySec999_TOKEN")` gives `env-0-value`.
  - Break-it-once: skip rule 3 (secret members and `containsStored` on the pair name). This row fails
    (`env-mysec999_token`): the whole re-check sees only the lower-cased form, which the case-sensitive check misses.
    The `OAUTH_TOKEN_X` row does **not** fail under this mutation, because the whole re-check catches it. That is
    expected.
- **Unchanged:** the keyPath of every row is the positional path (`env[0].value`, …). The `EndToEndTests.cs:313` pair
  fixture still asserts `("env[0].value", "converted", null)`.

### Task 3: shortening (D4)

Code: `ExtractNaming.Name` and `Shorten`, and `ExtractScan.cs:279`.

Tests (`ExtractNamingTests.cs`): every D4 example, with exact names (`H` computed in the test as `Over64…` does
today), each asserting length ≤ 64 and `Validation.ValidateName`.
- Break-it-once: drop the leading-index trim; the rule 1 example fails (`…-0-securejsondata-…`).
- The trailing-index row runs with `n: ["db"]`, as in D4.
- Break-it-once: in rule 2, keep the index parts after `L`; the trailing-index row fails (65 characters,
  `52 p + "-<H>-key"`, and `ValidateName` throws). Without `n: ["db"]` it would not fail; see D4.
- **The short-prefix only-index row** (`db.yaml`, 32 nested sequences) gives `db-<H>` (11 characters).
  - Break-it-once: drop the `min(|P|, …)`; the row throws `ArgumentOutOfRangeException`.
- Break-it-once: send only-index `K` down the not-empty branch; the only-index example fails.
- **Safety:** a rule 3 cut whose result is a whole-token N member gives `T = key`.
  - Under `db.yaml`, `n: ["secretword"]`, one key of 20 `x`, then 42 `_`, then `secretword` (72 characters, not
    ordinary: repeated `_` and over 40).
  - `NameParts` keeps it: `_` is a word character, so `secretword` is not a whole token inside it.
  - The budget is 64 - 10 - 0 - 2 = 52. The last 52 characters are 42 `_` + `secretword`, and trimming the leading
    `_` leaves `secretword`, the N member as a whole token. `T` must be `key`, so the name is `db-<H>-key`.
  - Break-it-once: drop the re-check; this row fails (`db-<H>-secretword`).
- **Collision:** the 61 `b` example ends `-2`. Two different long paths that end in the same last key get different
  names (the hashes differ).

### Task 4: docs (last)

- `docs/commands.md:1341-1343` ("Names"): say that a `value` with a sibling `name:` or `key:` is named after it (one
  sentence with the `DATABASE_URL` example), and that over 64 characters the name keeps the prefix and the last keys,
  with an 8-hex hash between them.
- `docs/commands.md:1380-1387` ("No value is printed"):
  - `:1381`: "a key, path part or name that holds a value with a hit" becomes "… that holds a value this run treats as
    secret (one it stores, leaves in place or flags, or a stored vault value)".
  - The "any other value of the file as a whole word" sentence gains the D1 exemption: "unless the key is an ordinary
    key name: at most 40 ASCII letters with single `.`, `_` or `-` between, such as `grafana.ini`".
  - Add the three residuals from "No value is ever printed" to the "What can still show" list, one sentence each,
    written from their full wording, not their labels:
    - the ordinary-key residual: an undetected or silenced value that a key's raw text or name form spells is
      printed as that key in the path and in the name;
    - the pair-name residual;
    - the cross-segment residual: a plain value spelled across segments, mixed or all ordinary (`db.pass` beside `db`
      and `pass`), is printed in the path and name.
  - B5b lands first and documents `--convert` and the setting outcome in the same section. If `:1381`'s text has
    moved or changed after merging `origin/main`, adapt the edit to the merged text and say so in the commit message.
- Nothing else. The design doc (`docs/design/2026-12-171-bootstrap-design.md`) is a record and isn't edited.

### Task 5: setting values never redact a key (after B5b is on `origin/main`)

This task runs only once B5b is on `origin/main`: its brief lands first. When you reach it:
- Merge `origin/main`. If `ItemAction.Setting` is not there yet, commit Tasks 1 to 4, stop and report "Task 5 waits
  for B5b". The controller resumes you once B5b lands.
- No code change is expected: D2 puts a no-hit value in N whatever its action.

Test (`ExtractNamingShapesTests.cs`, through the command):
- `app/values.yaml` = `auth:\n  token_type: basic\n  token: zq9-fake-P4\nbasicAuth:\n  password: zq9-fake-Q5\n`.
- `token_type: basic` is a setting under B5b item 1: a K-only value with the setting key `type` and the identifier
  shape `basic`, so it is suggested, not stored.
- The `basicAuth.password` item's keyPath is `basicAuth.password`, and its name is `app-values-basicauth-password`.
- Assert first that the `token_type` line is a setting, not converted. That needs B5b's report or `--json`. If its
  shape differs from what the test expects, adapt the reading, not the assertion.

Break-it-once: in `Collect`, put a value whose judgement `IsItem` into S even when it has no hit. The row fails
(`[key].password`): `basic` is contained in `basicAuth`.

## Existing tests

Each change below follows from D1 to D4; GLM r1 found 4-7 by running a faithful implementation against the suite. The
commit that makes each change names it. **Any other existing test that fails is a stop and report.**

Assertions that change:
1. `ExtractCommandTests.OutputRule_KeyPaths`, the row `note: db-password\nDB.Password:` (`:426`): the expected value
   becomes `DB\.Password.password` (D1: `DB.Password` is an ordinary key, and `db-password` is a plain member).
   The row asserts `.KeyPath` only (`:449`); its secret's name, not asserted there, becomes `r-db-password-password`
   (was `r-key-password`). That is residual 1's name-form case, pinned by Task 1's unit row; it needs the relaxed
   `NameForm` check at `:354` that D2 specifies.
2. `ExtractNamingTests.Over64_IsShortened_WithTheHash` (`:44-52`): the expected value becomes D4's rule 3 example.
3. `ExtractNamingTests.A64CharacterBase_PlusACollision_IsShortenedAgain` (`:55-63`): `EndsWith("-" + hash)` becomes
   D4's collision example (ends `-2`, `H` after the prefix).
4. `ExtractCommandTests.OutputRule_TheShorteningHash_IsNeverJudged` (`:519-521`): the two assertions become one,
   `Assert.Equal("r-1a2b3c4d-password", name)`. A length check beside it would be implied by the equality.
   - The key `segment` × 10 is 70 characters, over the cap, so it is not ordinary. It matches no member and stays
     whole.
   - D4 rule 1 keeps `password` after the hash. The test still proves that the hash `1a2b3c4d` is never judged against
     the S member `1a2b`.

Inputs that change, with assertions unchanged (they keep pinning a plain member redacting a **non-ordinary** segment):

5. `ExtractCommandTests.OutputRule_CaseAndNameForms` (`:465-466`): `db` becomes `db1`, both in `depends_on: [db1]` and
   in the `db1:` key. The expected `services.[key].environment.POSTGRES_PASSWORD` stays.
6. `ExtractCommandTests.OutputRule_PerPart_ThenWhole` (`:472`): `note: a.b` with `a:`/`b:` becomes `note: a1.b2` with
   `a1:`/`b2:`. The expected `[key]` stays: D2's plain pass keeps the separator between `a1` and `b2`.
7. `ExtractInvariantTests` generator (`:232`): the N-member plant `"w" + Random(r, "jkqxz", 4)` becomes
   `"w9" + Random(r, "jkqxz", 3)`. It is the same length, but no longer an ordinary key, so `CheckRecorded`
   (`:470-482`) and I7 (`:628-637`) hold unchanged. GLM r1 ran this change: all 437 files pass. r1's conditional
   oracle change is dropped.

Expected unchanged, checked by reading: every other row of `OutputRule_KeyPaths`. Each is a non-ordinary segment
(digits, non-ASCII, `%`, base64 forms), a secret-member case (`password: auth` with `auth:`, `pin: \u00E4\u00F6\u00FC`),
or an ordinary segment whose plain member is only glued inside it, never a whole token (`client_secret.password` with
`Secret`, `mysql_root_password.password` with `root`, `:422-423`). Also
`TheFixedFolder_TextReport`, whose line 11 is `pass_hunter2`, holding the stored value `hunter2`, and
`Names_CollisionsAndReuse`. If any of them would change, stop and report.

## Platforms

Text only. Every test runs in the unit suite on Linux, macOS and Windows. Fixtures use explicit `\n`, and report text
is compared after `.Replace("\r\n", "\n")`. No non-ASCII character is typed into a source file. Before each commit
run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'`; the expected result is no hit.

## File ownership

| File | B5a |
|---|---|
| `TswapCore/Extract/OutputRedaction.cs` | D1, D2, D3 (`NameParts`) |
| `TswapCore/Extract/ExtractNaming.cs` | D4 |
| `TswapCore/Extract/KeyPathText.cs` | unchanged (listed because B5a owns it) |
| `TswapCore/Extract/ExtractScan.cs` (shared) | only `:221-227` (the quiet list declared, passed to `Collect` and to the constructor), `Collect`'s signature `:547` and body `:564-580` (the quiet list), `:273-274` (pass `PairName`), `:279` (pass `redaction`) |
| `TswapTests/Extract/ExtractNamingTests.cs` | new tests; Existing tests 2 and 3 |
| `TswapTests/Extract/ExtractNamingShapesTests.cs` | new |
| `TswapTests/Extract/ExtractCommandTests.cs` | Existing tests 1, 4, 5 and 6 only |
| `TswapTests/Extract/ExtractInvariantTests.cs` | Existing tests 7 only (`:232`) |
| `docs/commands.md` | the paragraphs in Task 4 (`:1341-1343`, `:1380-1387`). B5b edits other paragraphs of the extract section and B5c `:1253-1340`; after B5b lands, adapt `:1381` to the merged text |

Shared `ExtractScan.cs` lines, as the three briefs state them at cbcc4e2:
- **B5b:** `:6-30`, `:134-138`, one new line after `:219`, a new method after `:537`, `:363-364`, `:495-501`. B5b's
  insertion after `:219` and B5a's edit from `:221` are separated by the unchanged line `:220`.
- **B5c:** `JudgeFile` around `:482`, and its embedded-config values joining S after `Collect` returns, at the call
  site `:224-226`. That touches B5a's `:221-227`.
- **Merge order is B5b, B5a, B5c.** B5c lands last, merges `origin/main` (with B5a's lines) into its branch and keeps
  both changes. B5a does nothing for that.

B5b changes detection (`Detection.cs`, `KeyWords.cs`, `ValueShapes.cs`, `Exclusions.cs`, `CapabilityUrls.cs`,
`ElsewhereScan.cs`, `SettingShapes.cs`). B5a reads those files and never edits them. If a task needs a change there,
stop and report.

## Out of scope

- What counts as a secret: findings 4, 6, 7 and 9-13 (B5b). In particular, `userPasswordKey: password` is still
  stored at cbcc4e2, so `password` stays redacted in that file until B5b lands. B5a's Tasks 1 to 4 never rely on B5b.
  Task 5 does, and waits for it.
- Compose list form (`- KEY=value`) and embedded YAML in block scalars: findings 3 and 5 (B5c).
- The printed `keyPath` grammar, `consumers` lines, advice keys and `KeyPathText.Canonical`.
- Renaming secrets that already exist: reuse keeps the vault's name (`ExtractScan.cs:254-268`).
- Prefix rules (`PrefixSource`, generic stems).

## Checks for the controller

- Rerun the rc.1 naming cases (the table under "What is wrong") with the built binary. Each row's name keeps its key
  word, except `userPasswordKey: password`, which waits for B5b.
- On the router VM, after B5a and B5b both land: the public-chart scan (`~/rc040/pub`). No converted item's name has a
  `-key` part that came from an ordinary key.

## Decisions (owner, 2026-12-12)

1. D1 has a length cap of **40 characters**. D1 and Task 1 carry the test rows: a 40-letter key is ordinary, and a
   41-letter key is not. The break-it-once removes the cap, and the 41-letter row must fail.
2. D3 rule 2 allows digits in pair names, as drafted.
3. The changed assertions and inputs under "Existing tests" (1 to 7) are the only ones allowed. Any other changed
   assertion is a stop and report. Items 4 to 7 were added in r2, from GLM r1's run; the controller confirms them before
   handover.
4. Merge order: **B5b, B5a, B5c.** A later brief merges `origin/main` into its branch (`git merge --no-edit
   origin/main`), runs the suites again, and is verified again. Nobody rebases.

## Amendment history

- 2026-12-12: first draft (fork of the #557 coordinator session).
- 2026-12-12: owner decisions folded in (length cap 40, digits allowed, assertion changes approved).
- 2026-12-12, r2: GLM r1 folded. Each finding was checked at cbcc4e2, and all 14 hold.
  - **C1:** the plain pass masks ordinary segments and the separators beside them. `-` and `.` rows were added, with
    break-it-once.
  - **C2:** D4 now has index parts, `K'` in rule 2, rule 3 only when `L` itself doesn't fit, and only-index `K` sent
    down the empty branch. Two worked examples were added.
  - **C3:** the rule 3 safety row was rebuilt (20 `x`, 42 `_`, `secretword`).
  - **C4:** D3's entropy row was given a K word (`token_…`), and the `"db pass"` row a V value.
  - **C5:** four more existing-test changes, now 4 to 7. The generator plant is the input change that keeps `CheckRecorded`
    and I7 unchanged. r1's conditional oracle change is dropped.
  - **C6:** `\A…\z` anchors, a `"hunter\n"` row and a How-to-work rule.
  - **I7:** a `MySec999` unit row with case-sensitive `containsStored`. Rule 3's break-it-once is bound to it, and rule 3
    asks the raw pair name too.
  - **I8:** three residuals, stated and documented, with `docs/commands.md:1381` amended.
  - **I9:** exact `ExtractScan.cs` lines `:221-227` and `:547`, and the B5b and B5c lines listed.
  - **I10:** merge, never rebase. Merge order B5b, B5a, B5c.
  - **I11:** the 40- and 41-letter rows and the cap break-it-once are now in D1 and Task 1.
  - **Minors:** no leading `-` for a root pair name; part kinds in D4; citations (`HitsOf :118-137`, `Row :392-407`,
    `OutputRule_KeyPaths :413-450`, `ExtractNamingTests :55-63`); the reader ownership wording; the both-places safety
    break-it-once; a quiet-member non-ordinary row; `ÄÖÜ` spelt as code points.
- 2026-12-12, r2: B5b r2's `ItemAction.Setting` added.
  - D2 decides on `Hits` first, so a Setting (`Hits` `None`) lands in N and is never a secret member, with no code
    reference needed.
  - The new Task 5 pins it once B5b is on `origin/main`.
- 2026-12-12, r3: GLM r2, MiMo r1 and their cross-examination folded. Neither withdrew a finding; every agreed or
  undisputed one is fixed, and the controller settled the rest.
  - GLM R2-C1: the only-index branch clamps `P[..min(|P|, 64 - 9 - |C|)]`, with a short-prefix row and break-it-once.
  - GLM R2-I1: the trailing-index example and row carry `n: ["db"]`, so its break-it-once fails (65 characters).
  - GLM R2-M1: rule 3's `key` and `x` are `Generated`. R2-M2: `Collect` cited `:547-592`, its S/N block `:564-580`.
  - MiMo F1: residual 3 covers all-ordinary spans (`db.pass`, `db-pass`), with pinning rows. Its break-it-once is
    "plain pass over `masked`, always run", because removing only the skip doesn't fail (GLM's cross-examination).
  - MiMo F2: residual 1 covers the name-form case; Existing test 1 states `r-db-password-password`; a pinning row.
  - MiMo F3: the quiet list takes S's copies and decoded `data:` value (GLM showed `TRUE` reaches it at cbcc4e2).
  - MiMo F4: `docs/commands.md` overlap with B5b noted, with the adapt-after-merge rule. F5: test 4's length
    assertion dropped; the unchanged-row reasons corrected for `:422-423`.
  - Task 4's docs text follows the full residual wording.
