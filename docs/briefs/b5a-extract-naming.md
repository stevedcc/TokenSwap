# Brief B5a: extract's secret names and key paths keep the key word (#557 findings 1, 2, 8)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4, gate for **v0.4.0-rc.2** (owner, 2026-12-10, on #557: "all of these go before rc.2"). One of three
briefs run in parallel on #557: **B5a** (this one: naming), **B5b** (detection noise: findings 4, 6, 7, 9-13) and
**B5c** (findings 3 and 5: compose list form, embedded YAML). Base **`origin/main` at cbcc4e2**; branch `brief/b5a`.
Every citation is at cbcc4e2. If `origin/main` has moved when you start, merge it first; a citation that no longer
holds is then the merged code's, and you say so in the task's commit message.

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
  - `Run`'s redaction and naming, `:220-286` (the constructor call `:227`, `NameParts` `:272-274`, `Name` `:277-280`);
  - `Collect` `:547-592` (how S and N are filled);
  - `RawItem` `:453-461`;
- `TswapCore/Extract/Detection.cs`: `Judgement` (`IsItem`, `Stored`) `:57-67`, `HitsOf` `:117-136` (how `PairName`
  gives K). Read it only: B5b owns this file;
- `TswapCore/Extract/YamlScalarReader.cs:325-348` and `JsonScalarReader.cs:296`: `PairName` is the value of a `name`
  or `key` sibling, set on a `value` scalar in the same mapping. Read only: B5c owns the YAML reader;
- the tests:
  - `TswapTests/Extract/ExtractNamingTests.cs`, all of it;
  - `TswapTests/Extract/ExtractCommandTests.cs`: `ScanFixture` `:25`, `At`/`Row` `:392-410`, `OutputRule_KeyPaths`
    `:413-449`;
  - `TswapTests/Extract/ExtractInvariantTests.cs`: `CheckRecorded`, the I4 oracle, `:470-482`;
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
  (`git commit -F msg -- <paths>`). No push, merge (beyond the merge of `origin/main` above) or rebase.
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

The residual this adds, documented in Task 4: an undetected secret (a value with no hit) made only of ASCII letters and
`.`, `_` or `-`, which also appears as a key segment, is printed as that key. Today's residuals stay as listed at
`docs/commands.md:1383-1387`.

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
`^[A-Za-z]+(?:[._-][A-Za-z]+)*$` (ASCII letters, with single `.`, `_` or `-` between runs) **and** the text is at most
40 characters long (owner decision 2026-12-12: the cap narrows the letters-only-passphrase residual; a longer key is
redacted as today). This is checked on the segment's raw text, before escaping or `NameForm`.
- Ordinary: `grafana.ini`, `POSTGRES_PASSWORD`, `basicAuthPassword`, `api-token`, `DB.Password`, `stringData`.
- Not ordinary: a 41-letter key (the cap), `hunter2`, `db123`, `v3`, `oauth2`, `Pj4-YQ`, `ÄÖÜ`, `a b`, `db..x`, `-x`, the empty text.

A digit, a non-ASCII letter, a space or any other character makes a segment non-ordinary. It is then judged exactly as
today. Index segments, `[complex]`, `[alias]` and undecodable segments are unchanged.

### D2. Secret members and plain members

The members split in two:
- **Secret members** are what this run treats as secret. That means:
  - the value of every value scalar whose judgement `IsItem` (converted, left in place, suspicious or attached), with
    its `ValueShapes.Copies` and its decoded `data:` value (today's S additions at `ExtractScan.cs:568-574`);
  - every key text with a hit (`:557-558`);
  - every comment match text (`:587`);
  - the vault's stored values (`containsStored`).
- **Plain members** are the rest:
  - N, the value scalars with no hit, still matched as whole tokens;
  - the new **quiet** list: values with a hit whose judgement is not an item (`!IsItem`, a Silent cell: value
    exclusions such as `${VAR}`, built-in and operator key exclusions). These are matched by containment, as S matches
    them today.

`Collect` (`ExtractScan.cs:564-579`) puts a hit value and its copies into S when `judgement.IsItem`, and into the new
quiet list otherwise. The constructor gains a fourth parameter, `IEnumerable<string>? quiet = null`, and keeps S's
meaning: secret members, matched by containment. Every member's forms (`Forms`, `NameForm`) are built as today. A form
in both classes counts as secret.

Matching:
- `Matches(component)` (used by `Judged`, `VaultName`, `SettingShapes`, `AttachFields` and the rest) checks every
  member as today: S and quiet by containment, N by token, plus `containsStored`. **This is unchanged behaviour.**
- In `KeyPath` and `NameParts`, a text segment for which `IsOrdinaryKey` is true is checked against secret members and
  `containsStored` only. A non-ordinary segment is checked with `Matches`, as today. The same applies to `NameParts`'
  second check on the part's `NameForm` (`:354`).
- The whole re-check (`MatchesMasked`, `:316`, `:369`) becomes two passes:
  - the secret pass: secret members and `containsStored` over the masked text as today, ordinary segments visible;
  - the plain pass: plain members over a second masked text in which ordinary segments are also masked (`Break`), so a
    plain member can't match across or inside an ordinary segment.

  Either pass hitting gives today's whole replacement (`[key]`, or the single `key` part).

Expected after D1 and D2:
- `grafana.ini` beside `nameOverride: grafana` prints as itself.
- `POSTGRES_PASSWORD` beside `DB_PASS: ${POSTGRES_PASSWORD}` prints as itself.
- `hunter2` beside `note: hunter2` stays `[key]`: not ordinary.
- `password` beside a stored value `password` stays `[key]`: a secret member. B5b's finding 10 stops storing
  `userPasswordKey: password`. B5a does not depend on that, and its tests don't either.

### D3. Names from the sibling `name:` or `key:` (finding 2)

`NameParts(KeyPath path, string? pairName = null)`. When all of these hold, the name uses the pair name instead of the
position:
1. `pairName` is not null, and the last segment is a text segment equal to `value` (`OrdinalIgnoreCase`, as the
   reader matches it);
2. `pairName` matches `^[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*$`, at most 64 characters. Digits are allowed here
   (`AWS_S3_BUCKET`, `OAUTH2_SECRET`): a `name:` value is a variable's name;
3. no secret member and no stored vault value matches `pairName` or its `NameForm`. The pair name's own scalar is
   normally an N member that equals it, which is why plain members are not checked here. A pair name whose own scalar
   has a hit (an entropy-shaped `name:`, say) is a secret member and fails this rule.

The parts are then the path without its last segment, and without the segment before that when it is an index,
followed by the pair name's `NameForm` as a `File` part. The whole re-check (D2's two passes, the pair-name part
counted as ordinary) runs over the result. If any condition fails, or the re-check hits, the name is today's
positional form, built exactly as now.

`ExtractScan.cs:274` passes `r.Scalar?.PairName`. The key-item branch (`:273`) passes null. The printed `keyPath`, the
`consumers` lines and the advice key are unchanged: only the name changes.

| Input (file) | Name |
|---|---|
| `deploy.yaml`: `spec.template.spec.containers[0].env[0]` = `{name: DATABASE_URL, value: postgres://app:zq9fakeC3@db:5432/app}` | `deploy-spec-template-spec-containers-0-env-database_url` (7 + 48 = 55 characters) |
| `app/values.yaml`: `extraEnvVars[0]` = `{name: SMTP_PASSWORD, value: zq9-fake-D4}` | `app-values-extraenvvars-smtp_password` |
| `svc.yaml`: `settings[1]` = `{key: api_token, value: zq9-fake-E5}` | `svc-settings-api_token` |
| `svc.yaml`: `x` = `{name: OAUTH2_SECRET, value: zq9-fake-G7}` (no index) | `svc-x-oauth2_secret` |
| `svc.yaml`: `password: OAUTH_TOKEN_X` (stored), then `env[0]` = `{name: OAUTH_TOKEN_X, value: zq9-fake-H8}` | `svc-env-0-value` (rule 3) |
| `svc.yaml`: `env[0]` = `{name: aB3dE6gH9jK2mN5pQ8rS, value: zq9-fake-J9}` (entropy, a suspicious item) | `svc-env-0-value` (rule 3) |
| `svc.yaml`: `env[0]` = `{name: "db pass", value: zq9-fake-K1}` | `svc-env-0-value` (rule 2) |

Two entries with the same pair name in one list get `-2` from the existing collision loop (`ExtractScan.cs:277-280`).

### D4. Shortening keeps the last key (finding 8b)

The limit stays 64 (`Validation.cs:132`). Definitions:
- `P` is the prefix part plus `-docN` when present.
- `K` is the key-derived parts, in order. A part is one `NameParts` entry (a segment's `NameForm`, an index's number,
  `key` or `x`) and is never split, except by rule 3 below.
- `C` is `""` or `-N` (the collision suffix).
- `H` is today's 8 hex digits of SHA-256 over the whole unshortened name, `C` included (`Hash`, `:90`).
- The whole name is `P + "-" + join("-", K) + C`. When it is at most 64 characters it is unchanged.

Otherwise, with `K` not empty:
1. `T` is the longest run of whole parts taken from the right of `K` with `|P| + 1 + 8 + 1 + |T| + |C| ≤ 64`. Index
   parts at the start of `T` are then dropped.
2. If `T` is empty (the last non-index part `L` doesn't fit), `P` is cut from its right to
   `P' = P[..min(|P|, max(12, 64 - 10 - |C| - |L|))]`, with a trailing `-` trimmed, and step 1 runs again with `P'`.
3. If `L` still doesn't fit, `T` is the last `64 - 10 - |C| - |P'|` characters of `L`, with leading `-` and `_`
   trimmed. If the cut text then matches under `Matches` (the full check, not the relaxed one), `T` is `key`. If it is
   empty, `T` is `x`.
4. The name is `P' + "-" + H + "-" + T + C`.

With `K` empty (a long `--prefix` only), the name is `P[..(64 - 9 - |C|)] + "-" + H + C`.

`Name` gains a fifth parameter, `OutputRedaction? redaction = null` (null means `OutputRedaction.Empty`), for rule 3.
`ExtractScan.cs:279` passes `redaction`. Part kinds are kept: `P'` is `Path`, `H` is `Generated`, and the parts of `T`
keep their kinds.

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

## Tasks

### Task 1: ordinary keys and the two member classes (D1, D2)

Code: `OutputRedaction.cs` (`IsOrdinaryKey`, the member classes, `KeyPath`, `NameParts`, the two-pass re-check) and
`ExtractScan.cs` `Collect` and `:227` (the quiet list).

Tests, unit (`ExtractNamingTests.cs`, over `OutputRedaction` directly):
- **`IsOrdinaryKey`, a table:** every D1 example, both columns.
- **Relaxed:** with `n: ["grafana"]`, `KeyPath(P("grafana.ini", "database", "password"))` is
  `grafana\.ini.database.password`, and the name parts are `grafana-ini-database-password`. With `quiet:
  ["${POSTGRES_PASSWORD}"]`, `P("services", "db", "environment", "POSTGRES_PASSWORD")` prints as itself.
  - Break-it-once: make `IsOrdinaryKey` return false; both fail.
- **Still redacted (the safety tests), each with `Assert.True`:**
  - `n: ["hunter2"]`, `P("hunter2", "password")` gives `[key].password`, and the name parts are `key-password`;
  - `n: ["zq9fakeTok"]`, `P("zq9fakeTok")` gives `[key]`;
  - `s: ["password"]`, `P("auth", "password")` gives `auth.[key]` (a secret member still redacts an ordinary
    segment);
  - `s: ["grafana"]`, `P("grafana.ini")` gives `[key]` (containment);
  - `containsStored: t => t.Contains("grafana", OrdinalIgnoreCase)`, `P("grafana.ini")` gives `[key]`;
  - `s: ["db.password"]`, `P("db", "password")` gives `[key]` (the secret pass of the whole re-check sees ordinary
    segments);
  - `n: ["db-x"]`, `P("db-x")` prints as itself, but `n: ["db-x9"]`, `P("db-x9")` gives `[key]`.
  - Break-it-once: make the ordinary path skip secret members too; the `s: ["password"]` and `s: ["db.password"]`
    rows fail.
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
- **Safety, through the command:** `note: hunter2\nhunter2:\n  password: zq9\n` still gives `[key].password`
  (`OutputRule_KeyPaths` pins it too).

### Task 2: names from the pair name (D3)

Code: `NameParts(path, pairName)`, and `ExtractScan.cs:273-274`.

Tests (`ExtractNamingShapesTests.cs`): every row of D3's table, as a YAML fixture through the command. Add the
`DATABASE_URL` row as JSON too (`deploy.json`, the same structure), since `JsonScalarReader` sets `PairName` as well.
- Break-it-once: drop the index-segment removal; the `deploy` row fails (`…-env-0-database_url`).
- **Safety:** the `OAUTH_TOKEN_X`, entropy and `"db pass"` rows give the positional name.
  - Break-it-once: skip rule 3's secret-member check; the `OAUTH_TOKEN_X` row fails.
- **Unchanged:** the keyPath of every row is the positional path (`env[0].value`, …). The `EndToEndTests.cs:313` pair
  fixture still asserts `("env[0].value", "converted", null)`.

### Task 3: shortening (D4)

Code: `ExtractNaming.Name` and `Shorten`, and `ExtractScan.cs:279`.

Tests (`ExtractNamingTests.cs`): every D4 example, with exact names (`H` computed in the test as `Over64…` does
today), each asserting length ≤ 64 and `Validation.ValidateName`.
- Break-it-once: drop the leading-index trim; the rule 1 example fails (`…-0-securejsondata-…`).
- **Safety:** a rule 3 cut whose result is a whole-token N member gives `T = key`. With `n: ["secretword"]` and one
  key `x` × 60 + `-secretword` under `db.yaml`, the cut text is the N member as a token. It must be `key`.
  - Break-it-once: drop the re-check; this row fails.
- **Collision:** the 61 `b` example ends `-2`. Two different long paths that end in the same last key get different
  names (the hashes differ).

### Task 4: docs (last)

- `docs/commands.md:1341-1343` ("Names"): say that a `value` with a sibling `name:` or `key:` is named after it (one
  sentence with the `DATABASE_URL` example), and that over 64 characters the name keeps the prefix and the last keys,
  with an 8-hex hash between them.
- `docs/commands.md:1380-1387` ("No value is printed"): the "any other value of the file as a whole word" sentence
  gains the D1 exemption: "unless the key is an ordinary key name: ASCII letters with `.`, `_` or `-` between, such as
  `grafana.ini`". Add the residual from "No value is ever printed" to the "What can still show" list.
- Nothing else. The design doc (`docs/design/2026-12-171-bootstrap-design.md`) is a record and isn't edited.

## Existing tests

Proposed for the controller to confirm with the owner before handover. The commit that makes each change names it:
1. `ExtractCommandTests.OutputRule_KeyPaths`, the row `note: db-password\nDB.Password:` (`:426`): the expected value
   becomes `DB\.Password.password` (D1: `DB.Password` is an ordinary key, and `db-password` is a plain member).
2. `ExtractNamingTests.Over64_IsShortened_WithTheHash` (`:44-52`): the expected value becomes D4's rule 3 example.
3. `ExtractNamingTests.A64CharacterBase_PlusACollision_IsShortenedAgain` (`:55-62`): `EndsWith("-" + hash)` becomes
   D4's collision example (ends `-2`, `H` after the prefix).
4. `ExtractInvariantTests.CheckRecorded` (`:470-482`), conditional: run the corpus test after Task 1 first. If it
   fails only because an ordinary key segment's `File` part matches a plain member, the oracle mirrors D2: such a part
   is checked against S only. The corpus generator and every other assertion stay as they are. If it fails for any
   other reason, or passes, nothing changes here.

Expected unchanged, checked by reading: every other row of `OutputRule_KeyPaths`. Each is a non-ordinary segment
(digits, non-ASCII, `%`, base64 forms) or a secret-member case (`password: auth` with `auth:`, `pin: äöü`). Also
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
| `TswapCore/Extract/ExtractScan.cs` (**B5c owns this file**) | only `Collect` `:564-579` (the quiet list), `:227` (pass it), `:273-274` (pass `PairName`), `:279` (pass `redaction`) |
| `TswapTests/Extract/ExtractNamingTests.cs` | new tests; Existing tests 2 and 3 |
| `TswapTests/Extract/ExtractNamingShapesTests.cs` | new |
| `TswapTests/Extract/ExtractCommandTests.cs` | the one row, Existing tests 1 |
| `TswapTests/Extract/ExtractInvariantTests.cs` | the conditional oracle change, Existing tests 4 |
| `docs/commands.md` | the two paragraphs, Task 4 |

B5c must not edit the four `ExtractScan.cs` places above. Whichever of B5a and B5c merges second merges `origin/main`
first and resolves there. B5b changes detection (`Detection.cs`, `KeyWords.cs`, `ValueShapes.cs`, `Exclusions.cs`,
`CapabilityUrls.cs`, `ElsewhereScan.cs`). B5a reads those files and never edits them. If a task needs a change there,
stop and report.

## Out of scope

- What counts as a secret: findings 4, 6, 7 and 9-13 (B5b). In particular, `userPasswordKey: password` is still
  stored after B5a, so `password` stays redacted in that file until B5b lands. B5a's tests never rely on B5b.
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

1. D1 has a length cap of **40 characters**. Add a test row: a 40-letter key is ordinary, a 41-letter key is not. For
   break-it-once, remove the cap and the 41-letter row must fail.
2. D3 rule 2 allows digits in pair names, as drafted.
3. The three changed assertions listed in this brief are approved. Any other changed assertion is a stop-and-report.
4. Merge order on `ExtractScan.cs`: B5b (one hunk, `:495-500`) and B5a (`Collect`, `:227`, `:273-274`, `:279`) don't
   overlap. B5c stays off all of those lines. Whichever brief lands second rebases onto `origin/main` and verifies again.

## Amendment history

- 2026-12-12: first draft (fork of the #557 coordinator session).
- 2026-12-12: owner decisions folded in (length cap 40, digits allowed, assertion changes approved).
