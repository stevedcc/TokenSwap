# Brief B5e: extract follow-ups from the B5c and B5d reviews (#557)

Milestone 0.4: the last code before `v0.4.0-rc.2` (#552). Branch `brief/b5e`, made from `main` at 75033d7 (B5b, B5a,
B5c and B5d merged). Code citations are at 75033d7.

This is a **lighter brief**, like B5d. It gives the outcome, the decisions already made, the constraints and the
acceptance tests. How to build it is yours to decide; read the code. If something here is ambiguous or can't be built as
written, stop and report.

## Before you start

Read the briefs this builds on:
- `docs/briefs/b5c-extract-structural.md`: D5, embedded blocks and their two passes.
- `docs/briefs/b5d-extract-convert-select.md`: decisions 4 and 5, `--convert` and attach entries.

Also read the #557 comments that record these findings:
- https://github.com/stevedcc/TokenSwap/issues/557#issuecomment-7701681265
- https://github.com/stevedcc/TokenSwap/issues/557#issuecomment-7710170273

## The owner's goals

- **Trying extract must never burn a secret.** No value, or any part of one, is ever printed, logged or put in
  `--json`.
- **Once the user has said a value is a secret, it is never stored as readable data.**
- Keep keyword over-breadth down, but never at the cost of the two goals above.

## Item 1: a short inner value stays redacted; only its short encoded copies are dropped

**Now.** B5c owner decision 1 (`TswapCore/Extract/ExtractScan.cs:565-566`) leaves inner values shorter than 4
characters out of the redaction set S, together with their copies. Take a flagged block (D5) holding `password = Q7z`
and another key `my_Q7z_token`. That key prints as `other.my_Q7z_token` and is named `…-other-my_q7z_token`: the block's
secret appears in stdout (MiMo M1 on B5c). With a value of 6 characters, the same shape prints `other.[key]`.

**Decision (the owner's, 2026-12-14).**
- An inner value's **raw text** always joins S, whatever its length.
- Only its **encoded copies** (`ValueShapes.Copies`) shorter than 4 characters stay out.
- The over-redaction decision 1 removed came from a short copy: the base64 `Ig` of `"`, which redacted
  `configuration`. The raw `"` never redacts a key segment.

**Tests.**
- The `Q7z` shape above prints neither `Q7z` nor `q7z` in stdout, text or `--json`, nor in any generated name.
- B5c's `AShortInnerValue_StaysOutOfS` fixture keeps the key path `configuration` and the name
  `…-environment-digest_password`.
  - Update the test's name and comments to the new rule.
  - Keep its no-value check.
- **Break-it-once:**
  - Filter the raw value by length again, and the `Q7z` row must fail.
  - Drop the copy filter, and the `configuration` row must fail.
- Add one docs line in `docs/commands.md`, where B5c described short values, stating the rule.

## Item 2: `--convert` wins over an attach entry where no marker fits

**Now.** Take a setting-shaped value on a line where no marker fits (for example `marker-text`,
`Detection.cs:260-261`), under an attach entry with a matching MAC. B5d's round-1 rule, "where no marker fits, today's
outcome stays" (`TswapCore/Extract/ExtractConversion.cs:50-80`), keeps today's outcome. So with or without `--convert`,
the value is attached as a plain, readable field (GLM M2 on B5d).

**Decision (the owner's, 2026-12-14).** An explicit `--convert` wins over the entry there too:
- the value is stored as a secret (encrypted), under the name extract gives any secret;
- it is left in place, because no marker fits, with its usual left-in-place reason;
- no field is written;
- the note is `convert-option`.

Everywhere else, B5d's outcomes stay as they are:
- a converted value where a marker fits;
- an excluded shape;
- a value under a `never-suggest` or `not-a-setting-key` entry;
- a run without `--convert`.

Once stored, `tswap redact` masks the value by fingerprint. A field would not be masked.

**Tests.**
- GLM's shape:
  - `--convert <id>` and `--convert <full location>` → stored, left in place, no field, note `convert-option`, the
    exit code for a stored left-in-place value.
  - Without `--convert` → attached as a field, exactly as today.
- Dry run and real run agree.
- A fill afterwards gives the same file bytes. The value is still in the file, so nothing changes.
- **Break-it-once:** restore today's rule for this case. The `--convert` row must fail on "field written".

## Item 3: pin the guards B5d could not reach

B5d's step 1 break-it-once says "drop the never-suggest guard: nothing fails" (`ExtractConversion.cs:68-79`: that
guard, and the `InvalidOperationException` guard). Both are unreachable through a scan today (both reviews agree).

- Pin each with a direct unit call on a hand-built judgement. B5b did the same for `AttachFields.Plain`'s internal
  error.
- Add a row to B5d's `ANonSuggestionUnderAnEntry_ConvertedByLocation_KeepsTodaysNote` theory (or a neighbour) for a
  value under an entry whose note is `never-suggest`, e.g. a `k8s-data` value or a random-looking K-only value in a flow
  mapping. Its outcome must be identical with and without `--convert`.
  - If item 2 changes this outcome, the row asserts item 2's outcome instead. Say which in the commit.
- Reword the comment at `ExtractConversion.cs:61-62`. The clause covers `never-suggest`, `no-shape` and would-attach,
  not only `never-suggest`.
- **Break-it-once:** remove each guard; its pin must fail.

## Item 4: pass 2's setting rule judges an inner key at the inner path

**Now.** `TswapCore/Extract/EmbeddedConfig.cs:127-129` applies `SettingShapes.IsSetting` at
`block.Path.Append(inner key)`. Pass 1 judges an inner scalar at the inner document's own path. So a PIN or capability
word on the **outer** key turns off the setting silence in pass 2 only: a block under such a key holding
`TOKEN_TTL: 300` is flagged by pass 2, but would be silent under pass 1's rule (MiMo M2 on B5c). The direction is
fail-closed.

**Decision.** Pass 2 judges at the same path pass 1 uses for that inner scalar.

**Tests.**
- A row in `EmbeddedConfigTests`: a block under an outer key whose word is a PIN or capability word (find one in
  `SettingShapes`), holding `TOKEN_TTL: 300` and nothing else. It is not flagged.
- The same block plus a real secret line is still flagged.
- **Break-it-once:** restore `block.Path.Append(…)`, and the first row must fail.

## Constraints

- AGENTS.md rules: TDD, one commit per item, UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- Every new error or note line is registered with its template and produced through the command in
  `StderrTemplatesTests`. Regenerate `docs/commands.md`'s command block if usage text changes
  (`CommandReferenceIsCurrent`).
- **Every new test checks that no value appears** in stdout, stderr and `--json`: plain, base64 and JSON forms (`NoValue`).
- **Platform tests:** before reporting, grep `[WindowsFact]`, `[MacFact]` and runtime platform early-outs for tests
  that assert an outcome you changed. CI runs those on Windows and macOS; they never run on Linux.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and report.

## Out of scope

These stay open on #557, pending the chart rescan or an owner decision:
- GLM N1: a prose block with a whole-line template and `Password: see below` is flagged.
- GLM N2: `IsSecretReference` in pass 2.
- GLM N3: a short secret in mapping or list form over-redacts its key.

Detection changes beyond item 4 are also out of scope.
