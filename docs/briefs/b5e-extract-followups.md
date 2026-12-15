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

## Item 1: a short inner value stays redacted; only its derived forms are dropped

**Now.** B5c owner decision 1 (`TswapCore/Extract/ExtractScan.cs:565-566`) leaves inner values shorter than 4
characters out of the redaction set S, together with their copies. Take a flagged block (D5) holding `password = Q7z`
and another key `my_Q7z_token`. That key prints as `other.my_Q7z_token` and is named `…-other-my_q7z_token`: the block's
secret appears in stdout (MiMo M1 on B5c). With a value of 6 characters, the same shape prints `other.[key]`.

Decision 1 was made because of an over-redaction. The base64url form `Ig` of `"` redacted `configuration` and
`digest_password` (any text containing `ig`). That form is not one of `ValueShapes.Copies`. It is one of the forms
`OutputRedaction` derives from every S member: whitespace-stripped, base64, base64url, NFC/NFD
(`OutputRedaction.cs:144-153, 190-200`, via `SecretVariants.For`).

**Decision (the owner's, 2026-12-14; scope settled from the brief review).**
- An embedded block's inner value always joins S as its **raw text**, whatever its length, as do its
  `ValueShapes.Copies`.
- For each such member text (the raw inner value or one of its copies) **shorter than 4 characters**, `OutputRedaction`
  matches that text, its name forms and its NFC/NFD spellings, but **not its whitespace-stripped, base64 or base64url forms**.
  - The rule is keyed on the **member text's own length**, not the form's. `Ig==` is 4 characters but comes from a
    1-character value. A 3-character copy (`ABC` from `%41%42%43`) gets the rule too, even though its source is longer.
  - Today's copy-length filter (`.Where(t => t.Length >= 4)`) goes: every copy joins S under the rule above.
- **Scope: embedded inner values only.** A stored secret's forms, and B5a's other member classes (N, quiet), are
  matched exactly as today, whatever their length. `OutputRedaction` is B5a's shared class; change only what this
  scope needs.
- **Accepted cost (goal 3 yields to goal 1).** S members match by containment, so a 1- or 2-character inner value
  redacts every key path and name containing it: an inner value `x` redacts `extraConfig`. The docs state this.

**Tests.**
- The `Q7z` shape above: neither `Q7z` nor `q7z` appears in stdout, text or `--json`, nor in any generated name.
- These must keep passing unchanged: B5c's `AShortInnerValue_StaysOutOfS` (key path `configuration`, name
  `…-environment-digest_password`) and `Flagged_OneSuspiciousItem_NoTextPrinted` row "ini, one quote" (the outer key
  path only).
  - Rename `AShortInnerValue_StaysOutOfS` and update its comments to the new rule. Its assertions stay.
- **Break-it-once:**
  - Filter the raw value by length again, and the `Q7z` row must fail.
  - Let a short member's base64 or base64url forms match again, and both `configuration` rows must fail.
- **Docs:** one sentence in `docs/commands.md`'s embedded-block paragraph (`:1331-1335`, "Nothing in it is stored,
  and its text … is never printed"). It says that an inner value is redacted wherever it appears in a key path or
  name, even a short one, so a very short value can redact more than itself.

## Item 2: a value named by `--convert` is never stored as a field

**Now.** Take a setting-shaped value on a line that holds marker-shaped text which is not a valid marker, for example
`token_url: https://a.example  # tswap: see docs`. It is left in place for `marker-text` (`Detection.cs:260-261`).
Under a would-attach entry, a run with `--convert <its full location>` attaches it as a readable field, exactly as a
run without `--convert` does (GLM M2 on B5d).

- Such a value is not a suggestion (`Detection.IsSettingOutcome` leaves out `marker-text`; B5b ruling A), so it has
  no ID. Only a full location names it.
- A line with a *valid* marker is refused by B5d decision 3 before this point. That stays.

**Decision (the owner's, 2026-12-14).** Once the user names a value with `--convert`, the run never stores it as a
field. One rule, in dry and real runs alike:

| The named value's position | Outcome with `--convert` |
|---|---|
| a marker fits | converted, marker written (B5d, unchanged) |
| no marker fits | stored as a secret under its usual name, left in place with its usual reason, **no field** |

The attach entry's note for a **non-suggestion named by full location**, by today's verdict at that location. A
suggestion keeps B5d decision 5: `--convert` gives it `convert-option` under any entry.

| Today's entry note | With `--convert` |
|---|---|
| would-attach (no note today; the field would be written) | `convert-option` (this item's change) |
| `never-suggest`, `no-shape`, `no-target`, `value-changed`, `not-a-setting-key` | unchanged, as B5d decided |

- **The MAC check decides no outcome.** With `--convert`, the value is stored and no field is written whether the MAC
  matches or not. The note still follows today's verdict. So a real run still MAC-checks and may give `value-changed`,
  where the dry run shows `convert-option`, just as without `--convert` the dry run shows would-attach there.
- **Trap:** some never-suggest causes are known only through the run's redaction: a path segment or field name it
  matches, or a value holding a stored or planned value. Decide the note where today's verdict is made, after the
  redaction, not earlier in the conversion step.
- Every other B5d outcome stays as it is: for example, a value already converted, an excluded shape, and a run
  without `--convert`.
- Once stored, `tswap redact` masks the value by fingerprint. A field would not be masked.

**Tests.**
- The `# tswap: see docs` shape under a would-attach entry, with `--convert <full location>`:
  - stored;
  - left in place, `marker-text`;
  - no field;
  - note `convert-option`;
  - exit 3;
  - dry run and real run agree.
  Without `--convert`, a real run attaches the field, as today.
- The same scenario under entries whose verdict is `no-shape`, `no-target` and `value-changed`: stored, no field, the
  note unchanged, with and without `--convert`.
  - The `no-shape` row needs a marker-text value with no setting shape, e.g. `token_ttl: hello there  # tswap: see docs`.
  - `no-target`: drop the secret line. `value-changed`: an entry MAC over another value.
  - The `value-changed` row compares **real** runs only. In a dry run that location shows would-attach without
    `--convert` and `convert-option` with it, as the MAC bullet says.
- **Break-it-once:** restore today's rule. This row must fail on "field written".
- **Docs:** update the `--convert` paragraphs in `docs/commands.md` (`:1405-1419`: "where it can't, it stays left in
  place as without `--convert`", and the attach-entry sentence) to the rule above.

## Item 3: pin the guards B5d left unpinned

B5d's step 1 break-it-once says "drop the never-suggest guard: nothing fails". The guards in
`TswapCore/Extract/ExtractConversion.cs` are:
- the clause `underEntry && !IsNotASettingKey(…)` at `:63`;
- the `InvalidOperationException` at `:67-71`.

The throw is unreachable through a scan; the clause is reached, though dropping it changes nothing today. After item 2,
the clause carries item 2's rule.

- **The throw:** pin it with a direct unit call on a hand-built judgement. B5b did the same for
  `AttachFieldsTests.ASettingHoldingASecret_IsAnInternalError`.
- **The clause:** after item 2 it is pinned by item 2's row. Its break-it-once is item 2's: restore today's rule, and
  that row fails on "field written".
- **A `never-suggest` row:** a scan row under an entry whose note is `never-suggest`, e.g. a `k8s-data` value or a
  random-looking K-only value in a flow mapping. Its outcome is identical with and without `--convert`: stored, left
  in place, note `never-suggest`. That follows from item 2's second table. Its break-it-once: give every value named
  by `--convert` the `convert-option` note whatever today's note is, and the row fails on its note.
- Reword the comment at `ExtractConversion.cs:59-62`. The clause covers `never-suggest`, `no-shape`, `no-target`,
  `value-changed` and would-attach.
- **The throw's break-it-once:** remove it, and its pin must fail.

## Item 4: pass 2's setting rule judges an inner key at the inner path

**Now.** `TswapCore/Extract/EmbeddedConfig.cs:127-129` applies `SettingShapes.IsSetting` at
`block.Path.Append(inner key)`. Pass 1 judges an inner scalar at the inner document's own path. So a PIN or
capability word on the **outer** key turns off the setting silence in pass 2 only (MiMo M2 on B5c). The direction is
fail-closed.

**Decision.** Pass 2 judges at the same path pass 1 uses for that inner scalar. For pass 2's `name:`/`value:` pair
form, which has no pass-1 equivalent, you choose the path and record the ruling in the commit.

**Tests.** Each row must be judged by D5's **second pass**, so it must have:
- at least two config lines that are not YAML, using template lines or an INI section header as B5c's
  `templated, TOKEN_TTL: 300` row does;
- an outer key whose word is a PIN or capability word that is **not itself a key-word hit**. A K-hit block is left in
  place, `block`, and D5 never runs. The brief review verified that `signing_defaults` (capability) and
  `code_settings` (PIN) work, and that `pin`, `passcode` and `otp` do not.

The rows:
- Such a block whose only value line is `TOKEN_TTL: 300`: today flagged; after the fix not flagged (no `embedded`
  item and no other item).
- The same block family plus a real secret line: still flagged.
- **Break-it-once:** restore `block.Path.Append(…)`, and the first row must fail.

## Constraints

- AGENTS.md rules: TDD, one commit per item, UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- Every new error or note line is registered with its template and produced through the command in
  `StderrTemplatesTests`. Regenerate `docs/commands.md`'s command block if usage text changes
  (`CommandReferenceIsCurrent`).
- **Every new test checks that no value appears** in stdout, stderr and `--json`: plain, base64 and JSON forms (`NoValue`).
- **Platform tests:** before reporting, grep `[WindowsFact]`, `[MacFact]` and runtime platform early-outs for tests
  that assert an outcome you changed. CI runs those on Windows and macOS; they never run on Linux.
- **Existing tests:** an existing assertion that must change and is not named in this brief is a stop and report.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and report.

## Out of scope

These stay open on #557, pending the chart rescan or an owner decision:
- GLM N1: a prose block with a whole-line template and `Password: see below` is flagged.
- GLM N2: `IsSecretReference` in pass 2.
- GLM N3: a short secret in mapping or list form over-redacts its key.

Detection changes beyond item 4 are also out of scope.
