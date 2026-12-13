# Brief B5d: choose which suggested settings to store as secrets (#557, #171)

Milestone 0.4: the gate before `v0.4.0-rc.2` (#552). Branch `brief/b5d`.

This is a **lighter brief** (an experiment, 2026-12-13): it states the outcome, the decisions already made, the
constraints and the acceptance tests. How to build it (types, method names, where the code goes, the exact wording of
messages) is yours to decide; read the code. The detailed version this replaces is commit 8e5dcca, kept for comparison
only: do not follow it. If something here is ambiguous or can't be built as written, stop and report.

## Before you start

B5d starts after B5b, B5a and B5c have merged into `main`. `git fetch origin`, `git merge --no-edit origin/main` (never
rebase). Read the three briefs it builds on: B5b (`docs/briefs/b5b-extract-detection-noise.md`: the `Setting` outcome,
a setting-shaped value is suggested, not stored; its demotion; "No value is ever printed"), B5a (secret-member versus
plain-member redaction) and B5c (list-form env entries and its env-name check). If the `Setting` outcome is not on
`main`, stop and report.

## The owner's goals

- **Trying extract must never burn a secret.** No value, and no part of one, is ever printed, written to a log, or put
  in `--json`.
- Extract suggests setting-shaped values instead of storing them (B5b). **The user can pick suggestions to store as
  secrets anyway**: by a short ID with `--convert`, or by answering a prompt on a terminal, where IDs are separated by
  spaces.

## Decisions already made (not open)

1. **IDs.** Every suggestion gets an ID: `s-` and lower-case hex, 4 characters, a hash of its *location* (real file
   path, key path, document, duplicate ordinal), never of its value, line, column or length. When suggestions of one
   run collide on 4, every member of that collision group widens to 8 (then 16). The ID map is made once per scan
   (the prompt's second scan makes its own, at the same point), after demotion and before any conversion or attach: so IDs are the same in a dry run and a real run over unchanged
   files, and converting or attaching one suggestion does not change any other ID in that run (a widened pair stays
   widened). The report shows each suggestion's ID and the exact option that would store it; in `--json` each
   `possiblySettings[]` item gains `id` (`"s-3f9a"`) and `convert` (`"--convert s-3f9a"`).
2. **`--convert`**, repeatable. An argument whose text, trimmed, starts with `/` is one **full location** and is never
   split (file paths can hold commas and spaces); a full location is always its own `--convert` argument. Its form is
   exactly the attach entries' one, `<absolute real path>#<key path>@<document>[~<ordinal>]` with their escapes, and a
   malformed one is refused with the malformed-location error. A relative path does not start with `/`, so it is not a
   location: it is refused as "not an ID, `all`, or a full location given as its own --convert value". Any other argument is split on commas and white space into
   pieces, each an ID or `all`; a piece starting with `/` is refused as "a full location must be its own --convert
   value". `all` means every ID of this run's map, including a suggestion an attach entry consumed (decision 5); `all`
   with any ID or location is a usage error, `all` twice is `all`. The same ID or location twice counts once. IDs and
   `all` are lower case only.
3. A full location may name any value scalar the scan read that holds no marker (adding protection is the safe
   direction), **except**, each refused with an error that says how to proceed: a value extract never stores (empty, a
   null, a boolean, a reference or template, in JSON or YAML form: storing it would store `""` or `true` while the
   file stays unchanged); a value extract cannot store (too long, or not decodable); and a B5c list-form env entry,
   named by index or by name (the error says to use the entry's ID when it has one; an env entry that is not a
   suggestion has none, and the error says full locations cannot name env entries).
4. **A converted value is a secret, from the moment of conversion, for every purpose:** it is stored under its usual
   derived name and goes through extract's normal outcome rules. Where its position can carry a marker it is marked in
   place; where it cannot (flow, block, position, ambiguous-number, marker-text, Kubernetes `data:`, a B5c env entry
   with no insert point) it is stored and left in place with its usual reason, exit 3, as any converted value there is
   today. Key exclusions and key-only silencers do not stop a conversion; detection hits the value already has are
   kept. Conversion happens in the same step as demotion, before values are collected for redaction: so a converted
   value is redacted as a secret member (containment, ordinary keys included, with its decoded copies; B5a), B5b's
   demotion runs again over the result, and B5c's env-name check runs after it. The converted item itself, and any
   suggestion demoted because it holds a value now stored, are each reported once (as converted or left in place),
   never also as a suggestion or an `elsewhere` item; repeats of the value at *other* locations (a silent key, a
   comment) are still `elsewhere` items, as B5b requires. No converted value appears in a key path, a secret name, a
   marker or `--json`.
5. **An attach entry at the same location:** for a suggestion, `--convert` (by ID, location or `all`) wins for that run:
   the value is converted, no field is written, and the report and `--json` give a note with reason `convert-option`
   where attach notes go today, in place of the note the entry would otherwise give there (`value-changed`, `no-target`
   or any other: a suggestion with no secret beside it is still a suggestion). But for a secret-shaped value under an attach entry (B5b's `never-suggest` case),
   B5b's "remove the entry" warning comes first: everything happens exactly as without `--convert` (the value's fate,
   the field, the exit code), only that warning is shown. For any other value that is not a suggestion, named by full
   location under an attach entry (today's `not-a-setting-key` or `no-shape` cases), the value is converted and the
   entry's note stays as today.
6. **The prompt** appears only in a real run on a terminal (stdin and stdout both not redirected), without `--json` or
   `--convert`, when there is at least one suggestion. An agent, a pipe or a script never sees it. It lists the
   suggestions with their IDs on stderr (stdout stays the report) and asks for IDs separated by spaces, `all`, or Enter
   for none. `all` means the suggestions *shown*: a setting an attach entry consumed was not shown and is not chosen.
   IDs are separated by spaces or tabs; anything else, or an ID not shown, is a bad answer. A bad answer is asked once
   more; a second bad answer stops the run with nothing written. End of input means none. Do not change the console
   classes, and do not flush held output before the prompt.
7. `--dry-run --convert …` shows what would be converted.

## Constraints

- **Typed input is never echoed.** No message, prompt or `--json` field contains anything the user typed after
  `--convert` or at the prompt. An error names *which* `--convert` argument by its position as a plain number ("the
  value at position 2"; no ordinal suffixes), never its text. The only IDs ever printed are ones this run generated.
- **An error writes nothing.** Every `--convert` or prompt error happens before any file or the vault is written; the
  files' bytes and the vault are unchanged, exit 1.
- **Stale IDs.** An ID this run does not generate is an error that says to run `extract --dry-run` for the current IDs
  (an ID also changes when a suggestion it shared a short form with appears or goes). At the prompt, a chosen ID the
  second scan does not generate is its own error ("a file changed while you were choosing"), not a `--convert` one.
  When only the value at a chosen location changed, the ID still resolves and the value now on disk is converted.
- New report lines, stderr lines and error messages go where their kind is registered today, so the template tests
  cover them; the usage
  line and `docs/commands.md` (its generated command block is regenerated, see `CommandReferenceIsCurrent`) document
  the IDs, `--convert`, the prompt and the errors.
- Full locations are POSIX paths; their tests may be Unix-only.
- The usual rules: AGENTS.md, UK spelling, no hardware suites, `ykman`, `sudo` or real vaults; tests never use the real
  clock or sleep.

## Known traps (found in earlier reviews; respect them however you build it)

- A test's "nothing is printed" check must cover stdout, stderr and `--json`, for every secret in the fixture **and**
  for a unique marker string typed where an ID or location is expected.
- The ID map must be built once per scan, after demotion and before conversion and attach, or IDs drift between a dry
  run and a real run.
- After the prompt, the scan runs again with the chosen IDs: dispose the first result exactly once, and don't print
  rule warnings or held vault lines twice.
- The template tests turn digits into `<n>`, so a position written as `2nd` would not match `1st`.
- A round-trip check of a written file compares parsed scalars (value, style, type), not bytes: the fill keeps the
  `# tswap:` comments.

## Acceptance tests

Write tests for at least these; each is something a user would see. Use the existing extract test fixtures.

1. A chart with one secret and three settings (`token_url`, `token_ttl`, `token_type`): the dry run and the real run
   print the same IDs, in text and `--json`; renaming a key changes its ID, inserting a comment above it does not, and
   changing a suggestion's value (and its length) does not; two suggestions forced to collide (a test seam) both get 8
   hex characters while the third keeps 4, and keep 8 when one of them is converted or attached; a forced 8-character
   collision widens to 16.
2. `--convert <id>` in a dry run → that setting would be converted, the rest stay suggestions, exit 0. The same for
   `all`, for two IDs in one argument (comma or spaces), for two `--convert` arguments, and for `all` twice.
   `--convert all` with no suggestions → nothing converted, exit 0.
3. A real run with `--convert <id>` → stored under its derived name, a marker written; after an in-process fill, the
   written file's parsed scalars equal the original's.
4. Full locations: a silent value and a suspicious value are converted (the suspicious run then exits 0); a file under
   `my dir,x/` is converted from one argument; the second of two same-path scalars is converted by `~2`; refused, each
   with its own error: a JSON `true` and `""`, a YAML unquoted `true` and `null`, `${VAR}`, `{{ .Values.x }}`, a B5c env
   entry named by index and by name (the error names the ID way), a location naming nothing, a marker, a relative path
   (the "not an ID" error), one with no `#` (the malformed-location error), and an undecodable JSON string
   (`"\ud800"`). A suggested B5c env entry converts by its ID, with B5c's `:env` marker.
4b. Safety of a conversion: a silent value converted by full location whose text an ordinary key elsewhere spells (and
   another key contains) → redacted in both key paths; a suggestion in a flow mapping converted by ID, and a silent
   value in a flow mapping converted by full location → each stored, left in place, exit 3, no crash; the same value
   also in a comment elsewhere → that comment is still an `elsewhere` item; converting a suggestion whose value appears in a B5c env entry's variable name → that entry
   left in place (exit 3), and the value in no output, marker or secret name.
5. `token_url` with the same value in two files: `--convert` one → both stored, no suggestion, no `elsewhere` item.
6. Errors, each exit 1, files and vault unchanged, the typed marker in no output: an unknown ID, a stale ID, a bad
   second `--convert` (the message says position 2), `all` mixed with an ID, `--convert` with no value.
7. Attach: an attach entry at `token_url` plus `--convert <its id>`, and again with `--convert all` → converted, the
   `convert-option` note, no field written; a `ghp_…` fixture under an entry plus `--convert <its full location>` →
   B5b's warning, not the convert note, and the value, field and exit code exactly as without `--convert`.
8. The prompt (a scripted console that reports a terminal): `s-aaaa  s-bbbb` with extra spaces and a tab → both
   converted; `all` → the shown ones only (an attached setting stays attached, and its ID is refused at the prompt);
   Enter or end of input → none; a typed marker then a valid ID → converted after one re-ask, the marker nowhere in
   the output; two bad answers → exit 1, nothing written; a key renamed between the prompt and the write → the
   stale error, nothing written; rule warnings and held vault lines appear once; the result observer sees the final
   result once.
9. No prompt (no read from stdin at all) when stdin or stdout is redirected, with `--json`, with `--convert`, with
   `--dry-run`, or with no suggestions.

Break-it-once for the key tests: revert the piece of code a test exists for and show it fails (for example: the ID
hashed from the value; no widening; no unknown-ID check; the typed text echoed in an error; a full location split on
commas; the value-exclusion or env-entry refusal dropped; the attach-order swapped; no re-demotion; the prompt shown
with stdin redirected; no re-ask limit; a literal `all` passed to the second scan; a converted value redacted as a
plain member; the env-name check not run after conversion; an unrewritable conversion forced to be marked in place).
Say in each commit what you reverted and what failed.

## How to report

Commit in steps that each leave the suite green, test first. Your completion report: what you built, per decision
and acceptance test where it is tested, the break-it-once results, the final `./runtests.sh` summary line, and
anything in this brief you found ambiguous or had to interpret (say how you decided).

## Out of scope

Detection, demotion and the `Setting` outcome themselves (B5b); a prompt in `--dry-run` or `--json`; Windows support
for full locations.

## Amendment history

- 2026-12-13 r2: folded GLM and MiMo round 1 (both: not ready; both found the redaction and env-name ordering, the
  full-location grammar, unrewritable conversions, the attach case's value fate and stale IDs). Decisions 1 to 5,
  the prompt's separators, stale IDs and acceptance tests 1, 3, 4, 4b and 7 extended. Lesson for the experiment: some
  of the detailed brief's "implementation detail" was safety in disguise; it is now stated as outcomes.
- 2026-12-13 r3: round 2 (GLM: ready, three Minors; MiMo: not ready, one Important). Decision 4's last sentence no
  longer forbids `elsewhere` items for repeats elsewhere (MiMo 1, GLM 3); a relative path's error class (GLM 1, MiMo 2);
  non-suggestions under an attach entry (MiMo 4); the ID map per scan (MiMo 5); acceptance rows for a full-location
  flow value, an undecodable value, an `elsewhere` repeat and an env entry by ID (GLM 2, MiMo 3).
- 2026-12-13 r4: round 3 (GLM: one Important, MiMo: ready with Minors; both the same point): `no-target` is a
  suggestion's case, so `convert-option` replaces it, as it does `value-changed`; the trap says once per scan.
