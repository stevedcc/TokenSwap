# Brief B5d: choose which suggested settings to store as secrets (#557, #171)

Milestone 0.4: the gate before `v0.4.0-rc.2` (#552). Branch `brief/b5d`.

This is a **lighter brief** (an experiment, 2026-12-13): it states the outcome, the decisions already made, the
constraints and the acceptance tests. How to build it (types, method names, where the code goes, the exact wording of
messages) is yours to decide; read the code. The detailed version this replaces is commit 8e5dcca, kept for comparison
only: do not follow it. If something here is ambiguous or can't be built as written, stop and report.

## Before you start

B5d starts after B5b, B5a and B5c have merged into `main`. `git fetch origin`, `git merge --no-edit origin/main` (never
rebase). Read B5b's brief (`docs/briefs/b5b-extract-detection-noise.md`): item 1 (the `Setting` outcome: a
setting-shaped value is suggested, not stored), its demotion, and "No value is ever printed". If the `Setting` outcome
is not on `main`, stop and report.

## The owner's goals

- **Trying extract must never burn a secret.** No value, and no part of one, is ever printed, written to a log, or put
  in `--json`.
- Extract suggests setting-shaped values instead of storing them (B5b). **The user can pick suggestions to store as
  secrets anyway**: by a short ID with `--convert`, or by answering a prompt on a terminal, where IDs are separated by
  spaces.

## Decisions already made (not open)

1. **IDs.** Every suggestion gets a short ID such as `s-3f9a`: a hash of its *location* (real file path, key path,
   document, duplicate ordinal), never of its value, line, column or length. Four hex characters; when two suggestions
   of one run collide, every member of that collision group widens to 8 (then 16). IDs are the same in a dry run and a
   real run over unchanged files, and converting one suggestion does not change the others' IDs in that run. The
   report shows each suggestion's ID and the exact option that would store it (`--convert s-3f9a`); `--json` carries
   both too.
2. **`--convert`**, repeatable, takes: IDs (one or several in one argument, separated by commas or white space),
   `all` (every suggestion of this run; not mixed with IDs), or one **full location** (`<file>#<key path>@<document>`,
   the form attach entries use) per `--convert` argument. A full location is taken whole, never split: file paths can
   hold commas and spaces.
3. A full location may name any value scalar the scan read that holds no marker (adding protection is the safe
   direction), **except**: a value extract never stores (empty, null, a boolean, a reference or template: storing it
   would store `""` or `true` while the file stays unchanged), and a B5c list-form env entry (convert those by ID).
   Both are refused with an error that says how to proceed.
4. A converted value is stored and marked as any converted secret is, under its usual derived name. After converting,
   the demotion of B5b runs again, so a value that is now stored is never also a suggestion or an `elsewhere` item.
5. **An attach entry at the same location:** `--convert` wins for that run and no field is written, with a note saying
   so. But a secret-shaped value under an attach entry keeps B5b's "remove the entry" warning instead (that check comes
   first).
6. **The prompt** appears only in a real run on a terminal (stdin and stdout both not redirected), without `--json` or
   `--convert`, when there is at least one suggestion. An agent, a pipe or a script never sees it. It lists the
   suggestions with their IDs on stderr (stdout stays the report) and asks for IDs separated by spaces, `all`, or Enter
   for none. `all` means the suggestions *shown*: a setting an attach entry consumed was not shown and is not chosen.
   A bad answer is asked once more; a second bad answer stops the run with nothing written. End of input means none.
   Do not change the console classes, and do not flush held output before the prompt.
7. `--dry-run --convert …` shows what would be converted.

## Constraints

- **Typed input is never echoed.** No message, prompt or `--json` field contains anything the user typed after
  `--convert` or at the prompt. An error names *which* `--convert` argument by its position as a plain number ("the
  value at position 2"; no ordinal suffixes), never its text. The only IDs ever printed are ones this run generated.
- **An error writes nothing.** Every `--convert` or prompt error happens before any file or the vault is written; the
  files' bytes and the vault are unchanged, exit 1. A stale ID (a file changed since the dry run, or between the prompt
  and the write) is an error that says what to do, not a silent no-op; its wording must make sense for the prompt too,
  where the user typed no `--convert`.
- New stderr message templates go where the existing ones are registered, so the template tests cover them; the usage
  line and `docs/commands.md` (its generated command block is regenerated, see `CommandReferenceIsCurrent`) document
  the IDs, `--convert`, the prompt and the errors.
- Full locations are POSIX paths; their tests may be Unix-only.
- The usual rules: AGENTS.md, UK spelling, no hardware suites, `ykman`, `sudo` or real vaults; tests never use the real
  clock or sleep.

## Known traps (found in earlier reviews; respect them however you build it)

- A test's "nothing is printed" check must cover stdout, stderr and `--json`, for every secret in the fixture **and**
  for a unique marker string typed where an ID or location is expected.
- The ID map must be built once per run, after demotion and before conversion and attach, or IDs drift between a dry
  run and a real run.
- After the prompt, the scan runs again with the chosen IDs: dispose the first result exactly once, and don't print
  rule warnings or held vault lines twice.
- The template tests turn digits into `<n>`, so a position written as `2nd` would not match `1st`.
- A round-trip check of a written file compares parsed scalars (value, style, type), not bytes: the fill keeps the
  `# tswap:` comments.

## Acceptance tests

Write tests for at least these; each is something a user would see. Use the existing extract test fixtures.

1. A chart with one secret and three settings (`token_url`, `token_ttl`, `token_type`): the dry run and the real run
   print the same IDs, in text and `--json`; renaming a key changes its ID, inserting a comment above it does not; two
   suggestions forced to collide (a test seam) both get 8 hex characters while the third keeps 4.
2. `--convert <id>` in a dry run → that setting would be converted, the rest stay suggestions, exit 0. The same for
   `all`, for two IDs in one argument (comma or spaces), for two `--convert` arguments, and for `all` twice.
   `--convert all` with no suggestions → nothing converted, exit 0.
3. A real run with `--convert <id>` → stored under its derived name, a marker written, the written file reads back to
   the same scalars.
4. Full locations: a silent value and a suspicious value are converted (the suspicious run then exits 0); a file under
   `my dir,x/` is converted from one argument; a JSON `true` and `""` are refused; a B5c env entry named by index or by
   name is refused, and converts by its ID; a location naming nothing, a marker, or malformed (no `#`) is refused.
5. `token_url` with the same value in two files: `--convert` one → both stored, no suggestion, no `elsewhere` item.
6. Errors, each exit 1, files and vault unchanged, the typed marker in no output: an unknown ID, a stale ID, a bad
   second `--convert` (the message says position 2), `all` mixed with an ID, `--convert` with no value.
7. Attach: an attach entry at `token_url` plus `--convert <its id>` → converted, the note, no field written; with a
   secret-shaped value under the entry → B5b's warning, not the convert note.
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
with stdin redirected; no re-ask limit; a literal `all` passed to the second scan). Say in each commit what you
reverted and what failed.

## How to report

Commit in steps that each leave the suite green, test first. Your completion report: what you built, per decision
and acceptance test where it is tested, the break-it-once results, the final `./runtests.sh` summary line, and
anything in this brief you found ambiguous or had to interpret (say how you decided).

## Out of scope

Detection, demotion and the `Setting` outcome themselves (B5b); a prompt in `--dry-run` or `--json`; Windows support
for full locations.
