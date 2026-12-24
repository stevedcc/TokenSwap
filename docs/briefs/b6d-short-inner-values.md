# Brief B6d: a short inner value doesn't hide an ordinary key name (#580)

Detail: full

Read AGENTS.md first. One commit per item, TDD, break-it-once, final review by the orchestrator. Base: `develop` at
`26144422` (brief B6c merged, #627).

## The owner's report and decision (2026-12-23)

Found on a real chart on the router VM after B6c. bitnami's `mariadb-galera/values.yaml` holds

```yaml
rootUser:
  password: <a secret>
mariadbConfiguration: |-
  [mysqld]
  wsrep_sst_auth="root:"
```

`mariadbConfiguration` is a stored block (left in place, `block`). Since B6c item 4 its inner values join S, so
`root:` is a secret member, its name form is `root`, S is matched by containment, and `rootUser` holds `root`:
`rootUser.password` prints as `[key].password` and the proposed name ends `-key-password` instead of
`-rootuser-password`. Before B6c the same happened only for a flagged (suspicious) block.

The owner: "Modifying the key is annoying", and `root` "is the kind of bad password that causes trouble". Decision:
**a short inner value is still redacted wherever it appears, except that it does not hide an ordinary key name.** This
narrows the owner's decision of 2026-12-14 (brief B5e item 1: "every inner value joins S, whatever its length"), for
short values and ordinary keys only.

## Item 1: short inner values are plain members

**Short** is `ShortValues.IsShortOrNumeric` (`TswapCore/Extract/ShortValues.cs`: fewer than 8 characters, or all
digits): the same definition as the short-repeat rule (B6c row 5). No new threshold, no word list.

**Ordinary key** is `OutputRedaction.IsOrdinaryKey` as it is (brief B5a D1: ASCII letters with single `.`, `_`, `-`
between runs, at most 40 characters). `OutputRedaction` already has the two member classes this needs (B5a D2): an
ordinary key segment is judged against secret members only; plain members are matched everywhere else.

Do:

1. `ExtractScan.Collect` (`TswapCore/Extract/ExtractScan.cs:918-930`): a member-only text (`j.MemberOnly`, an
   embedded block's inner value or one of its copies) that is **short-inner** goes to a new list, `shortInner`, in
   place of `s`.
   A member-only text is short-inner when the inner value it is a copy of is short once unwrapped: surrounding
   whitespace and line breaks trimmed, then one pair of matching `"` or `'` removed, then trimmed again (`password = "  root  "` unwraps to `root`: short). All the texts one counted value adds (itself, its quoted twin, their copies) share that one judgement. **Copies follow their value**
   (brief review, GLM I1 and MiMo C2):
   - `EmbeddedConfig.ValueCounts` adds a quoted value twice (`rooter:` and `"rooter:"`), and a block-style inner
     value keeps its line break: these follow the unwrapped value, so both are short-inner;
   - a long inner value's copies are all secret, whatever their own length: `password = %68%75%6E%74%65%72` is long
     as written, so its decoded copy `hunter` still hides `hunterUser`.
   - a text that is a copy of any long inner value is secret, whatever its other parents (the member loop makes one
     judgement of a text two inner values share: beside `password = hunterx`, the decoded copy of
     `token = %68%75%6E%74%65%72%78` is the same text and stays secret).
   Carry the fact from the member loop (`ExtractScan.cs:799-804`) to `Collect` on `FileJudgement` (private to
   `ExtractScan.cs`), not on `ScalarJudgement`, which is a shared declaration.
   The `shortS` list stays for what is left of it: a copy under 4 characters of a long inner value (secret, without
   encoded forms, as today).
2. `OutputRedaction`'s constructor (`TswapCore/Extract/OutputRedaction.cs:125-154`) gains a `shortInner`
   parameter after `shortS`: **plain** members (`_all` and `_plain`), matched by containment, with their encoded forms
   (`encoded: true`) only when the text has `ShortMemberLength` (4) characters or more. So a text under 4 characters
   keeps B5e item 1's rule (no whitespace-stripped, base64 or base64url forms). `_plain.RemoveAll(_secret)` stays
   after it: a text that is also a secret member for another reason (an item's value, a stored value) is secret.
   **The pair name** (MiMo C1): `UsablePairName` (`OutputRedaction.cs:493-496`) asks secret members only, so without
   more a pair `name: root` would become a stored secret's name. A pair name is judged as a key segment is: it is
   also refused when it is not an ordinary key (`IsOrdinaryKey`) and holds a short-inner member. Keep the
   short-inner members where `UsablePairName` can ask them alone; it must not ask the rest of the plain class (the
   pair name's own scalar is normally an N member, B5a D3).
3. Nothing else changes: which values `EmbeddedConfig` counts, the block's own judgement, long inner values (8
   characters or more and not all digits: secret members as today), `IsOrdinaryKey`, the vault's `ContainsStored`.
4. `docs/commands.md:1357-1361`: replace "even a short one, so a very short value can redact more than itself (an
   inner value `x` redacts `extraConfig`)" with the rule, in the doc's own term "ordinary key name" (`docs/commands.md:1559`):
   an inner value shorter than 8 characters or all digits does not hide an ordinary key name (an inner value `root`
   leaves `rootUser` readable) and is still redacted in any other key. The "What can still show, by design" list
   (`:1560-1572`) gains this case, and that paragraph's first sentence ("… at any length") is corrected. UK
   spelling. Fix any other sentence there this makes false.
5. The doc comments that state the old rule (`OutputRedaction.cs:68-80`, `:119-124`, `:156`, `ExtractScan.cs:786-789`,
   `:800-801`, `:928-929`) follow, citing "brief B6d (#580), the owner's decision of 2026-12-23". The comment on
   `MemberOnly` (`ExtractScan.cs:762-765`) is inside a shared declaration and stays as it is. The doc comment of
   `EmbeddedConfigTests.AShortInnerValue_JoinsSWithoutItsEncodedForms` (`EmbeddedConfigTests.cs:204`) may be
   reworded and the test renamed; its assertions stay.
6. Known consequences of "plain", all intended, each stated in the report with its test row or probe:
   - a suggestion under such a key prints its key path (`rootUser.token_url`) and still says no rule can be printed
     for the location (`SettingShapes.cs:238`, not changed here);
   - a `name:`/`value:` pair whose name is an ordinary key and holds the short value is named for it again
     (`env-db_hunterx_password`, not `env-0-value`);
   - an advice `<k>` and an attach field name still use `Matches` (all members), so they stay withheld where the key
     path now prints (`ExtractScan.cs:1020`, `redaction.Judged(fieldName)` at `AttachFields.cs:66`): not changed here;
   - a short value spelled across ordinary segments prints (`db.pass` beside inner value `db.pass`).

Every INI-style embedded block in a fixture has a section line and at least two configuration lines (as
`EmbeddedConfigTests.AShortInnerValue_*` builds them): an INI-style block with one line is never judged, and its row would pass
for nothing. Row j is the other kind: its block must parse as YAML with a nested block value
(`configuration: |`, then `spring:`, `password: |`, `hunterx`, each nested), the only shape in which a block-style
inner value is counted. Each "printed" row must fail before the change.

Tests first, in a new `TswapTests/Extract/ShortInnerValueTests.cs`, through the command (`ScanFixture`, as
`StoredBlockInnerValueTests` does), each asserting key path and name in `--json`, and that no long secret of the
fixture appears in any output (`ExtractVaultTests.NoValue`):

| Row | Input | Expect |
|---|---|---|
| a | the report's shape: a stored block with `wsrep_sst_auth="root:"`, and `rootUser.password: <V>` | key path `rootUser.password`; name ends `-rootuser-password`; also in text and under `-v` (text and `--json`) |
| b | the same with a flagged block (`configuration: \|` with `password = root`) | the same |
| c | row a with a key that is not ordinary: `root9.password`, and `my_root_1.password` | `[key].password`; the name holds no `root` |
| d | boundary: inner value of 7 letters (`hunterx`), key `hunterxUser.password` | printed |
| e | boundary: inner value of 8 letters (`hunterxy`), key `hunterxyUser.password` | `[key].password` (as before B6d) |
| f | the short text is also an item's value elsewhere in the run (`other.password: root`, which a rule stores) | `rootUser` is `[key]`: secret wins |
| g | an inner value under 4 characters (`Q7z`) and a key `my_Q7z_token` | `[key]`, as `EmbeddedConfigTests.AShortInnerValue_IsRedactedInKeyPathsAndNames` has it; that test and `AShortInnerValue_JoinsSWithoutItsEncodedForms` pass unchanged |
| h | real run (not dry) of row a | the stored secret's name ends `-rootuser-password`; `names` lists it |
| i | quoted twins: `wsrep_sst_auth="rooter:"`, `wsrep_sst_auth='rooter:'`, `password = "hunterx"`, each with key `rooterUser` / `hunterxUser` | printed |
| j | block-style inner value in a YAML-shaped block (see above), key `hunterxUser.password` | printed |
| k | a long inner value with a short copy: `password = %68%75%6E%74%65%72`, key `hunterUser.password` | `[key].password`; the name holds no `hunter` (as before B6d) |
| l | a suggestion under `rootUser` (`rootUser.token_url: <url>`) beside row a's block | listed with key path `rootUser.token_url`, rule withheld with the no-rule note |
| m | a `name: DB_HUNTERX_PASSWORD` / `value: <V>` pair beside a block holding `password = hunterx` | named for the pair's name |
| n | pairs whose name is not an ordinary key, each with a `value:` a value rule stores by its shape (`ghp_…`): `name: DB_HUNTERX_1` beside a block holding `password = hunterx`; `name: root9` beside row a's block | the pair name is refused (`…-0-value`); no name holds the short value; a real run's `names` neither |
| o | ordinary keys with separators: `root_user.password`, `root-user.password`, `root.user.password` beside row a's block | printed |
| q | two parents: a block holding `password = hunterx` and `token = %68%75%6E%74%65%72%78`, key `hunterxUser.password` | `[key].password` |
| p | a key of 41 letters holding `root` beside row a's block | `[key]` (not an ordinary key) |

If no existing test file's assertion changes, say so; if one
does, name it, quote the old and new assertion, and say which line of this brief requires it.

Unit rows for the constructor in `TswapTests/Extract/ExtractNamingTests.cs` (the B5a D1/D2 section): a short-inner member of 4 to 7 characters
matches a non-ordinary component in its base64 form; one under 4 does not; neither matches an ordinary key segment.

Break-it-once: send short-inner texts to `s` again; rows a, b, d, h, i, j, l, m and o must fail. Judge each text by its
own length only: rows i, k and q must fail. Drop the pair-name check: row n must fail. Revert all three.

## Item 2: the harness

The harness is a regression guard here: its generator writes no short inner value (`RunGenerator.Embedded()`), so
no run should differ. Run PropertyTests, MetamorphicTests and both differentials (DifferentialTests) at the default
size and at `TSWAP_GEN_RUNS=20000`, class by class, output to files under `/tmp`, never through a subagent. Expected:
all green with the base's decided-entry counts. The frozen `ExtractScan` passes no `shortInner`, so it keeps the old behaviour until the re-freeze;
if a differential does differ, list the
runs with `TSWAP_DIFF_LIST=1`: each must be a key path or name a short inner value no longer hides. Any other
difference: stop and report. Do not change the generator.

A property violation outside a decided entry: stop and report it with its seed; add no entry and weaken no
predicate without the orchestrator's ruling. If a decided entry's count changes, give base and end counts and why.

## Item 3: re-freeze

By `TswapTests/Extract/Harness/Frozen/FROZEN.md`'s procedure, base = item 1's commit (or item 2's if it changed a
frozen file). `FrozenCopy.Base`, FROZEN.md, and the base named in `docs/design/2026-12-secretlocator-plan.md` and the
design doc's amendment entry follow. After it the nine live files differ from the copy only by the allowed edits and
both differentials pass. A later fix to a frozen file is two commits again: the fix, then the re-freeze.

## Proof

`./runtests.sh` in full; PropertyTests, MetamorphicTests and both differentials at `TSWAP_GEN_RUNS=100000`. A final `git commit --allow-empty`
quoting the summary lines.

## Constraints

- Production changes only in `TswapCore/Extract/ExtractScan.cs` and `TswapCore/Extract/OutputRedaction.cs`, plus
  `docs/commands.md` and the two design docs' base. No change inside a shared declaration (FROZEN.md's table).
- No new rule beyond this one, no word list, no threshold other than `ShortValues.MinLength` and
  `ShortMemberLength`.
- Every run uses a temporary `HOME` and vault, as the test fixtures do; never a real vault.

## Report

Per item: what changed, tests added, break-it-once result, summary lines verbatim; the classified differing runs;
decided-entry counts base → end at both sizes; every existing assertion edited; a ledger of rulings with the cost
of each if wrong.

## Acceptance (the orchestrator's)

GLM and MiMo final reviews, sandboxed verify, CI, and the router VM dry run: `mariadb-galera`'s item prints
`rootUser.password` again, and every other difference against `345747e` is a key path or name a short inner value
no longer hides.

## Out of scope

Whether `root:` under `wsrep_sst_auth` should count as a secret at all (a user name with an empty password); row 16
(embedded-configuration blocks on the table's facts); SecretLocator stage B.
