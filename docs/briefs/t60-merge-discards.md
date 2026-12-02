# Brief T60: a merge keeps the value it discards, warns, and lets a person use, restore or drop it (#312)

Issue: https://github.com/stevedcc/TokenSwap/issues/312. Milestone 0.3.3. Design:
`docs/superpowers/specs/2026-11-27-merge-discards-and-rollback-design.md` on branch `design/records-033` at **e874448**
(rounds 1-12; Part 1, §1.4a, Tests "T60", "Briefs", owner Decisions). The design's body is authoritative; its amendment
history only records why. This brief is Part 1 of that design; Part 2 (#197, the floors) is brief T61, which runs after
this one. A later design amendment is diffed against e874448.

**Design rounds 8-9 (2f1ed12), folded into the body below:** the silence rule (an OR of three) and R12 without its
"also the previous value" form; silent entries listed but never counted as open; R13 (position); R8 for any input,
with writes that would update a newer-format lineage refused; no kind byte (R3 moot); earlier-life entries (R14);
`field adopt` refuses a SECRET holding entries; every write carries `T` and `forgotten`; tied winners as a set (R15);
`burn` exempt from the entry cap.

**Design round 10 (6262c2f), folded below:** the upgrade step, numbered, in the docs and the release-note lines; the
caps' lifetime arithmetic in the docs; the `--clear` text and docs say a machine still holding the value as its current
value loses it too (confirmed by the owner on 2026-11-27, design Decisions 4); a bare Base32 seed handed out as text, the v0.3.0
earlier-life leak, the export warning naming the lineage, `S` alone and format 2, the `names` metadata cost; the v0.3.2
release check kept.

**Brief round 2 (MiMo r1, DeepSeek r1):** the base is main at 686f1fe; every T58 citation re-checked there
(`CommandValues`' refusal split and `BurnedSeedAdvice`, `RunCommand`'s burned warning and shifted lines); two Task 2
rows corrected to §1.4a (the `S` cap rows); the `Older032` test helpers T61 cites, with `LineageRule`; elevation words
on Windows (R16); `--ack`'s default scope is the design's "every open entry"; `Encode`'s limits; `UnsealedDiscards`
carried by writes; the entry predicate of `IsCurrent`; R13 "in place"; the full `:discarded` refusal and burned advice;
the missing break-it-once; `ForSecret`'s timing; the ownership notes; the release check without T61's files.

**Brief round 3 (MiMo r2, an adversarial Claude r2 with the controller's rulings, T61 review I-3 and I-8; design rounds
11-12, e874448):** a value write over a tombstone is always format 3 (C-1, with its step-table row); `LineageCopy`
carries each input's unsealed entries (I-1); `LineageRule` and `ComputedSet` public (I-2, M-1); entry sets filled only
on value writes and `vault reindex` (I-3); earlier-life texts "may be from before 'x' was deleted or created again
elsewhere" and a concurrent-create row (I-4); no `tocomment` marker for discarded values (I-5); the export warning
counts deleted secrets (I-6); the newer-format refusal decided from every input, and newer-format copies kept (I-7);
a break-it-once that can fail (I-8); the `--clear` rotation sentence (I-9); format 3 takes the whole folder (I-10);
the entry cap in `WriteAll`, so `vault merge` and `vault reindex` are capped too (T61 I-3); the newer-format flags in
Interfaces (T61 I-8); the test-input change dropped; R17 (the warning's command list) and R18 (the brief's own texts).

**Brief round 4 (MiMo r3):** a write whose merged list would not carry an input's newer-format `0x0103` bytes is
refused, `burn` and field writes included, before any file is touched (I-1; the round 3 "keep the copy" mechanism is
gone); `S` in two steps; the flag's three sites; `Encode` sorts nothing and rejects disorder, strict UTF-8; two spaces
before the `conflicts` status; R17 and the export count pinned or recorded as rulings.

**Brief round 5 (MiMo r4):** `vault reindex`, `SaveSecrets` and `WriteSnapshot` follow the newer-format rule too (I-1);
`With` returns a newer-format list unchanged; the cap rows pinned to a record created by this release; `ForcesFormatThree`
false for a newer format; the R8 warning's raise sites; `LineageEdit` and its two records as separate `internal` records; `SecretInfo.cs` and `Secret` out
of the ownership list; R1's wording; citations.

**Brief round 6 (MiMo r5):** main is now f2e3a5a, with `RunCommand.cs` and `docs/security-model.md` named as moved and
their lines given there (I-1; the two other SHAs the review quotes are not in this brief); R17 and R19 listed as design
departures with their reasons (M-1, M-2); `sameAs` in R18 (M-3); `Merge`'s null condition (M-4); the hint lines with
several secrets (M-5); `delete` at the entry cap needs no exemption, R20, with its rows (M-6); `SecretMatcher.BaseName`
strips `:discarded` (M-7); `--stamp` matches parsed values (M-8); the `Need`, `Restore` and `MergeBothWays` citations (M-9).

**Brief round 7 (MiMo r6):** `RunCommand.cs`'s f2e3a5a offset (+4 above about `:256`, +6 below) and the encoded-token
citation; the fingerprint set read `:847-876`; `LoadMetadata` `:1675-1846`; `FingerprintRedaction.cs` in the ownership
list and `Older032.cs` among the new files; `BurnedAdvice` returns `string?`; `Select` with no stamp; and, from MiMo's
observation, R21: a `{{name:discarded}}` line in `Prompt.cs`. (MiMo's `RecordWrites.cs:103-108` is not cited in this
brief; no change.)

**Brief round 8 (GLM r7, with the controller's rulings):** three more sanctioned assertion changes,
`RecordMergeV3Tests.cs:211` and `RunTotpTests.cs:398`, `:401` (I-1 b, c); `VaultMergeTests.cs:116` checked and needs no
change, so it is in the unchanged list (I-1 a); `export` reads metadata only on a record vault (I-1 d); five
departures declared, R22 (`tocomment` keeps entries in its index and leaves their values in place with a warning, I-2)
and R8's `burn`/field refusal among them, and `conflicts`' exit 1 under R18; and M-1 to M-13 (the incoming side of
`vault merge`, the `0x0103` tie position, R2's false conflict recorded, `--ack` at or below `Forgotten`, the `Summary`
forms, `Read`'s format 0 and empty data, `\z`, `RestoreDiscarded`'s `_values`, the note and R8 warning mechanisms, the
third seeded generator, two pinning tests, `conflicts <name>` validation, the delete line past 64). This brief's body is
authoritative; these round notes only record why.

**Brief round 9 (MiMo r8, with the controller's rulings):** `import` joins R17's warning row, with a test row (I-1; `create`
stays out); `UnsealedDiscards` is not in record equality (M-1); the mixed-versions sentence for `:discarded` markers
(M-2); `Summary` leaves out a secret `ForSecret` already warned about, with a test row (M-3); lineage joins insert in
stamp order, then cap (M-4); R22 keeps exit 0 and the docs say the stderr warning is the signal (M-5).

**Brief round 10 (GLM r9, with the controller's rulings):** a `:discarded` entry never reserves a span against another
token in `tocomment`, so it is left in place only when it is the sole match, and the M-11 burned-`y` pin flips (I-1);
`restore`'s usage-error text stays as it is, with `CommandArgumentErrorTests.cs:37-39` in the unchanged list (I-2); the
generators run once, at one named point (M-1); `vault merge`'s cap check before `beforeWrite` (M-2); `conflicts` a fifth
mixed-sudo command, its sudo-table rows, `MixedCommands` and the tokeniser (M-3); a set-aside literal block reported once,
and the continuation-line path (M-4); `UnsealedDiscards` cleared once sealed, and "never compare" (M-5); the newest
acknowledgement (M-6); the delete line from the opened record (M-7); R2's false conflict in "Mixed versions" (M-8);
`import`'s warning for a skipped name (M-9); `conflicts` in both agent allow-lists (M-10); the release check is the
controller's (M-11); `:211`'s behaviour change named and its test renamed (M-12); `conflicts`' and `restore`'s usage
errors (M-13); the acknowledgements sentence moved (M-14).

**Brief round 11 (MiMo r10):** R16's usage-line wording corrected (M-1); the masking label for a value shared with a
`:discarded` entry, and a discarded span failing the context rules, decided, with a row (M-2); the echoed `--by` label
escaped, with a hostile-label row (M-3); the "nothing written, keyring included" claim scoped to the cap and
newer-lineage refusals (M-4); `ValueLineageCodec`'s forward-compatibility doc comment (M-5); a release-note line for
`tocomment` (M-6); the export warning also counts a record with a format 2 conflicted copy (M-7, count chosen, with a row).

**Brief round 12 (GLM r11, with rulings for the controller to confirm):** `conflicts` and `restore --discarded` print an
entry's burn reason through `BurnedCommand.OneLine`, made `internal`, with a hostile-reason row (I-1); the export count's
read runs only under a new `FormatTwoRecords.SkipCountingEntries`, which only `export` passes, in both format 2 skip
branches (Minor 1); the set-less-entry rows are store-level, and the CLI's vault-wide `NotFingerprintedRefusal` is
pinned and documented (Minor 2); `VaultMetadata.cs` and `BurnedCommand.cs` in the ownership list (Minor 3); `import`
warns at its `writer.Find`, after the burned skip, through the cached open (Minor 4); the entry cap measures an
unsealed entry as sealed (Minor 5); `ReportKept` and the block-content branch report `SetAside` (Minor 6); the R13 row
with `0x0103` before `Fields` (Minor 7); R23, `ConflictCreated` warns on every command, R17 governing only the explicit
call (Minor 8); `export`'s metadata view opened with no warnings writer (Minor 9); the ordinally first `:discarded`
token reported (Minor 10); the suffix-listing docs and "`vault`'s mixed shape" (Minor 11); `vault merge`'s keyring
save before the newer-marker refusal named out of scope (Minor 12); `vault merge`'s own cap text, and
`SecretsDb.ResolveToken`'s refusal without `{where}` (Minor 13). The controller confirmed R23, the
`SkipCountingEntries` scope, the out-of-scope items (filed as #458) and `vault merge`'s cap text.

**Brief round 13 (MiMo r12, with rulings for the controller to confirm):** R24, every secret name in a text this brief
adds goes through `Validation.Printable`, with a hostile-name row (I-A); R25, `BurnedCommand.OneLine` also blanks
format, private-use, unassigned and unpaired-surrogate characters (M-G); the `SetAside` report placed before the
line path's first early-out (M-A); `FieldCommand.Escaped` made `internal` (M-B); `vault merge`'s cap text names
removing the stale copies (M-C); `MaxEntryBytes` documented as the record's total (M-D, the name kept); `export` in
the warning table (M-E); R13 worded as Task 2 (M-F); the table's "don't call it" clause points to R23 (M-H).

**Brief round 14 (GLM r13, with the controller's rulings):** `export`'s metadata view opened with `TextWriter.Null`,
since a null writer falls back to the store's (I-1); R26, `tocomment` reports every `:discarded` occurrence that no
other token's span overlaps as `SetAside`, whatever the context rules say, with a prose row (I-2, fail closed); the
"no entry" row of Task 5 corrected, `b` is an entry (M-A); the non-discarded name wins a shared value in `redact`'s
`SecretMatcher.Compare` and in `run`'s stream matcher, with a `redact` row (M-B); the entry cap measured after the
write's set filling, `PrepareDiscarded` moved into a pre-pass (M-C); never `Assert.Equal` a `DiscardedValue` (M-D; its
claim about `SecretRecord`'s equality rebutted, the brief's sentence was right); the golden fixture kept unchanged,
`0x0103` filtered out of its comparison (M-E); `apply`'s not-found text on a tombstone (M-F); the provider row's size
change on a first write (M-G); `--ack --stamp` on an acknowledged or silent entry (M-H); `SkipCountingEntries` reads the
copies in the main-file branch itself, and `export` names a record only its metadata view can't read (M-1's two points).

**Brief round 15 (GLM r14 + MiMo r14, with the controller's rulings):** R26 restated once, the most fail-closed
reading of MiMo I-1 and GLM Minor 2 together: a `:discarded` occurrence goes unreported only when another token's
replaced span overlaps it or another token's span of the same start and length is itself reported, on every path, the
block-range and same-token rules narrowed, T63's continuation reasons kept (MiMo M-1), `ReportKept`'s rule stated (M-2)
and the multi-line decision placed after the loop (GLM 13), with new rows; GLM 3's `UnreplacedLine` for an encoded
occurrence on a block-content line; `vault merge` runs `PrepareDiscarded(Keep)` before its early cap check and hands
`WriteRecords` the prepared records, so the check measures the set sealing computes and `SealedLength` is gone (GLM
I-1, with its row); one shared `CheckEntryCaps` reads every record's extension list the same way (MiMo's fold check);
the derivation, pre-pass and check run right after `CheckUnchanged`, before `TightenModes` (M-3); the cap is "more than
65,536", `Encode`'s bounds "more than" (M-5); `check` gives `Missing` for `x:discarded` with no entry, through a new
`ISecretLookup.HasDiscardedValue` (GLM 1); `VaultWriter`'s three entry commands refuse a newer-format lineage with R8's
text before naming entries (my addition: `Read` hides such entries, so they would have found none); the stream
matcher's filter pinned by a `FindMatches` row (M-4); `--stamp` overflow and pre-epoch stamps (M-6, GLM 7);
`ComputedSet` takes the caller's keys (GLM 8); the design Tests row M-A corrected named as a departure (GLM 10);
`burned`'s three other listings (GLM 11); the records' equality documented, records kept (GLM 12); the hostile-name row
scoped (GLM 4); `RunCommand.cs:135`'s f2e3a5a line (GLM 6). Rebutted: refusing `sectionLength` 0 in `Decode` (GLM 5; a
merged record's own unsealed entries decode through it, R1; the doc comment now says so). Left for the controller: GLM
9 (R8's `CommitWrites` refusal only "when it would write" would loosen the body's unconditional refusal). GLM 14 (the
number of pinned texts) noted, no change.

**Brief round 16 (GLM r15 + MiMo r15, with the controller's rulings):** R27, R2's false conflict kept (owner ruling
2026-11-30: legacy and mixed-version support is low priority while tswap has few users, so no fingerprint proof for a
format 2 holding), its two forms named in R2 (`vault merge` skips the record on every merge; a sync-conflict copy makes
the record unreadable), a `FormatTwoHolding` conflict whose texts say what happened and the way out instead of
"damaged", in "Mixed versions", the release-note lines and two rows (GLM I-1); `MaxEntryBytes` raised to 262,144
(256 KiB) with its arithmetic, a 65,536-character non-ASCII row, every cap figure and text updated, and the design's
64 KiB listed as a departure (GLM I-2); R26's occurrence span defined as the would-be `SelectToComment` span, with a
quoted row (GLM M-2), T30's short-value rule applied to discarded hits (M-4), (a) only when a replaced span covers
the occurrence whole (M-5), a T20 block's own multi-line occurrence not reported twice (M-1), discarded multi-line
lines in `multiLineLines` (M-3), each with a row and a break-it-once; `ConflictCreated`'s warning written to the
command's stderr (M-6); the newer-format limitation in R8's warning, and `conflicts <name>`, `{{x:discarded}}` and
`check` saying so instead of "none" (GLM M-7, MiMo M1); `conflicts` exits 1 when its listing left out an unreadable or
newer-format record (GLM M-8, in R18's spirit); `Encode` refuses an empty label and a 1-27-byte section, and `--by ""`
is no label (M-10); R18 quotes the design's "Exit 0 in both cases" and counts the exit codes as a departure (M-11);
the `:211` behaviour change also covers one value sealed twice without a set, on both paths (M-12; round 16 said "on the
metadata path", corrected in Task 6: both paths refuse, GLM t2r1 M2); `check`
passes the whole `x:discarded` token to `IsBurnedToken` (MiMo M2); `With` throws on two `0x0103` (M3); the `Keep`
bullet scoped to sealed entries (M4); `run`'s redaction map prefers a non-`:discarded` label (M5); the stream filter
compares short-form matches too (M6). No change: GLM M-9 (`check`'s `Ok` for several entries is documented, as GLM
says), GLM M-13 (the size of the brief; the implementer's per-task notes matter) and MiMo M7 (the single-file text
for a `sectionLength` 0 entry is cosmetic and the docs' "unreadable" wording covers it). MiMo M8 (GLM r14 Minor 9):
already ruled by the owner, the body keeps R8's unconditional `CommitWrites` refusal; no change.

**Brief round 17 (GLM r16 + MiMo r16, with the controller's rulings):** R27's load line reaches `names`, `list`,
`burned` and `conflicts` too: `LoadedRecord` carries the format 2 file names and the record's name, and one
`WarnFormatTwoHolding` with one dedupe set prints it at `LoadRecords`, `OpenFull` and `LoadMetadata`'s
`DecodeFormatTwo` (`:1833`), with `names` and both `conflicts` forms in the shared-folder row (GLM I-1);
`DecodeFormatTwo` fills `NewerLineageFiles` from the fold's `NewerLineages`, and `conflicts` also leaves out a listed
record whose own lineage is a newer format, with a two-arrangement row (GLM I-2); the cap counts entries only, so the
residual burn reason is 62,565 bytes, not 58,893 (round 16 charged the 3,672-byte header and then said the cap doesn't
count it), measured by a new `ValueLineageCodec.EncodedEntryLength` (acknowledgements, burn and set included), with a
codec row, a boundary row at 62,565/62,566 and a break-it-once (MiMo I-1, M-4); the maximal-value row pins the entry's
version, section and set unchanged and `--ack` adding one 29-byte acknowledgement, not the whole entry (MiMo I-2);
holdings agree pairwise, so R2's mixed case (a format 3 copy agreeing with both a format 2 holding and an entry) stays a
conflict, and R27's message says "keeps as", not "keeps only as" (GLM M-1, the controller's ruling: fail closed, text
softened), with a row; the lines a multi-line replacement or T20 adoption removes are scanned for `:discarded` hits
that cross the removed text's edge, reported `SetAside`, in both branches, with a row (GLM M-2, the controller's
ruling); `FieldCommand.IsShown` made `internal` for `OneLine` (GLM M-3); `--ack`/`--clear` on no record or a
tombstone without entries give `Secret 'x' not found`, exit 1, with a row (GLM M-4); `vault merge`'s R27 text says
to upgrade every machine first, since `vault reindex` writes the format 3 marker (GLM M-5, MiMo M-1 a), and R2's
"that folder" is "both folders"; the sync-conflict line says how a moved-out file can be read again (MiMo M-1 b);
R2 and R27 say only the new lines avoid "damaged", `UnreadableRecordText` keeping it (MiMo M-2, kept as round 16
decided); `WholeValueToken` returns the first `:discarded` match by the tie-breaks when no other token matches the
whole block, since round 16's "sole" left an indented block matched by two entries reported nowhere (MiMo M-3, a
fail-open), with a row; the docs say `--clear` and `restore --discarded` can leave a record over a cap (MiMo M-5).
Kept: `check`'s acceptance of `# tswap: x:discarded:totp` as `x:discarded`, the same as `:previous:totp` today (GLM
M-7, the controller's ruling; Out of scope, a follow-up). Rebutted: GLM M-6 (`VaultMergeTests.cs:116` does set a
value aside: `both` was rotated from `base` on each machine, `:70`, `:77`, `:83`, laptop's write wins, `:104`, and `B`
is `Stamp.Zero`; the brief's reasoning stands, with that evidence added).

**Brief round 18 (GLM r17 minors):** GLM and MiMo both answered "Ready to implement: yes" on f1efa9e (round 17), with
no Critical or Important finding; this round folds their Minors. `origin/main` (3e8341e: T65, T66 and a README change)
merged into `brief/t60`, and the Base paragraph restated at 3e8341e with every moved citation named (GLM M1; T66
touches no cited line). A tombstone whose lineage is a newer format gets R8's text (or `conflicts <name>`'s
newer-format text), decided before "without entries", in all four entry commands, with a writer row and a CLI row
(GLM M2). R27's shared-folder row split: `names`, `list` and `burned` in Task 3, with `list`'s `AnyUnreadableText`
refusal and `burned`'s listing pinned, the two `conflicts` forms in a Task 5 row (GLM M3, M7). `:193` and `:210`, and
`lines[i..(multi.Last + 1)]` (GLM M4, MiMo Minor 2). Every conflicted fold zeroes its decoded inputs in
`FoldConflictCopies`' catch, a fail-closed tightening, with no row (no seam shows the arrays; GLM M5). The cap
sentence says "passes `Encode` and overruns the cap", R27's sync-conflict clause reads "it may hold the only copy of a
value", and `get` is listed under `OpenFull` only (GLM M6, MiMo Minor 3). R27's dedupe set gains a file name only when
its line is written to a writer that is neither null nor `TextWriter.Null`, with a row (GLM M8, fail closed). R27's
`<file>` defined as `LoadedRecord.FileName`, the set keyed by it (MiMo Minor 1). Every other `RecordConflictException`
keeps `FormatTwoHolding = false` (MiMo Minor 4). The `WholeValueToken` tie-break for a `:discarded` whole-block match
keeps "live over burned" as its middle key, which never separates two `:discarded` hits (GLM M10). The
`LoadMetadata_WarnsLikeTheFullLoad` range is `:231-265` (MiMo Minor 5). Kept as ruled: `check`'s acceptance of
`# tswap: x:discarded:totp` (GLM M9; Out of scope already lists it). Noted only: the brief's size (GLM M11).

**Base.** Main at 686f1fe (T58, cd1a5e7, and T62, #439, merged), already merged into `brief/t60`; the implementer
merges `origin/main` into `brief/t60` again before starting (a merge, never a rebase). This brief builds on T58's record
extension `0x0101` (`ValueKinds`), `CommandValues` and its token grammar. Every line number below is checked at
686f1fe. Main has since moved to 66c3620 (T63: `SecretMatcher.cs`, `ToCommentCommand.cs`, `FieldSecretCheck.cs`,
`BrokerRedactor.cs`); the `SecretMatcher` lines below are given at 66c3620. Main is now at f2e3a5a (T64 merged after
T63). T64 moved lines this brief names in two files, both known-moved under the rule below: `TswapCli/Commands/RunCommand.cs`
(a `BashLauncherRefusal` check inserted above the token loop, so lines from `:140` are 4 later up to about `:256` and
6 later below it, where T64 added two more; the f2e3a5a numbers given beside each line are authoritative) and `docs/security-model.md` (the `:186` non-goal cell rewritten in place; no
line moved, so `:209` holds at f2e3a5a). **The base is now main at 3e8341e** (round 18, GLM r17 M1: T65, #449, T66,
#466, and a README change merged after f2e3a5a; merged into `brief/t60` at 3b2c64f). Checked against
the diff f2e3a5a..3e8341e: T66 (the YubiKey OTP write, `CliHost.cs`, `Vault/*OtpKeys*`, `SdkYubiKeyService.cs`,
`docs/superpowers/fido2-owner-checks.md`) touches no line this brief cites (`CliHost.cs:84` holds; its edits at `:76`,
`:142`, `:144` are in place), and the README change touches no cited file. T65 moved lines in five cited files, all
known-moved under the rule below (comments, T65's lone-CR views for `redact`, `otpauth-migration` classification;
no member or behaviour this brief relies on changed: `tocomment` still calls `ViewHits(content, anyLineBreak: false)`,
and `RawHits`, `Entries`, `SelectToComment`, `WholeValueToken` and the main loop are unchanged):
`TswapCore/RecordVaultStore.cs` (one doc line added in `Tombstone`'s comment at `:1604`, so every line from `:1605`
cited below is 1 later at 3e8341e: `Tombstone` `:1607-1611`, `WriteSnapshot` `:1619`, `LoadMetadata` `:1676-1847`, its
print loop `:1809-1810`, `DecodeFormatTwo` `:1825-1846` with the text at `:1834`, `MergeRecords` `:1904` with
`beforeWrite` `:1944`, `WriteAll` `:1990-2055`, `PrepareV3` `:2065-2095`, `OriginId` `:2231`; lines up to `:1603`,
`FoldConflictCopies` `:1217-1269` included, are unchanged); `TswapCore/SecretMatcher.cs` (24 lines added between
`:39` and `:86` at 66c3620, so every `SecretMatcher` line cited below, all of them after `:86`, is 24 later at 3e8341e:
`:148` → `:172`, `:212` → `:236`, `:273-277` → `:297-301`, `:327` → `:351`, `WholeValueToken` `:422-440` →
`:446-464`); `TswapCore/Totp/ValueKinds.cs` (3 comment lines after `:21`: `With` `:91-110` → `:94-113`);
`TswapCore/Redaction.cs` (`Variants` `:22` → `:23`; T65 adds a lone-CR form to its list, which only widens the
absence sweep's forms); and `docs/agent-integration.md` (a `totp` row added at `:26`, so `:27` → `:28`, `:80-90` →
`:81-91`, `:84` → `:85`, `:96-97` → `:97-98`, `:101` → `:102`); and `docs/commands.md` (5 lines added after `:629`,
so the "Tokens and markers" table `:640-645` → `:645-650` and the sentence after it `:648` → `:653`; `:608` holds).
Every other cited file is unchanged since the SHA its lines are given at, or changed only away from the cited lines
(`AGENTS.md`, `Apply.cs:41`, `SecretRecord.cs:36-37`, `RunCommand.cs:534`, `docs/commands.md:84`,
`docs/security-model.md` `:172`, `:298`, `:302` and after `:385`, `Validation.cs` after `:331`). The line numbers below keep the SHAs they name. If a later main moves a place this brief names, follow the member it names and say so in the commit; stop and
report only when the member or its behaviour changed.

Read AGENTS.md and CLAUDE.md first ("The record store", "Privilege Boundary", "Token Substitution"). Then:
- the design's Part 1 (§1.1-§1.10) and §1.4a in full; its Tests section, "T60 (#312)";
- `TswapCore/Keyring/RecordMerge.cs` (all), `RecordWrites.cs` (all), `RecordMetadata.cs`, `SecretRecord.cs`;
  `SecretRecordCodec.cs:58-92` (the format 3 layout), `:593-651` (`SealValue`, `OpenSealed`), `:808-908` (`ParseMetadata`),
  `:1008-1021` (`WriteStamp`, `ReadStamp`);
- `TswapCore/RecordVaultStore.cs`: `OpenSecret` (`:586-654`), `OpenFromMetadata` (`:731-810`), `CommitWrites`
  (`:828-917`), `CarriesEdits` (`:923`), `WithMissingSets` (`:965-1003`), `OpenValueSection` (`:1053-1080`), `ToSecret`
  (`:1105-1125`), `CopyNote` (`:1198-1201`), `FoldConflictCopies` (`:1217-1269`), `Reindex`/`IsCurrent` (`:1401-1455`),
  `NextRecord` (`:1533-1586`), `Tombstone` (`:1606-1610`), `WriteSnapshot` (`:1618`), `LoadMetadata` (`:1675-1846`),
  `MergeRecords` (`:1903`), `WriteAll` (`:1989-2054`), `PrepareV3` (`:2064-2094`);
- `TswapCore/SecretEntry.cs`, `PendingWrite.cs`, `SecretInfo.cs`, `VaultView.cs`, `VaultWriter.cs`, `ISecretLookup.cs`,
  `Models.cs:236-336` (`SecretsDb`), `Validation.cs:1-60` and `:160-180`, `Apply.cs:1-110`, `Check.cs:150-175`,
  `SecretMatcher.cs:280-420`, `Fingerprints/FingerprintIndex.cs:40-75`, `Totp/CommandValues.cs`, `Totp/ValueKinds.cs`;
- `TswapCli/CommandContext.cs:50-70` and `:349-367`, `Commands/FieldCommand.cs:240-320` (`field adopt`), `TswapCli/FingerprintStreamMatcher.cs:64-72`,
  `TswapCli/FieldWhoSource.cs`, `Commands/RunCommand.cs:140-200` (`:144-204` at f2e3a5a), `NamesCommand.cs`, `RestoreCommand.cs`,
  `DeleteCommand.cs`, `ExportCommand.cs`, `CliJson.cs`, `CommandRegistry.cs`;
- the tests `RecordMergeTests`, `RecordMergeV3Tests`, `RecordWritesTests` (both parity tests, `:367`, `:525`),
  `RecordConflictTests` (the conflict copy names, `:120-123`), `VaultMergeTests`, `MetadataCommandTests`,
  `WriteCommandDecryptionTests`, `RunEnvTests`, `TswapTests/Totp/RunTotpTests.cs`, `FleetMachine.cs`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase; stop and
report when the brief can't be built as written.

**Existing assertions that change, and only these.**
- Task 5: T58's suffix-pinning assertions, `FieldTokenRefusalTests.MalformedMessage` and `.MarkerMessage`
  (`FieldTokenRefusalTests.cs:24`, `:135`), and `RunEnvTests`' `Exactly` (`RunEnvTests.cs:227`) with its `{{x:bogus}}`
  row (`:241`). Sanctioned by the design ("Briefs"): each pins the list of token suffixes, which gains `:discarded`.
  Also `RunTotpTests.PreviousTotp_IsAnUnknownSuffix`' two `Assert.Contains` pins (`TswapTests/Totp/RunTotpTests.cs:398`
  and `:401`), which the design's "exactly … and no others" list misses (a departure from that list, sanctioned by the
  controller in round 8, GLM r7 I-1 c): `:398` becomes
  `Unknown token '{{t:previous:totp}}': the suffixes are ':previous' (the value the last rotation replaced), ':totp' (the current code of a TOTP seed) and ':discarded' (a value a merge set aside).`
  and `:401` becomes `Unknown marker '# tswap: t:previous:totp' (line 1): the suffixes are ':previous', ':totp' and ':discarded'.`
  (Task 5's texts); the rest of that test unchanged. These are the only tests at f2e3a5a that pin a suffix text.
- Tasks 2 and 3: the tests that pin a record's whole extension list after a value write, a delete, or a merge that
  now sets a value aside, because each such record now carries a `0x0103` extension (a value write makes the lineage
  exact, §1.4 rule 4 and §1.5; a merge of a lineage-less tombstone or first value with an older value keeps that value,
  §1.1's D2 fallback with an empty `S`). **Sanctioned by the owner on 2026-11-27** (the design doesn't
  name them). Merges (Task 2): `RecordMergeV3Tests.MergeAll_Tombstone_DropsFields_KeepsOtherExtensions` (`:406`) and
  `.MergeAll_RecreatedWithoutFields_ThenTwoStaleCopies_NoOldFields` (`:449`);
  `RecordStoreV3Tests.VaultMerge_V3TombstoneWithAnExtension_IntoAnUnmarkedFolder_KeepsItAndWritesV3` (`:388`). Writes (Task 3):
  `RecordWritesTests.Create_WithoutFields_WritesEmptyExtension`, `.Create_AfterDelete_NewSinceNoOldFields`,
  `.Extensions_SurviveEveryWrite` (its `NewVersion` and `Tombstone` lines, `:189`, `:191`; the `Burn` line `:190` stays),
  `.Tombstone_DropsFields_KeepsOtherExtensions` (`:260-261`); `RecordStoreV3Tests.AnyV3RecordRead_CreateWithoutFields_WritesAnchor`
  (`:116`); `MigrateToRecordsTests.Migrate_WritesFieldsAnchor_SinceIsVersion` (`:154`); and
  `SaveSecretsGoldenTests.SaveSecrets_MatchesItsGolden`. Each changes
  in one way only: the list it asserted is compared with the `0x0103` entry left out
  (`.Where(e => e.Type != ValueLineageCodec.Type)`), and one added assertion pins that entry's `AsOf` (writes) or its one discarded version (merges).
  **The golden fixture (`TswapTests/Fixtures/save-secrets-golden.json`) is not regenerated** (GLM r13 M-E: regenerating it
  would move the oracle with the code): the test's `Step` (`SaveSecretsGoldenTests.cs:79`) describes each record with
  its `0x0103` left out (`r.State with { Extensions = [.. r.State.Extensions.Where(e => e.Type != ValueLineageCodec.Type)] }`
  before `Describe`; `BareRecordVault.Describe` itself unchanged), and the added assertion pins, in the marked history,
  the last step's `alpha` `0x0103` `AsOf` (its version). Its unmarked history is changed by hand from the "create beta
  again" step on (**sanctioned by the owner on 2026-12-01**, Task 3, with R34: `SaveSecrets` writes a new life in
  format 3, so `beta`, and every record written after it in that folder, which then holds a format 3 file, are format 3
  with fingerprints and their `Fields` extension; no `0x0103`, which the filter leaves out); the marked history is
  unchanged. Any other difference in the filtered output: stop and report it.
- Task 2: `RecordMergeV3Tests.MergeAll_DamageInASupersededVersion_IsIgnored` (`:211`), its tombstone line only
  (**sanctioned by the controller in round 8**, GLM r7 I-1 b; the design's rule 2 gives it, the design doesn't name
  it). The tombstone there (`Tombstone(S(3000))`) has no lineage, so `B` is `Stamp.Zero` (§1.1's D2 fallback: no
  previous, `S` empty), both damaged copies `a` and `b` become candidates under the one stamp `S(1000)`, and their
  plaintexts differ: §1.4 rule 2's conflict, in every order. The line becomes
  `Assert.Null(MergeEveryOrder([a, b, Tombstone(S(3000))]));` (the record is unreadable on both paths until the damaged
  copy is removed), and one assertion is added: a tombstone whose format 1 lineage is exact and lists `S(1000)` in
  `Superseded` still gives `RecordType.Tombstone` (damage in a version the winner knowingly superseded is ignored). The
  first half of the test (the winner `z` with previous `w`, `B` = `S(2000)`) is unchanged. The test is renamed
  `MergeAll_DamageInAKnowinglySupersededVersion_IsIgnored_UnderALineagelessTombstone_IsAConflict` (GLM r9 M-12: its old
  name no longer holds for the tombstone line). This is a behaviour change: a lineage-less tombstone (written by 0.3.2
  or older) over two copies of one stamp holding different values, which 0.3.2 reads as deleted, is now unreadable
  until the damaged copy is removed (fail closed). The same change covers two stale copies of one stamp that hold one
  value sealed twice (different sections, as two machines that each converted it from format 2 write it) with no
  fingerprint set to prove them equal: also a conflict now, on both paths, since no merge decrypts a sealed section to
  compare (as Task 2's "different sections with one set missing" row; GLM r15 M-12; pinned on both paths by
  `TwoCopiesHoldingOneLosingStampAsCurrent_DifferentSections_OneSetMissing_ConflictOnBothPaths`, GLM t2r1 M2). The commit message names
  both with this reason, and the release-note lines (Task 6) carry them.
- **Sanctioned during implementation** (Tasks 2-5; GLM t4r8 M10: this list names every one). Each commit message names
  its change:
  - Task 3, **owner, 2026-12-01** (R34): `SaveSecretsGoldenTests.SaveSecrets_MatchesItsGolden`'s fixture, its unmarked
    history from the "create beta again" step on (above). Without it `VaultWriterTests.PerRecordWrites_MatchSaveSecrets`
    (marked: false) differed, format 2 against format 3.
  - Task 3, **controller**: `ValueLineageMergeTests.Writes_CarryTheUnsealedPlaintexts_OfTheEntriesTheyKeep` (a Task 2
    test), its `delete` row: no entries and no carried plaintexts after a delete (Task 2's own "none after a `delete`").
  - Task 4 round 5, **owner, 2026-12-01** (R29): `ToCommentBlockScalarTests.Keep_TwoTrailingBlankLines_KeptInTheValue`,
    its `blank: "      "` row (T20): a stored `Pem + "\n  \n  \n"` is adopted (the same output and change count), a
    stored `Pem + "\n\n\n"` leaves the file unchanged, the `Pem + "\n"` line is unchanged, and its comment says a
    blank line's spaces beyond the indentation are content, as YAML reads them. The `blank: ""` row is unchanged.
  - Task 4 round 7, **owner, 2026-12-01** (R31): `ToCommentLineBreakTests.CompetingMultiLineValues_TheLongerFirst`
    (T50b) asserts both values reported, `(1, 2, "s1", UnconvertedValue)` and `(2, 3, "s2", NotWholeValue)`: `s1`, which
    the selection drops because `s2` overlaps it, was reported nowhere before. Nothing else in it changed.
  - Task 4 round 7, **controller** (R30, R31): this brief's own round-6 rows
    `ABlockWithAHeaderTswapDoesntRead_IsReportedOnItsHeaderLine` and
    `ABlockTswapRefusesToRead_IsLeftAndReported_ForACurrentValueAndAnEntry` expect the safety net's report for a block
    holding the value; an unrelated value keeps the block warning.

  Changes to rows that T60 itself added are otherwise not listed here (they were only strengthened, or their
  expected texts built through `ConflictDisplay.Elevated` for Windows, R16); every commit message names them.
- No test-input change: `RecordStoreSelectiveReadTests.LoadMetadata_WarnsLikeTheFullLoad` (`:231-265`) plants two
  first values, but the copy (`now - 4000`) wins, so the entry is the main file's value and the copy's `Note:` (which
  `:262` asserts) still prints, with the name added on both load paths alike. It stays unchanged.
- `RecordMergeTests.MergeBothWays` (`RecordMergeTests.cs:28-37`) merges plaintext records with no `Sealed`, so a loser
  becomes an unsealed entry and is merged again with its source (`Merge(ab, a)`, `Merge(ab, b)`, `Merge(ab, ab)`). Its 11 calls must
  keep passing unchanged (I-1): `ValueValue_TheNewerHlcWins` (`:105`), `ValueValue_EqualHlc_TheLargerOriginWins` (`:113`),
  `TombstoneValue_TheNewerWins_EitherWay` (`:121`, `:123`), `BurnOfTheCurrentVersion_VsTheSameValueUnburned_IsBurned`
  (`:132`), `BurnOfAnOlderVersion_VsANewerValue_TheNewerValueWins_AndTheBurnIsHistory` (`:145`),
  `BurnBurn_OfTheSameVersion_KeepsTheEarliest` (`:159`), `DeleteThenBurn_StaysDeleted_TheBurnIsHistory` (`:172`),
  `BurnThenDelete_StaysDeleted_TheBurnIsHistory` (`:183`), `BurnHistories_MergeToTheSameTruncatedList_InBothOrders`
  (`:201`), `ThePreviousValue_TravelsWithItsVersion` (`:237`).

Any other existing assertion that fails: stop and report it (name, line, why). That includes the three seeded generators
`RecordMergeV3Tests.MergeAll_RandomCopies_OrderIndependentAndIdempotent`,
`RecordWritesTests.MergeAllMetadata_MatchesMergeAll_OrRefuses_OnRandomCopySets` and
`RecordStoreMetadataTests.LoadMetadata_FoldsConflictCopies_LikeTheFullLoad` (`:274`, seed `6_12`, whose `conflict > 3`
and `merged > 20` counts can move): they may now draw two copies holding one losing stamp under different sections
without sets, which Task 2 makes a conflict. Don't change their seeds or their thresholds. Run all three once, at one
point: in Task 2, as soon as `MergeAll` and `MergeAllMetadata` call `ValueLineageMerge.Merge` (the wiring below) and
before Task 2's commit; if any fails, stop there and get the controller's ruling, not at the end.

These stay unchanged, and the brief is written so they do: `MetadataCommandTests.Names_DecryptsNoValue` and
`Burned_DecryptsNoValue`, `WriteCommandDecryptionTests.Rotate_DecryptsOnlyTheCurrentValue` (`:401`),
`PromptTests.Prompt_RunBullet_SaysScriptBlock`, `SecretValueOutputTests`, the three `restore` rows of
`CommandArgumentErrorTests` (`CommandArgumentErrorTests.cs:37-39`, `Usage: sudo tswap restore <name>` for `restore`,
`restore a b` and `restore --name`: Task 5 keeps that usage-error text, GLM r9 I-2),
`CommandReferenceTests.Subcommands_TokenisesBothUsageShapes`' three assertions (Task 5 adds a fourth),
`RecordWritesTests.RecordWrites_MatchNextRecord_OnRandomStates`
(`:367`, no input change: Task 3 adds its own parity test),
`WriteCommandDecryptionTests.Import_DecryptsNoVaultValue` (`:649`: `import`'s warning reads `writer.Record(name)`
through the open `writer.Find` already made, so its `_records` set is unchanged, Task 4, GLM r11 Minor 4), and
`VaultMergeTests.TwoCopiesEditedSeparately_MergeToTheRulesResult_InBothDirectionsToTheSameState` (`:116`, GLM r7 I-1 a,
checked in round 8): its folders come from `InitRecordVault`, which `init` marks `record-format 3`
(`RecordVaultTestSupport.cs:28-39`), so home's `add both` (`:77`) writes `home-edit` with a sealed section; `both`
was rotated from `base` (`:70`) on each machine (`:77`, `:83`) and laptop's later write wins (`:104`), so `home-edit`
is a concurrent value and an entry after either merge (`B` is `Stamp.Zero`: laptop's lineage is exact with `ExactFrom`
`Stamp.Zero`, as `ingest` created it; `home-edit` ∉ R ∪ S ∪ T; GLM r16 M-6's "no entry arises" is rebutted); each
direction's `vault merge` sets that value aside from the same file bytes (home's main file, or its copy in home's
snapshot), so both folders' `0x0103` hold the same section and `SameState` holds. The design's §1.4a claim 4
exception (two ciphertexts of one plaintext) needs format 2 copies converted on different machines, which this test
doesn't have. If it fails, stop and report: it means a merge seals or re-encodes an already sealed entry.

Tests never read the real clock (`FleetMachine.Time`, fixed `TimeProvider`s), never sleep, and use inert marker values.
No test, message or log prints a value, seed or URI. `SpellingTests` scans `.cs` files too.

**File ownership** (design "Briefs"; T61 follows on the same files, so keep to this list). New:
`TswapCore/Keyring/ValueLineage.cs`, `TswapCore/Keyring/ConflictDisplay.cs`, `TswapCli/Commands/ConflictsCommand.cs`,
`TswapCli/ConflictWarnings.cs`, `TswapTests/Older032.cs` (the helpers, Interfaces), the new test classes. Edited: `RecordMerge.cs`, `RecordWrites.cs`, `SecretRecord.cs`
(one property), `SecretRecordCodec.cs` (two helpers extracted, Task 1), `RecordVaultStore.cs`, `SecretEntry.cs`,
`PendingWrite.cs`, `VaultWriter.cs`, `VaultView.cs`, `VaultMetadata.cs` (`NewerLineageFiles`, `SkippedWithEntries` and
`FormatTwoRecords.SkipCountingEntries`, GLM r11 Minor 3), `Models.cs` (`SecretsDb` only: `DiscardedSuffix` and the `:discarded` refusals), `ISecretLookup.cs`
(its contract comment and `HasDiscardedValue`, Task 5), `Validation.cs`, `Apply.cs`, `Check.cs`, `ToCommentProcessor.cs`, `SecretMatcher.cs`, `Totp/CommandValues.cs`,
`SecretProcessor.cs` (`SkippedReason.SetAside`, R22), `Fields/FieldSet.cs` (registry comment), `Prompt.cs`; in
`TswapCli`: `CommandContext.cs`, `FieldWhoSource.cs` (make `ValidateBy` internal), `Commands/BurnedCommand.cs` (make
`OneLine` internal and widen it, R25; nothing else, GLM r11 I-1), `FingerprintStreamMatcher.cs`,
`CliJson.cs`, `CommandRegistry.cs`, `Commands/FieldCommand.cs` (the adopt refusal, Task 5; make `Escaped`, `:424`, `internal`, MiMo r12 M-B, and `IsShown`, `:458-460`, `internal`, R25, GLM r16 M-3), `ElevatedCommand.cs`
(`Quoted`, R16), `Commands/ToCommentCommand.cs` (R22's warning, Task 4), and the commands that warn (Task 4) or change
(Task 5); in `TswapTests`, besides the new test classes and the sanctioned changes above,
`Docs/CommandReferenceTests.cs` (`MixedCommands`, `SudoTableDrive`'s two `conflicts` drivers and one added assertion,
Task 5) and `Docs/CommandReference.cs` (`Subcommands`' mode-option rule, Task 5); docs in Task 6, plus
`docs/agent-integration.md` (its allow-list, Task 6) and `docs/commands.md`'s sudo section (Task 5). (`Commands/FingerprintRedaction.cs` needs no change since round 8: `tocomment` builds its
index with entries, R22.) `RecordMetadata.cs` is in the design's T60
list but needs no change here (the lineage is an extension); an edit is allowed if one turns out to be needed.
`Models.cs` is in the design's T61 list too; T60 edits `Secret` and `SecretsDb` there first (the briefs are serialised). Don't touch `TswapCore/Vault/VaultUnlocker.cs`, `KeyringUnion.cs` or
`VaultCommand.cs` (T61's).

## What is wrong (evidence)

Two machines rotate one secret before they sync. The merge keeps the later value and nothing else:
`RecordMerge.MergeAll` retains only the winner's current and previous versions (`RecordMerge.cs:124-131`) and says so
("Versions the winner doesn't retain are ignored", `:92-93`); `MergeAllMetadata` likewise (`:220`). The next write of
that record writes the merged state and deletes the folded copy (`RecordVaultStore.cs:2044-2045`), so the losing value
is gone from every file. The only sign is a `Note:` per copy naming the hashed file, "Combined by the merge rules"
(`CopyNote`, `:1198-1201`, printed at `:801`, `:1244`, `:1772`). If machine A had already set its value at a service
(`rotate db-pw && run psql … ALTER ROLE`), the service now holds a value the vault doesn't, and `{{db-pw:previous}}`
gives the common base, not A's value (`VaultView.ResolveToken`, `VaultView.cs:183-222`).

## Rulings where the design was silent or the code disagreed

These are decided here; each is marked where it is used. Seven decisions depart from the design's body, which is
otherwise authoritative: **R8**'s refusal of a `burn` or field write that would drop a newer build's `0x0103` bytes
(§1.3 and §1.4 rule 7 keep them byte for byte or let the whole-list rule drop them), **R17** (§1.8's command table),
**R19** (§1.5's entry count), **R21** (the design's prompt line, which has no `:discarded` token), **R22**
(`tocomment` writes no marker for an entry, where §1.10's shared index would have it write one), **R18**'s exit codes
of `conflicts` (§1.9 says "Exit 0 in both cases" right after naming `Secret 'x' not found`, design lines 1085-1086 at
e874448; this brief gives exit 1 for a missing name, and for a listing that had to leave out an unreadable or
newer-format record; GLM r15 M-8, M-11) and the entry byte cap, **256 KiB** (`MaxEntryBytes`, Task 1; §1.4 "Bounds"
says 64 KiB, design line 800, which is smaller than one value of the longest length a person can ingest; GLM r15
I-2, the controller's ruling). The design's
"Briefs" list of sanctioned assertion changes is incomplete too (it misses `RunTotpTests.cs:398`, `:401` and
`RecordMergeV3Tests.cs:211`, sanctioned above), and one of its Tests rows is wrong: "B clears `a`; A (unmerged,
holding `a` current) rotates `a`→`a2`; merge" says "no entry" (design line 1637 at e874448), but §1.1 makes `b` an
entry, as Task 5's row says (GLM r13 M-A, GLM r14 Minor 10). The implementer's report names all of these, and the
controller carries them into the design's next round.
- **R1, unsealed entries.** A full load can set aside a format 2 copy's value, which has no value section yet
  (format 2 keeps no sections, `WriteAll` `:2030-2036`). In memory its entry has `sectionLength` 0 and its plaintext is
  held by reference in `SecretRecord.UnsealedDiscards`: the same array as the owning decoded input's value, never a
  copy, so it is zeroed once, with that input, at `SecretEntry.Dispose` (`SecretEntry.cs:140-145`), after the write has
  sealed it; nothing else zeroes it.
  A merge input's empty-section entry takes its plaintext from that input's `UnsealedDiscards`, so a merged result
  merged again with its inputs is unchanged (`RecordMergeTests.MergeBothWays`, `RecordMergeTests.cs:28-37`).
  `WriteAll` seals it before encoding. A file whose entry has `sectionLength` 0 can't be merged (no plaintext anywhere):
  the record is unreadable, the same fail-closed outcome as the design's "section of at least 28 bytes".
- **R2, comparing a format 2 holding.** On the full path a holding without a section (format 2) is compared by
  plaintext with holdings whose plaintext is in hand (any copy's current or previous value), as `MergeAll` compares
  retained versions today (`RecordMerge.cs:145-148`). Against an entry (section only, never decrypted to merge) it is a
  holding "without a set", so differing is a `RecordConflictException` (design §1.4 rule 2).
  A known false conflict, kept as it is (GLM r7 M-3, GLM r15 I-1; R27, owner ruling 2026-11-30): a format 2 file
  holding a version, as its current or previous value, that another copy holds as a sealed entry under the same
  stamp can't be proven to hold the same value, so the merge refuses although both hold one value. This holds also
  when a third copy (format 3) holds that version as its current or previous value and agrees with both, by plaintext
  with the format 2 file and by section or set with the entry: holdings agree **pairwise** (Task 2), so the format 2
  file and the entry are still a conflict (fail closed; GLM r16 M-1, the controller's ruling). It has two forms,
  both from `RecordMerge.MergeAll`:
  - **`vault merge`** (`MergeRecords`, `RecordVaultStore.cs:1920-1929`): the record is skipped with a warning, both
    folders unchanged. In a hand-synced setup (scp, rsync, a USB stick) this repeats on every `vault merge` until the
    format 2 side no longer holds that version (two rotations there) or both folders run `vault reindex` (both:
    reindexing only the format 2 side still conflicts when this side's entry has no set, since only this side's
    reindex fills it, Task 3 `IsCurrent`; MiMo r16 M-1).
  - **A sync-conflict copy** (`FoldConflictCopies`, reached from the full load, `:1151`, and from `OpenSecret` when a
    file of the record is format 2, `:640-641`): the record becomes **unreadable** (`:1258-1267`), so every command
    that needs that secret stops, and `export` and `vault reindex` refuse (`ExportCommand.cs:48`,
    `RecordVaultStore.cs:1406-1410`), until the format 2 file is moved out of the records folder.
  Deciding it from the plaintext's recomputed base fingerprint entries is not done (R27). Both forms get new texts
  that say what happened and the way out and never say "damaged" (R27). Only those new lines avoid the word: the
  command's own refusal printed after the load line, `SecretsDb.UnreadableRecordText`, still lists damage among its
  possible causes, kept as it is (round 16's call, confirmed by the controller in round 17; MiMo r16 M-2).
- **R3** is moot: the design dropped the entry's kind byte (round 8 model 7). Nothing stores or shows an entry's kind;
  `{{x:discarded}}` decides from the value (T58's `CommandValues`).
- **R4, `flags`**: bit value `0x01` is "burned"; every other bit zero.
- **R5, `byLength`** counts UTF-8 bytes (0-255; 0 is no label). `--by` keeps the fields rules (`FieldWhoSource.ValidateBy`,
  at most 64 characters, `FieldWhoSource.cs:15`, `:29-40`) and is also refused over 255 UTF-8 bytes:
  `--by: a label is at most 255 bytes in UTF-8.` `ValidateBy` accepts an empty label (`FieldRules.ValidateValue` has
  no lower bound), so `conflicts --ack` stores `--by ""` as no label (null), and `Encode` refuses `By == ""` (GLM r15
  M-10); a row in Task 5.
- **R6, `discardedCount`** decodes 0-255 (the byte); the 64 is a write cap (§1.4 "Bounds"), not a decode rule, so a
  record holding more in memory stays readable, as the design wants. `supersededCount`, `retiredCount` ≤ 64 and
  `ackCount` ≤ 8 are decode rules, since every writer and merge caps them.
- **R7, an all-zero lineage is not written.** A lineage with no superseded, retired or discarded stamps, `forgotten`,
  `asOf` and `exactFrom` all `Stamp.Zero` behaves exactly as no extension (inexact, so the bound is D2's, §1.1), so a
  write leaves it out. This is what `burn` and field writes create on a record that had none (§1.5) and what a merge
  of extension-less copies gives; leaving it out keeps those writes byte-identical to today.
- **R8, a newer-format lineage** (format byte > 1) on **any** input of a merge, whichever input has the larger write
  stamp: the whole merge uses no lineage rule for `0x0103` (the whole-list rule, as for an unknown type: the chosen
  list's `0x0103` bytes, whatever their format), sets nothing aside, and this build writes no `0x0103` of its own on
  it. A format 1 chosen list may then drop the newer copy's retirements; T61's R4 backstops floored entries (design
  §1.4 rule 7). Warned once per record per command (Task 4). A write that would have to update such a lineage (a value
  write, `delete`, `--ack`, `--clear`, `restore --discarded`) is refused (design §1.3, round 8 model 6):
  `Refused: record <file> of '<name>' carries value lineage written by a newer tswap, and this change would have to update it. Upgrade tswap on this machine. Nothing was written.`
  `burn` and field writes keep it byte for byte when the list they write carries every input's newer-format `0x0103`
  bytes, and are refused with the same text otherwise (Task 3). **Design departure** (GLM r7 I-2): the design's §1.3
  has them keep it byte for byte, and its §1.4 rule 7 lets a whole-list merge drop the newer bytes and relies on
  T61's R4; this brief refuses instead, on `vault merge`, `vault reindex` and `SaveSecrets` too. Reason: it is the
  stricter side (nothing is written that loses a newer build's retirements), and R4 is not there until T61.
- **R9, JSON nulls.** `CliJsonContext` omits nulls (`CliJson.cs:34`); the design's `conflicts --json` shows `null`s. The
  conflicts records mark those properties `[property: JsonIgnore(Condition = JsonIgnoreCondition.Never)]` so the shape
  is stable.
- **R10, `conflicts` text.** The status goes at the end of each `discarded` line, after two spaces (as the design's
  §1.9 block prints it) (one secret can hold entries in
  different states); the header line is the name, plus ` (deleted)` for a tombstone.
- **R11, the cap text** leaves out "(on a rolled-back record, accept it first)": that command is T61's, which adds it.
- **R12, which warning form.** "was replaced by" when no retained version lies between the entry and the current
  version (no previous, or the previous is older than the entry); "set aside by a merge; the current value is …"
  otherwise. An entry whose stamp is the previous version is silent (design round 8 model 2, which overrides this
  ruling's former "also the previous value" form). Decided from metadata.
- **R13, the merged `ValueLineage`'s position** (design §1.4 rule 6) follows `Fields`' rule in `MergeExtensions`
  (`RecordMerge.cs:315-346`): the place it has in the chosen list (the whole list of the input with the largest write
  stamp, `Fields` and `ValueLineage` left out for the tie order; ties by the ordinal order of that encoded list, then
  by the earlier `Fields` position, then by the earlier `0x0103` position, GLM r7 M-2, so two same-write-stamp copies
  holding `0x0103` at different indices give one result in every order), at the end when that list has none; when both are
  appended, `Fields` first, then `ValueLineage`. When the chosen list holds either or both, each is left out to
  encode the tie order and then put back at the index it had in the chosen list, the lower index first (the same
  instruction as Task 2's wiring, MiMo r12 M-F), so the result is the chosen list with each one's bytes replaced where
  it stood: `[F, A, V, B]` stays `[F, A, V, B]` and `[V, F, A]` stays `[V, F, A]`.
- **R16, elevation words** (design §2.5, round 8 MiMo M-5, T58 amendment 8): every new text that names
  `sudo tswap …` gives, on Windows, `'tswap …' (from an elevated command prompt)` instead of `'sudo tswap …'`. Usage
  lines (`UsageException` texts) are not such texts: they keep whatever literal form they have today (no Windows
  elevation variant); change no other usage line (`delete`'s, `field`'s, `run`'s and `tocomment`'s carry no `sudo`, and
  `conflicts` follows `vault`'s mixed shape, a literal `sudo` on its one sudo alternative only, as `VaultCommand.cs:39`
  has it on `merge` and `reindex` but not `move`; GLM r11 Minor 11); `restore`'s text is frozen (`RestoreCommand.cs:21`, GLM r9 M-13, MiMo r10 M-1). Texts built
  in Core keep the literal `tswap` and decide with `OperatingSystem.IsWindows()` through one new helper,
  `internal static string ConflictDisplay.Elevated(string command, bool windows)` (`'sudo tswap {command}'` or
  `'tswap {command}' (from an elevated command prompt)`); texts built in the CLI use `ctx.Prefix` and a new
  `ElevatedCommand.Quoted(string prefix, string command, bool windows)` beside `ElevatedCommand.For`
  (`TswapCli/ElevatedCommand.cs:13-16`). `CommandValues` already takes `windows` (`CommandValues.cs:15`). The texts
  below are written in their Unix form.
- **R14, earlier-life entries** (design §1.10, round 8 model 4, round 12): an entry of a live record whose version is
  below the current life's start, the `Fields` extension's `Since` (`FieldsCodec.TryGet(extensions)?.Since`;
  `RecordWrites.cs:99` sets it on a new life). The test can't tell a real delete from two machines creating the name
  concurrently (the merged `Since` is the larger first value's, `FieldMerge.cs:37`), so both are refused without sudo
  (fail closed) and every text says "may be from before 'x' was deleted or created again elsewhere". A new life is
  always written in format 3 (C-1, Task 3), so this build never writes a new life without its `Fields`. A record with
  no `Fields` extension (re-created by v0.3.0, or written in a format 2 folder by a build before this one) can't tell:
  every entry is current-life (documented). A tombstone has no current life: its entries are not earlier-life.
- **R15, tied winners** (design §1.4 rule 3, round 8, Claude 2): `MergeAll` takes `tied[0]` (`RecordMerge.cs:119-120`),
  which depends on input order. The lineage takes the tied copies as a set: exact when any tied copy's format 1
  lineage has `AsOf == W.Version`, the merged `AsOf` then `W.Version` and `ExactFrom` the smallest among those exact
  ones; with none exact, `AsOf` and `ExactFrom` are the smallest among the tied copies that have a lineage (a tied copy
  without one is left out; both `Stamp.Zero` when none has one). `R` is the same
  for every tied copy (they must agree on the previous version, `:121-122`, `:208-215`).

- **R17, the per-secret warning's commands** (design §1.8 departure, MiMo r5 M-1: the design's table gives `delete`
  and `restore` the warning): `delete`, `restore --discarded` and the `conflicts` modes don't print it, and `add` and
  plain `ingest` do, and so does `import` (round 9, MiMo r8 I-1; the design's table misses it too). Reason: the first three act on the entries themselves, so a warning that they exist says nothing
  the command doesn't (`delete` prints its own "It also dropped …" line, `restore --discarded` and `conflicts` name
  the entry they act on); `add`, plain `ingest` and `import` open a named secret for a write (`import` writes every named secret through
  `VaultWriter.SetValue`, `ImportCommand.cs:88`, `:128`, then `writer.Commit()`, `:133`), like `rotate`, which
  the table warns for. `create` stays out: it has no record yet, so `writer.Record(name)` is null. Plain `restore` keeps the warning.
  R17 governs only the explicit `ForSecret` call a command makes on the record as opened; a warning raised by
  `ConflictCreated` during a load (a fold that creates an entry) prints on every command, these three included (R23).
- **R18, texts this brief adds** (the design gives none): `BurnedAdvice`'s `conflicts --clear` tail,
  `DiscardedRefusalText`, ` (replaced knowingly by a later value)`, the `--stamp` "not a stamp" text, the tombstone
  ` (the secret is back)` variant of `restore --discarded`, the `--ack`/`--clear` "none" texts, the `--by` byte text,
  the "more than 255" conflict, the export warning's `x (deleted)` naming, the export's line for a record its metadata
  view can't read (Task 5, GLM r13), the `--ack` "not acknowledged" line, the
  `Summary` forms, the delete line past 64 retirements, R22's `tocomment` warning, `conflicts`' usage-error text
  (Task 5), `vault merge`'s cap text (Task 3, GLM r11 Minor 13), R27's two texts and the conflict message behind them
  (GLM r15 I-1), the newer-format texts of `conflicts <name>` and `{{x:discarded}}` and `conflicts`' none line for a
  listing that left records out (Task 5, GLM r15 M-7, M-8, MiMo r15 M1), and `conflicts`' exit 1 with
  `Secret 'x' not found` for a name with no record or a tombstone without entries (GLM r7 I-2), and for a listing that
  left out an unreadable or newer-format record (GLM r15 M-8). The design's §1.9 says, of `No value conflicts.` and
  `No value conflicts for 'x'.`, "a missing name is `Secret 'x' not found`). Exit 0 in both cases" (design lines
  1085-1086 at e874448); "both cases" can be read to take in the missing name, so these exit codes are counted as a
  design departure ("Rulings", GLM r15 M-11); and in `conflicts --json` (design §1.9's
  shape, extended), `DiscardedJson`'s `sameAs` property (`"current"`, `"previous"`, `"superseded"` or null, MiMo r5 M-3), so a
  silent entry is listed with its reason.
- **R19, the export count** (design §1.5 departure, MiMo r3 M-1, r5 M-2: the design says `Secret`/`ToSecret` gain the
  entry count `export` needs): `Secret` and `ToSecret` gain no entry count; `export` counts from metadata, tombstones
  included (Task 5). Reason: `ToSecret` can't see tombstones, so a count there would leave a deleted secret's entries
  out of the export warning that design §1.10 says names the secrets (`x (deleted)`).
- **R20, `delete` at the entry cap** (MiMo r5 M-6; no departure: design §1.4 Bounds refuses only a write that would
  store more): `delete` keeps `CapExemption.None`. No exemption is needed because a delete stores an empty list: its
  current and previous values join `Superseded` and every entry it saw is dropped into `Retired` (design §1.5's table,
  Task 3's delete row), so the tombstone it writes holds no entries and the cap check can never bind it.
- **R21, the prompt's `{{name:discarded}}` line** (design departure, MiMo r6 observation: the design adds only the
  `conflicts` bullet to `Prompt.cs`, while `conflicts`' hint lines tell the reader to use `{{x:discarded}}`): Task 6
  adds one line to the `run` bullet, beside the `:previous` and `:totp` lines (`Prompt.cs:29-38` at f2e3a5a), so an
  agent reading the hint knows the token and that it is the user's call. Text in Task 6.
- **R22, `tocomment` and entries** (design §1.10 departure, round 3 I-5 as revised by GLM r7 I-2): entries stay in
  `tocomment`'s index, as §1.10 "Masking" says, so a discarded value in a file is recognised; but `tocomment` writes no
  `# tswap: x:discarded` marker for it (an entry is meant to be short-lived and a person may drop it, so a file must
  not come to depend on one). A `:discarded` entry never reserves a span against another token (GLM r9 I-1): on every
  replacement path (a line, a multi-line value, a T20 literal block) the other tokens are selected as if no entry were
  in the index, so another secret's value that equals a discarded one is replaced as that secret, whatever the
  tie-breaks would say. An occurrence of a discarded value is never replaced as itself (it is left in place, whole or
  as the remainder another token's replacement leaves, unless that replacement covers it whole; in particular when only
  values a merge set aside match it), and is reported as a `SkippedValue` with the new `SkippedReason.SetAside` by
  R26's rule, whatever the context rules say; `tocomment` prints, on stderr, one line per such report (Task 4's text) and exits 0, as
  for T50b's other left-in-place values, so a file holding only a discarded value no longer gets
  `No secrets found. File unchanged.` (`ToCommentCommand.cs:44`). Reason for departing: the design's shared index
  would write a marker; dropping entries from the index (round 3) let someone commit such a file believing it holds
  no vault secret, while `redact` masks the same value.
- **R23, `ConflictCreated` on every command** (GLM r11 Minor 8; **for the controller to confirm**; no design departure:
  the design's §1.8 table gives `delete` and `restore` the warning, and R17 already departs from it). The fold
  warning fires on every command whose load creates an entry, `delete`, `restore --discarded` and every `conflicts`
  mode included; it is not suppressed for them. Reason: it is the fail-closed side. The entry it reports is one the
  command did not know about when it was typed (it appeared in this load), so for `delete` the person learns a value
  existed before the "It also dropped …" line counts it, and for `restore --discarded --stamp S` or `conflicts --ack x
  --stamp S` that another entry has just appeared. `ForSecret`'s per-command `ConflictsWarned` set keeps it to once per
  secret. R17's "don't print" is the explicit call only (R17).
- **R24, stored names in new texts** (MiMo r12 I-A; **for the controller to confirm**). Names are not validated
  everywhere a record can get one: `import` passes each exported name to `writer.SetValue` without
  `Validation.ValidateName` (`ImportCommand.cs:95-128`, while `add`, `ingest`, `create`, `rotate`, `burn`, `delete`,
  `restore`, `get` and `field` call it, e.g. `IngestCommand.cs:22`, `RestoreCommand.cs:22`), nothing below it checks
  the characters (`VaultWriter.SetValue` → `RecordVaultStore.OpenForWrite` → `NextRecord`; the codec binds the record id
  to the name, it doesn't check it), and even `ValidateName` accepts a final line feed: `ValidNameRegex` is
  `^[a-zA-Z0-9_-]+$` (`Validation.cs:70`), and .NET's `$` also matches before a final `\n` (checked: `IsMatch("db\n")`
  is true; the same trap GLM r7 M-7 named for `--stamp`). So a stored name can hold a line feed or an escape sequence,
  and `conflicts`' row-shaped block, `Summary`'s list and every per-secret line would print it raw. Rule: **every
  secret name this brief prints in a new text goes through `Validation.Printable` (`Validation.cs:60`: each character
  outside printable ASCII becomes `?`)**. A valid name is printable ASCII, so `Printable` leaves it unchanged and no
  text in this brief reads differently for one. It covers: `conflicts`' block header (with ` (deleted)`), its hint
  lines, the `--ack`, "Not acknowledged", `--clear`, "none" and `Secret 'x' not found` texts; `ForSecret`'s four forms
  (the `⚠ x:` prefix and the `'tswap conflicts x'` tail); `Summary`'s names; `CopyNote`'s new `('<name>')`; R8's refusal
  and the cap texts; the export warning's names; `restore --discarded`'s output and refusals; `DiscardedRefusalText`,
  `BurnedAdvice`'s tail, `VaultView.ResolveToken`'s `:discarded` texts; `field adopt`'s entries refusal; R22's
  `tocomment` warning (its `x:discarded` comes from the index, so from a stored name). `--json` keeps the stored name
  (JSON escapes it). Texts that exist today keep printing what they print (Out of scope), and so do usage lines.
- **R25, `OneLine` covers format characters** (MiMo r12 M-G; **for the controller to confirm**: it also changes
  `burned`'s output, a fail-closed tightening of #396). `BurnedCommand.OneLine` (`BurnedCommand.cs:115-123`) maps only
  `char.IsControl` (category Cc) and U+2028/U+2029 to a space, so a bidi override (U+202E, U+2066-U+2069) or another
  format character survives and can reorder a row on screen. It now maps to one space each UTF-16 unit of every code
  point in the categories `FieldCommand.IsShown` refuses (`FieldCommand.cs:458-460`, `private` today: this brief makes
  it `internal` and `OneLine` calls it, so the categories are stated once; GLM r16 M-3; Control, Format, Surrogate,
  PrivateUse, OtherNotAssigned, LineSeparator, ParagraphSeparator), judging a surrogate pair by its scalar (an emoji is
  kept; a refused astral code point gives two spaces, so the length stays the same and `string.Create` still fits) and
  an unpaired surrogate as Surrogate. Its doc comment says so. `BurnedOutputTests.AMultiLineReason_IsPrintedOnOneLine_AndStoredAsGiven`
  (`BurnedOutputTests.cs:117-131`) stays unchanged (its reason holds only Cc characters and ASCII). The alternative,
  a stricter helper for T60's texts only, would leave `burned` with the hole.
- **R26, every `:discarded` occurrence in `tocomment` is reported** (GLM r13 I-2; decided by the controller, a
  fail-closed tightening; it replaces round 11's sentence, from MiMo r10 M-2, that left a discarded span failing the
  context rules silent; restated in round 15 by the controller's ruling on MiMo r14 I-1 and GLM r14 Minor 2 together,
  the most fail-closed reading, because round 14's "no other token's taken or rejected span overlaps it" let a span
  that is never replaced or never reported silence it; its edges settled in round 16, GLM r15 M-1 to M-5, each the
  fail-closed way). This is the one statement of the rule; every path in Task 4
  points here. Lines below are `SecretMatcher.cs` at 66c3620.
  - **An occurrence and its span** (GLM r15 M-2, M-4). An occurrence is a hit of a `:discarded` token, whatever
    `ToCommentProcessor.FillsBack` says, with one exception, T30's short-value rule as `redact` applies it to every
    value (`Entries`, `:453`): a hit of a short value version (`FingerprintIndex.IsShortValue`) whose raw span isn't
    `TokenBoundary.IsDelimited` is not an occurrence, so a discarded value under 8 characters inside a longer word is
    not reported, as `redact` masks nothing there and `tocomment` reports nothing there for a current value. A longer
    value's hit is an occurrence wherever it lies, also inside a longer word, where `tocomment`'s own `[-\w]`
    boundary (`ToCommentProcessor.cs:31-33`) gives a current value no span at all: that part is stricter than for
    current values, on purpose (fail closed). The occurrence's **span** is the span `SelectToComment` would give that
    hit if its entry were the only one on the line: of the attempts at its raw start `s` (quoted from `s − 1`,
    alternatives 0 and 1, then bare from `s`, alternative 2, `:533-537`, each pattern of
    `ToCommentProcessor.AnchoredPatterns` run on the same text the selection runs on), the first whose pattern
    matches, from `at` to `at + match.Length`; when none matches, the raw hit's span. On the multi-line path it is the
    occurrence's own `Start`..`End` (quotes included, as `SelectMultiLine` gives it). (a) and (b) compare this span,
    never the bare hit, so a quoted shared value compares equal to the other token's quoted span.
  - **The rule.** An occurrence is **not** reported only when
    (a) a span of another token that this run **replaces covers it whole** (that span starts at or before the
    occurrence's span and ends at or after it): a `taken` span on the line path outside the block-content branch
    (`:234-241`), a multi-line replacement (`:178-193`) or a T20 adoption (`:198-211`), which is what `replacedRanges`
    holds (`:150`); or
    (b) a span of another token with the **same start and length** is itself **reported**: on the line path a
    `rejected` span that `Reportable` returns (`:297-308`) and `InsideLeft` doesn't drop (`:227-231`); on the
    block-content branch a span reported there, `UnreplacedLine` for an encoded one (`:216-218`) or `InBlockScalar`
    for a plain one that isn't `InsideLeft` (`:220-224`); in `ReportKept` a span its `Reportable` call returns
    (`:313-315`); on the multi-line path another token's `left` occurrence with the same `Start` and `End` that is
    reported after the loop (`:273-277`).
    In every other case it is reported. So a replaced span that covers it only in part (the replacement fragments the
    value and its remainder stays in the file, unmasked; GLM r15 M-5), a span of another start or length, or a span
    that is not itself reported (`Reportable` drops a rejected span a `taken` one overlaps, `:302`, or one its own
    token already reported, `:303`; `InsideLeft` drops one inside a left multi-line occurrence, `:151`) silences
    nothing; and on the block-content branch and in `ReportKept`, where nothing is replaced, a `taken` span counts only
    through (b). "Another token" is any token but the occurrence's own `:discarded` one (`x` and `x:previous`
    included).
  - **Its lines** (GLM r15 M-3). `SelectMultiLine`'s `:discarded` occurrences are left out of the selection, but
    their lines join `multiLineLines` (`:148`) all the same, so the T50b guard (`:245`) still ends a continuation run
    at such a line, and T63 never removes (`:268-269`) a line of a value this run reports as left in place.
  - **Once.** One span that is the value of entries of several secrets (`x` and `z` both hold it) is one occurrence,
    reported with the ordinally first token (`x:discarded`), and the warning names that one (GLM r11 Minor 10); spans
    are grouped this way before anything else. A T20 block left in place is reported once over its content lines
    (Task 4); a hit of the block's own token inside its remembered range, on a line **or as a multi-line
    occurrence** (a value ending in its one line break, in a clip `|` or keep `|+` block: the content line with its
    line break is that value; GLM r15 M-1, corrected in Task 6 after GLM t4r1 I1 and M10: an unindented block is no T20
    block, since `LiteralBlockAt` refuses it, and `|-` strips the line break), is part of that report and
    is not reported again, and any other `:discarded` token's hit there is its own occurrence, decided by (a) and (b)
    (MiMo r14 I-1 a). `InsideLeft` is not
    applied to a `:discarded` hit: inside another token's left multi-line occurrence it is a different value, decided by
    (a) and (b); a line hit of a `:discarded` token inside a reported multi-line occurrence of the **same** token is
    part of that occurrence and folds into its report: no same-token double (the controller's ruling, Task 4 r3,
    fail closed and exact; it replaces round 15's "accepted (two reports, never none)", MiMo r14 I-1 b).
    The folds, on the line path, the multi-line path and the safety net (R31) alike (Task 4 r3, r5, r8, r9): one raw
    span under several tokens goes to the ordinally first token, before anything else; a hit of one token inside
    another hit of the same token is one occurrence; a hit whose text overlaps another hit of the same token is one
    occurrence over the union, transitively (three chained hits of a periodic value are one); equal quoted spans are
    one occurrence; two different values of one secret that only overlap are two occurrences. Every `:discarded`
    occurrence is accounted for exactly once, never none and never twice: removed by another token's replacement
    ((a)), covered by another token's report ((b)), or reported (`SetAside`, a T63 reason or R31's `UnconvertedValue`);
    pinned by `ToCommentDiscardedInvariantTests` over seeded generated files (the
    controller's ruling at Task 4's dispatch).
  - **The reason.** `SetAside` on the line path, the block-content branch, `ReportKept`, the multi-line path and the
    T20 block. T63's continuation lines keep T63's reasons (`ContinuationLine`, or `InBlockScalar` in block content)
    with the token `x:discarded` from `TokensIn` (`:253-266`, `:289-290`), unchanged (MiMo r14 M-1): those lines leave
    the main loop (`keptContinuations`, `:173-174`), so no other path sees them.
  - **Where it is decided.** On the line path, right after `SelectToComment` (`:212`) and before its three exits
    (Task 4, "Where"); in `ReportKept`, against the spans of that call (MiMo r14 M-2); for a hit on a line that a
    multi-line replacement or a T20 adoption removes, in that branch before its `continue`, against the removed text
    (Task 4, "The replaced lines"; GLM r16 M-2); on the multi-line path **after
    the loop**, beside the `left` loop (`:273-277`), against `replacedRanges`, the other tokens' `left` occurrences
    reported there and the remembered T20 ranges, since only then are they complete (GLM r14 Minor 13, GLM r15 M-1).
  - **Why.** A discarded value is still a secret (it may be in use at a service, the issue's premise). Left silent, a
    value in prose (`contact from-a for help`) gives empty `taken` and `rejected` (entries are out of the selection),
    so `tocomment` printed `No secrets found. File unchanged.` (`ToCommentCommand.cs:42-45`), the outcome R22 exists to
    prevent, while a current value in the same place is reported `NotWholeValue` (`SecretMatcher.cs:227-231` at
    f2e3a5a), T50b's "none silently". MiMo r10 M-2's real case stays silent under (a) or (b): a value shared with `y`,
    which `y`'s replacement or `y`'s own report at the same span covers.
- **R27, the texts of R2's false conflict** (GLM r15 I-1; **owner ruling 2026-11-30**: no fingerprint proof is added
  for a format 2 holding, because legacy and mixed-version support is low priority while tswap has few users; the
  conflict stays, fail closed, and only its texts change, so they no longer send a person to look for damage).
  - **Which conflict.** In `ValueLineageMerge.Merge`, for one stamp, when every pair of its holdings that fails to
    agree (Task 2's pairwise rule) is a holding with plaintext and no section (a format 2 file's current or previous
    value) against a holding whose plaintext isn't in hand (an entry), nothing proves the values differ. That
    conflict is thrown as
    `new RecordConflictException($"a format 2 file (written by tswap 0.3.2 or older, or in a folder that holds no format 3 file) holds the version {stamp}, which another copy keeps as a value a merge set aside, and a merge never decrypts such a value to compare them") { FormatTwoHolding = true }`
    ("keeps as", not round 16's "keeps only as": in the mixed case of R2 a third copy also holds that version as its
    value; GLM r16 M-1).
    `RecordConflictException` (`RecordMerge.cs:426`, `sealed`, a primary constructor) gains
    `public bool FormatTwoHolding { get; init; }`. Every `RecordConflictException` that is not this one keeps its
    text and `FormatTwoHolding = false` (MiMo r17 Minor 4: besides two plaintexts that differ and two sections whose
    sets differ or are missing, that includes R1's "a copy lists the discarded version … without its value section",
    a value in one copy and a delete in another, the tied-copy text, "no copy holds a value section" and "more than
    255 values a merge set aside").
  - **The record's facts** (GLM r16 I-1). For a `FormatTwoHolding` conflict, `FoldConflictCopies` (`:1258-1267`)
    keeps the record unreadable as before; its `UnreadableReason` is the exception's message alone (no "remove the
    damaged conflicted copy" tail), and `LoadedRecord` (`:485`) gains, set there from the inputs it holds:
    `bool FormatTwoHolding` (false by default); `IReadOnlyList<string> FormatTwoFiles` (empty by default): the file
    names of the inputs read from format 2 files (an input with `Sealed` null), the main file by its name and a copy
    by its conflict file name, ordinal; and `string? HoldingName`: the record's name, from its inputs (one record id,
    so one name).
  - **Zeroing on a conflict** (GLM r17 M5, a fail-closed tightening: R27's false conflict and the `:211` tombstone
    conflict make a conflicted fold an expected state, and `OpenFull` is the broker's long-lived read path). Today the
    catch (`:1258-1267`) returns `Inputs = null`, so no caller zeroes the decoded plaintexts: `OpenFull` zeroes
    `main.Inputs ?? []` (`:708-711`) and `DecodeFormatTwo` `folded.Inputs ?? []` (`:1843` at 686f1fe, `:1844` at
    3e8341e), both empty then. In that catch, for **every** `RecordConflictException` (not only `FormatTwoHolding`),
    after the facts above are taken from the inputs and before it returns, call `ZeroValues(inputs)` (`:1082-1090`:
    each input's `Value` and `Previous.Value`; R1's `UnsealedDiscards` are the same arrays, so they are zeroed with
    them). `MainState` still points at the main file's decoded record; only its `Sealed` sections are read after a
    conflict (`MergeRecords` skips an unreadable record before `:1938`, `IsCurrent` returns at `:1436` without a
    `State`), and zeroing leaves those bytes alone. No test row: the decoded arrays never leave the store and this
    brief adds no seam to observe them; the commit message says so, and the change is one call in one catch.
  - **One line, one helper, three sites.** One private
    `void WarnFormatTwoHolding(LoadedRecord record, TextWriter? writer)` (and a `string? FormatTwoHoldingLine(LoadedRecord)`
    beside it that returns the line, or null when the record's file name is already in the set; it adds nothing)
    writes, once per record per command (a per-store `HashSet<string>` of the records' file names,
    `LoadedRecord.FileName`, a second set beside `WarnNewerLineage`'s), this line (`<file>` the record's file name,
    `LoadedRecord.FileName`, as `UnreadableText` names it; `<name>` through `Validation.Printable`, R24; `<files>` the
    `FormatTwoFiles` joined by `, `; MiMo r17 Minor 1):
    `Warning: record <file> ('<name>') can't be read: <reason>. This is not damage, and nothing was changed. Upgrade tswap on every machine that shares this folder, then move <files> out of the records folder; keep it until you know it holds nothing you need (it may hold the only copy of a value: to read one, swap it back in for the record's other file for a while and change nothing until you swap back, since tswap reads a record whose only file is a conflicted copy). Until then commands that need '<name>' stop.`
    (GLM r17 M6: round 17's "(if its machine changed the value after it, that value is only there …)" had its
    antecedent backwards.) A file name goes into the set only when its line is actually written, to a writer that is
    neither null nor `TextWriter.Null` (GLM r17 M8, fail closed: a line nobody saw must not silence a later site with a
    real writer; `export` opens its metadata view with `TextWriter.Null`): `WarnFormatTwoHolding` adds it when it
    writes; at `DecodeFormatTwo` the file always goes into `unreadable` with `FormatTwoHoldingLine`'s text (below),
    and its name goes into the set only when that text is not null and `LoadMetadata`'s resolved `warnings` (after
    `warnings ??= _warnings`) is neither null nor `TextWriter.Null`, since its print loop writes every `unreadable`
    text to that writer.
    (MiMo r16 M-1: the last clause says how a moved-out file can be used again; checked: `LoadRecords` and
    `LoadMetadata` iterate `mains.Concat(copiesByRecord.Keys)`, `:1148`, `:1696`, so a copy with no main file is
    read.) The three sites, each in place of the `UnreadableText` it prints today for such a record:
    - `LoadRecords` (`:1155-1156`): the full load (`export`, `vault reindex` and every full-load command; not `get`,
      which opens one record through `OpenFull`, `GetCommand.cs:24`; GLM r17 M6);
    - `OpenFull` (`:702-722`), which throws `UnreadableRecordException` and prints no reason today: the line to the
      store's warnings writer before it throws (a single open: `get x`, `rotate x`, `run`);
    - `LoadMetadata`'s `DecodeFormatTwo` (`:1824-1845`, the text at `:1833`), the metadata view with
      `FormatTwoRecords.Decode`, which `names`, `list`, `burned` and `conflicts` read (`NamesCommand.cs:43`,
      `ListCommand.cs:21`, `BurnedCommand.cs:23`; Task 5): the file still goes into `unreadable`, so
      `VaultMetadata.Unreadable` lists it (the view treats it as unreadable, `conflicts` exits 1, the count line counts
      it), but its text is `FormatTwoHoldingLine`'s (null when already printed in this command; the print loop at
      `:1808-1809` skips a null text). Round 16 rerouted only the first two, so these four commands printed
      `UnreadableText`'s "Restore the file from a backup … or wait for the sync to finish", the wrong way out (GLM
      r16 I-1).
    The command's own refusal after it, `SecretsDb.UnreadableRecordText` ("it is damaged, truncated, or still being
    synced", `Models.cs:334-336`), stays as it is: about ten call sites print it knowing only the file, and it names
    possible causes; the line above it names the real one (my call, round 16; the controller kept it in round 17,
    MiMo r16 M-2).
  - **`vault merge`** (`MergeRecords`, `:1926-1928`). For a `FormatTwoHolding` conflict the warning is (R16 on
    Windows through `ConflictDisplay.Elevated`):
    `Warning: record <file> can't be merged with the other copy's version (<reason>); it was skipped and left as it is. This is not damage: upgrade tswap on every machine that uses either folder, then run 'sudo tswap vault reindex' with this release or later in both folders (it rewrites a format 2 record in format 3 and fills missing fingerprint sets, so the merge can compare the two; after it the folder writes only format 3, which tswap 0.1 can't read), then merge again. Until then every merge skips this record.`
    (GLM r16 M-5, MiMo r16 M-1: `Reindex` writes the format 3 marker, `RecordVaultStore.cs:1428-1429`, so a machine
    that can't read format 3 loses the folder's records after it; the sync-conflict line already says to upgrade.)
    Why that works: `vault reindex` writes format 3 whatever the folder's marker (`WriteRecords`' `reindex`) and
    computes the sets of the current and previous values; it fills a set-less entry's set too (Task 3, `IsCurrent`).
    The two holdings then both have a section and a set and agree by `SameBaseEntries` (§1.4 rule 2). Both folders,
    not one (R2).
  - Docs and release notes: Task 6. Rows: Task 2 (the exception) and Task 3 (both forms).

**Rulings made during implementation** (Tasks 2-5, folded into this body in Task 6 so it states each rule once; the
task reports and commit messages hold the evidence). None departs from the design's body; R29 to R31 close silent
leaks in `tocomment` that predate this brief.
- **R28, a short section is a conflict** (the controller, Task 2). A holding whose value section is 1-27 bytes
  (shorter than its nonce and tag, which the codec refuses on encode and decode) makes `ValueLineageMerge.Merge` throw
  `RecordConflictException` ("a copy holds a value section of the version <stamp> shorter than its nonce and tag");
  28 bytes merges, and 0 bytes is R1's case. It came up at Task 2's generator checkpoint
  (`MergeAll_RandomCopies_OrderIndependentAndIdempotent` draws 1-2-byte sections); the generator is unchanged.
- **R29, `tocomment` reads a literal block as YAML does** (the controller, Task 4 r5; the owner sanctioned the T20 row
  it changes, "Existing assertions that change"). In `ToCommentProcessor.LiteralBlockAt` a whitespace-only line keeps
  its spaces beyond the block's indentation, and one no longer than the indentation is an empty line. A block YAML
  refuses (a leading whitespace-only line longer than the indentation, or a tab within the indentation on any line) is
  not adopted (fail closed) and is reported (R30).
- **R30, a block `tocomment` doesn't read is reported** (the controller, Task 4 r6, fail closed and bounded). A block
  whose header tswap doesn't read (`|2`, `|2-`, `&a |`, `!tag |`, `|  # note`, `>`, a bare `- |`) is reported on its
  header line as `SkippedReason.UnreadBlockHeader`, with no token, for current and set-aside values alike:
  `Warning: line N: a YAML block there uses a header form tswap doesn't read (an indentation indicator, a tag or an anchor, a comment, a folded '>' or a bare '- |'); values in it were not checked or converted as a whole. Check it by hand.`
  A block R29 refuses is reported on its key's line as `SkippedReason.AmbiguousBlock`:
  `Warning: line N: a YAML literal block there has a tab in its indentation, or a first blank line longer than its indentation, which YAML refuses; values in it were not checked or converted as a whole. Check it by hand.`
  With either, `tocomment` never prints `No secrets found.` Reading those headers is #470 (0.3.4), with three shapes
  for it from the reviews: a quoted key holding `#`, a block holding the value plus another line, and a T20 adoption
  of a block that starts on a block-content line.
- **R31, the safety net** (the controller, Task 4 r7-r9, fail closed; the owner sanctioned the T50b row it changes).
  After every other path, `SecretMatcher.SafetyNet` scans the file with its white space (CR, LF, space, tab) removed,
  so the whitespace-stripped form that every multi-line value has in its fingerprint set is found whatever the block's
  header, indentation, chomping or folding (a folded `>` block included), for current values and entries alike; a
  short value (T30) only where its hit is delimited in the raw text (`TokenBoundary.IsDelimited`, r8). A hit over
  several lines that no replacement removed whole and that no report covers (a report of its own token over all its
  lines, or another token's reported occurrence with the same span) is reported, never converted, as
  `SkippedReason.UnconvertedValue`:
  `Warning: lines N-M hold a value tswap has ('<token>') that it couldn't convert. Check it by hand.` (the token
  through `Validation.Printable`, R24). Its hits fold as R26 "Once", and a token's one-line report inside its own net
  occurrence folds into that report (the r3 rule). The block warnings give way to it: an R30 warning whose block holds
  a net report is dropped (one report per value); a block holding no known value keeps its warning. It costs about 7%
  of a run (a 10,000-line file with 500 stored values, 50 of them multi-line: 1,425 ms against 1,326 ms), one more
  rolling-hash pass per stored variant length, like `SelectMultiLine`'s. It also reports a current value that
  `SelectMultiLine` dropped because another value overlapped it (T50b's `CompetingMultiLineValues_TheLongerFirst`).
- **R32, the broker's redactor stays per served secret** (the controller, Task 4 r4; T8 decision 8). `BrokerRedactor`
  holds the forms of the value the broker serves and builds no index, so it masks no entry, as it masks no previous
  value today; an entry would be masked by it only if served, and the broker serves names, never a `:discarded` token
  (Out of scope). `run` and `redact` mask entries (Task 4). Documented in Task 6 beside previous values.
- **R33, `conflicts`' hint lines are guide lines** (the controller, Task 5 r1, MiMo t5r1 Minor 5): unquoted, built with
  `ElevatedCommand.Line(prefix, command, windows)` (R16 in one place), so on Windows `Put it back:  tswap restore x
  --discarded   (from an elevated command prompt)`, not `Quoted`'s `'tswap …' (from an elevated command prompt)`: they
  are hints for a person, not commands to paste.
- **R34, `SaveSecrets` writes a new life in format 3** (the owner, 2026-12-01, Task 3): C-1 holds on every write path,
  `SaveSecrets` included, so `VaultWriterTests.PerRecordWrites_MatchSaveSecrets` agrees with the per-record writes;
  the golden fixture's unmarked history follows ("Existing assertions that change").
- **R35, `run`'s second scanner stays** (the controller, Task 4 r1). `FingerprintStreamMatcher` scans entries with a
  second `FingerprintScanner` of their own, made only while entries exist (every window hashed and scanned twice
  then, none otherwise), because the scanner reports one span once in its own tie order (name ordinal, pinned by its
  tests), where `db:discarded` sorts before `dbuser`, so one scanner could never give the masking label to the other
  name. The one-pass version, with non-`:discarded` names first in that tie order, is #468.

## Interfaces T61 relies on

T61 cites these by name; keep the names and signatures. Besides the public types and members of Tasks 1-5
(`ValueLineage`, `ValueLineageCodec`, `ConflictDisplay`, `VaultView.Record`, `VaultWriter.Record`,
`RecordVaultStore.OwnOriginId`, `RecordVaultStore.ConflictCreated`, `public enum LineageRule`), the newer-format facts
(T61 I-8), exactly:
- `public static LineageRead ValueLineageCodec.Read(IReadOnlyList<RecordExtension> extensions)` with
  `public readonly record struct LineageRead(ValueLineage? Lineage, bool NewerFormat)` (one record's extension list);
- `internal IReadOnlyList<byte[]> SecretEntry.NewerLineages { get; }` and `internal bool SecretEntry.LineageNewerFormat
  => NewerLineages.Count > 0`: the `0x0103` data of every input of the entry's merge (main file, folded copies) whose
  `Read` gives `NewerFormat`. Set by `OpenFromMetadata` (`:731`, from its `MergeAllMetadata` inputs) and by `OpenFull`
  (`:702`, from `FoldConflictCopies`' result);
- `LoadedRecord` (`RecordVaultStore.cs:485`) gains `IReadOnlyList<byte[]> NewerLineages` (empty by default) with the same
  meaning, set by `FoldConflictCopies` (`:1217`) from its inputs; `MergeRecords` adds the incoming state's (GLM r7 M-1,
  the first reading: `LoadRecordStates` returns the other folder's records already merged, so the check covers this
  folder's inputs plus the incoming merged record's own extension list, whose `0x0103` is added when its `Read` gives
  `NewerFormat`; the incoming `SecretRecord` gains no field for its own inputs). A newer-format copy that lost a
  merge inside the other folder is not seen here; that folder's own next write refuses it (documented);
- `VaultMetadata` gains `public IReadOnlySet<string> NewerLineageFiles { get; init; } = new HashSet<string>()`: the hashed
  file names of records whose merge had a `NewerFormat` input, set by `LoadMetadata` (`:1675`): from the
  metadata-path merge's inputs, and, for a record with a format 2 file that `DecodeFormatTwo` (`:1824-1845`) decodes
  whole through `FoldConflictCopies`, from that `LoadedRecord`'s `NewerLineages` when it is non-empty, whether the fold
  merged or refused (GLM r16 I-2: otherwise a newer-format copy beside a format 2 file is in neither `Unreadable` nor
  `NewerLineageFiles`, and `conflicts` would list nothing for it and exit 0);

and the entry cap in `WriteAll` (Task 3), which `vault merge` goes through (T61 I-3). Task 2 adds the test helpers for
what tswap 0.3.2 does to a record, in `TswapTests/Older032.cs`:

```csharp
/// What v0.3.2 does to a record's extensions (no 0x0101 or 0x0103 code: it keeps both byte for byte and merges them by
/// the whole-list rule), for mixed-version tests. Fingerprint sets follow this build's join rule (JoinGroup, T54),
/// where v0.3.2 conflicted on unequal sets of one variant-set version. T60 and T61 cite it.
internal static class Older032
{
    /// A new value version as v0.3.2's RecordWrites.NewVersion writes it: RecordVaultStore.NextRecord's version, burns
    /// and previous value, with the extensions FieldEdits.ForWrite(state?.Extensions ?? [], live ? null : version, …)
    /// gives (a live record's list unchanged; a new life a fresh Fields, the rest kept). Write = version.
    internal static SecretRecord ValueWrite(SecretRecord? state, byte[] recordId, string name, byte[] value, Stamp version,
        DateTime created);
    /// A burn of the current version (extensions unchanged). Write = burn.
    internal static SecretRecord Burn(SecretRecord state, Stamp burn, string? reason);
    /// A delete: a tombstone that drops only Fields (FieldsCodec.With(extensions, null)), keeping 0x0101 and 0x0103.
    internal static SecretRecord Delete(SecretRecord state, Stamp version);
    /// v0.3.2's merge: RecordMerge.MergeAll(inputs, LineageRule.WholeList), and the metadata path likewise.
    internal static SecretRecord MergeAll(IReadOnlyList<SecretRecord> inputs);
    internal static (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) MergeAllMetadata(
        IReadOnlyList<(RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed)> inputs);
    /// Writes record as format 3 (SecretRecordCodec.Encode(record, vaultKey, 3)) to machine's records folder, as the
    /// main file or, with conflictSuffix, as "<hash><conflictSuffix>".
    internal static void Plant(FleetMachine machine, byte[] vaultKey, SecretRecord record, string? conflictSuffix = null);
}
```

Every "0.3.2-shaped" row in this brief is built with these helpers.

## Task 1: `ValueLineage` and its codec (extension `0x0103`)

New `TswapCore/Keyring/ValueLineage.cs` (namespace `TswapCore.Keyring`, all public: the CLI reads it):

```csharp
public sealed record Acknowledgement(Stamp Stamp, string? By);
public sealed record DiscardedBurn(Stamp Stamp, string? Reason);
public sealed record DiscardedValue(Stamp Version, DiscardedBurn? Burn,
    IReadOnlyList<Acknowledgement> Acknowledgements, FingerprintSet? Fingerprints, byte[] Section);
public sealed record ValueLineage(Stamp AsOf, Stamp ExactFrom, IReadOnlyList<Stamp> Superseded,
    IReadOnlyList<Stamp> Retired, Stamp Forgotten, IReadOnlyList<DiscardedValue> Discarded)
{
    public static ValueLineage None { get; }   // all Stamp.Zero, empty lists
    public bool IsNone { get; }                 // R7
}
```
Equality of lineages is by `ValueLineageCodec.Encode` bytes (records holding lists compare by reference, and so does
`DiscardedValue`'s `byte[] Section`): never `Assert.Equal` a `ValueLineage` or a `DiscardedValue`; compare `Encode`
bytes (GLM r13 M-D). Production code is held to the same rule (GLM r14 Minor 12): nothing uses a `ValueLineage` or a
`DiscardedValue` as a dictionary key or set member, or in `Equals`, `Distinct`, `Contains` or `IndexOf`; code that
needs "the same entry" compares `Version` stamps, and "the same lineage" compares `Encode` bytes. Their doc comments
say so. They stay `sealed record`s (my call: Tasks 2 and 3 build lineages with `with` expressions, which a `sealed
class` would replace with hand-written copies; `Acknowledgement` and `DiscardedBurn` hold only a `Stamp` and a string,
so their synthesized equality is right). An empty
`Section` (length 0) is an unsealed entry (R1).

`public static class ValueLineageCodec`:
- `public const ushort Type = 0x0103; MaxStamps = 64; MaxEntries = 64; MaxEntryBytes = 262_144; MaxAcknowledgements = 8;`
  (`MaxEntryBytes` is the cap on the **sum** of one record's encoded entries, not on one entry; its doc comment says
  "the total encoded size of a record's entries, sealed, Task 3: 256 KiB, so one value of the longest length a person
  can ingest fits". The name stays, since T61's brief and reviews cite it; MiMo r12 M-D. **256 KiB, not the design's
  64 KiB** (GLM r15 I-2, the controller's ruling; a design departure, "Rulings"), because the arithmetic for one
  maximal legal value is:
  - the longest value is 65,536 characters (`Validation.MaxIngestedLength`, `Validation.cs:73`); in UTF-8 a UTF-16
    unit takes at most 3 bytes (a BMP character above U+07FF; a surrogate pair is 4 bytes for 2 units), so at most
    3 × 65,536 = **196,608 bytes**;
  - sealed (`SealValue`, `SecretRecordCodec.cs:595`): `BucketSize(4 + 196,608)` = `BucketSize(196,612)` = 769 × 256 =
    196,864 bytes (`:1027-1034`), plus the nonce and tag, 28: a section of **196,892 bytes**;
  - the entry around it (Task 1's layout): version 28, flags 1, `ackCount` 1, `hasFingerprints` 1, a full set of 12
    variants (`VariantKind` 0-11, `SecretVariants.For`) at 2 + 12 × 29 (`FingerprintEntrySize`, `:387`) = 350, and
    `sectionLength` 4: 385 bytes, so **197,277 bytes** for the entry. That is the **upper bound**, for a full set of
    12 variants: a value's set holds only the variants that value has, so a real value of 65,536 × `€` (2 variants)
    measures `37 + 29 × 2 + 196,892` = **196,987 bytes** (Task 3's row 1328 pins the section and that formula;
    MiMo t3r1 I-1, corrected in Task 6); row 1329 builds the full set to reach 197,277;
  - the cap counts **entries only**, each measured whole by `EncodedEntryLength` (below); the lineage header (format 1,
    `asOf` 28, `exactFrom` 28, 64 superseded and 64 retired stamps with their counts, 2 + 2 × 1,792, `forgotten` 28,
    `discardedCount` 1: at most **3,672 bytes**) lies in the same metadata but is **not** counted (MiMo r16 I-1: round
    16 charged it against the cap and then said the cap doesn't count it);
  - so the one maximal entry leaves 262,144 − 197,277 = 64,867 bytes; 8 acknowledgements with 255-byte labels
    (8 × (28 + 1 + 255) = 2,272) still fit, leaving 62,595. A burn on that same entry carries `28 + 2 + reason` bytes,
    so a reason of up to 262,144 − 197,277 − 2,272 − 30 = **62,565 bytes** fits (the entry is then exactly 262,144);
    the codec allows a reason of up to 65,534 bytes, so a maximal value with 8 maximal acknowledgements that is also
    burned with a reason of 62,566 to 65,534 bytes passes `Encode` and overruns the
    cap: that write is refused with the cap text, fail closed (GLM r17 M6, MiMo r17 Minor 3), and `--clear` and `restore --discarded` still write it (`CapExemption.All`). Accepted (my call, round 16;
    figure corrected in round 17).)
- `internal static int EncodedEntryLength(DiscardedValue entry)` (MiMo r16 I-1, M-4): the bytes `Encode` writes for that
  one entry, every field of the layout below: version 28, flags 1, `ackCount` 1, per acknowledgement 28 + 1 + the
  label's UTF-8 bytes, when burned 28 + 2 + the reason's UTF-8 bytes, `hasFingerprints` 1 (plus 2 + 29 × the set's
  entries when it has one), `sectionLength` 4 + the section's length. `Encode` and it share one per-entry size
  computation (or `Encode` asserts, per entry, that what it wrote equals it), so the two can't drift. The cap (Task 3)
  sums it over a record's entries and counts nothing else.
- A doc comment on the class, mirroring `SecretRecordCodec.cs:87-91`'s "Do not optimise these checks away": decoding is
  strict (zero reserved bits, `hasFingerprints` 0 or 1), so any future flag or entry field must bump the format byte
  (format > 1, which `Read` reports as `NewerFormat`); a field added without a bump makes records unreadable here
  (fail closed), not "newer" (MiMo r10 M-5).
- `public static byte[] Encode(ValueLineage lineage)`; `public static ValueLineage Decode(byte[] data)` (throws
  `TswapException("Malformed value lineage: <what>")`). `Encode`
  throws `ArgumentException` past the layout's bounds (more than 255 entries, more than 64 superseded or retired
  stamps, more than 8 acknowledgements, a label of more than 255 UTF-8 bytes, a reason of more than 65,534 UTF-8 bytes;
  MiMo r14 M-5), for an empty label (`By == ""`: `byLength` 0 means no label, so it would decode as null and the
  round trip would fail; GLM r15 M-10) and for a section of 1 to 27 bytes (`Decode` refuses one; GLM r15 M-10), and
  for any list (superseded, retired, entries, each
  entry's acknowledgements) that isn't strictly ascending (it never sorts: the builders in Tasks 2 and 3 produce
  sorted lists, so disorder is a bug); labels and reasons are encoded with a throwing UTF-8 encoder
  (`new UTF8Encoding(false, throwOnInvalidBytes: true)`), so a lone surrogate is an `ArgumentException`, never a U+FFFD; it doesn't apply the 64-entry or 256 KiB write caps (Task 3
  does), and it encodes an empty (unsealed, R1) section as `sectionLength` 0, so equality by bytes works before
  `WriteAll` seals it. A merge whose result would hold more than 255 entries throws
  `RecordConflictException("more than 255 values a merge set aside")` (it takes 256 concurrent rotations of one secret;
  the record is then unreadable until copies are removed, the fail-closed side);
- `public static LineageRead Read(IReadOnlyList<RecordExtension> extensions)` →
  `public readonly record struct LineageRead(ValueLineage? Lineage, bool NewerFormat)`: none → `(null, false)`; one
  `0x0103` of format 1 → decoded; format byte > 1 → `(null, true)`; two or more `0x0103`, a format 1 that doesn't
  decode, a format byte of 0 or an empty `Data` → throws `TswapException("Malformed value lineage: …")`, as damage
  (GLM r7 M-6) (fail closed: a reader that can't see the list can't tell whether a value is missing);
- `public static IReadOnlyList<RecordExtension> With(IReadOnlyList<RecordExtension> extensions, ValueLineage? lineage)`:
  the `0x0103` replaced in place (at the end when there was none), removed for null or `IsNone` (R7), every other
  extension kept in place and bytes; returns the same list when nothing changes (as `ValueKinds.With`, `ValueKinds.cs:91-110`).
  **On a list whose `0x0103` is a newer format, it returns the list unchanged, whatever `lineage` is** (so
  `With(ext, Read(ext).Lineage)` can never delete a newer build's bytes); on a list holding two or more `0x0103`, it
  throws as `Read` does (`TswapException("Malformed value lineage: …")`, fail closed; MiMo r15 M3);
- `public static bool ForcesFormatThree(IReadOnlyList<RecordExtension> extensions)`: a format 1 lineage with entries or
  retired stamps (§1.4 rule 4; superseded alone doesn't force it); false for a newer format byte (it can't read it; such
  a record was read from a format 3 file, so the folder's `WritesV3` already writes format 3).

Layout, little-endian, stamps as `SecretRecordCodec.WriteStamp` (`:1008-1014`, 28 bytes):

```
format            1   = 1
asOf              28
exactFrom         28
supersededCount   1   0..64, then that many stamps, strictly ascending
retiredCount      1   0..64, then that many stamps, strictly ascending
forgotten         28
discardedCount    1   0..255 (R6), then per entry, strictly ascending by version:
  version         28
  flags           1   0x01 burned (R4); other bits zero
  ackCount        1   0..8, then per acknowledgement, strictly ascending by stamp:
    stamp         28
    byLength      1   0..255 UTF-8 bytes (R5), then the label (strict UTF-8; 0: no label)
  [burned]        28 the burn's stamp, then reasonLength 2 (0xFFFF: none) + UTF-8 reason; present iff flags 0x01
  hasFingerprints 1   0 or 1; then variantSetVersion 1, entryCount 1, entries as the metadata stores them
  sectionLength   4   then the section: nonce 12 | tag 16 | ciphertext (0: unsealed, R1)
```

Decode is strict for format 1: every length within the data, counts within bounds, strict ascending order (no
duplicates), zero reserved bits, `hasFingerprints` 0/1, a section of 0 or at least 28 bytes (0 decodes because
`Decode` also reads in-memory lists: a merged record's unsealed entries are encoded with 0, R1, and its extension list
is read again when it is merged with its inputs; a file holding 0 is refused by the merge rule, R1, which every load
path runs, even for a record with no copies; the codec's doc comment says this, GLM r14 Minor 5), no trailing bytes,
fingerprint kinds checked as `ParseMetadata` checks them (`SecretRecordCodec.cs:861-864`). Extract the fingerprint set
read and write of `ParseMetadata`/`EncodeV3` into `internal static int WriteFingerprintSet(Span<byte>, int, FingerprintSet)`
and `internal static (FingerprintSet Set, int Offset) ReadFingerprintSet(byte[], int)` in `SecretRecordCodec` and call
them from both places (no behaviour change; the existing codec tests cover it). `ReadFingerprintSet` throws the codec's
"Malformed record: …" texts (through `Need`, `SecretRecordCodec.cs:989`; the fingerprint set read it moves is `:847-876`); `ValueLineageCodec.Decode` catches them
and throws `Malformed value lineage: a fingerprint set (<inner message>)`.

Add `0x0103` to the registry comment (`FieldSet.cs:8-11`): "values a merge set aside and the lineage that decides them (#312)".

Tests, `TswapTests/ValueLineageCodecTests.cs`:

| Case | Outcome |
|---|---|
| a lineage with each part filled: 2 superseded, 1 retired, `forgotten`, and two entries, the first burned with a reason and with a set, the second with 8 acknowledgements (one with a `--by` label) and no set | `Decode(Encode(x))` encodes to the same bytes; the bytes laid out as the table above, checked field by field |
| `Encode` of 256 entries, 65 superseded, 65 retired, 9 acknowledgements, a 256-byte label, a 65,535-byte reason; of a 255-byte label and a 65,534-byte reason; of an entry with an empty section | `ArgumentException` for each of the first six; the two at the bound encode and decode back; the empty section encodes as `sectionLength` 0 |
| each malformed form: truncated in every field, superseded 65, retired 65, ack 9, a non-ascending or duplicate stamp in each list, flags `0x02`, `hasFingerprints` 2, a 27-byte section, a trailing byte, a bad UTF-8 label or reason | `TswapException` "Malformed value lineage: …" |
| format byte 2 with any bytes after it | `Read` gives `(null, true)`; nothing decoded |
| two `0x0103` extensions; one with format byte 0; one with empty `Data` | `Read` throws, each |
| `Encode` of an acknowledgement with `By == ""`; of an entry whose section is 1 byte and one of 27 bytes | `ArgumentException` for each (GLM r15 M-10) |
| `EncodedEntryLength` of each entry of the first row's lineage (burned with a reason and a set; 8 acknowledgements, one labelled, no set); of an entry with a 255-byte label, a 65,534-byte reason and a 12-entry set | `Encode(x).Length` = 88 + 28 × (superseded + retired) + the sum of `EncodedEntryLength` over its entries; each value equals the layout's field sum for that entry, the burn and every acknowledgement included (MiMo r16 M-4) |
| `With` on a list holding `0x0100`, `0x0101`, `0x7777`; with `IsNone` | the others in place and byte-identical; `IsNone` removes `0x0103` |
| `With` on a list holding two `0x0103` extensions, given a format 1 lineage and null | `TswapException` "Malformed value lineage: …", each (MiMo r15 M3) |
| `With` on a list whose `0x0103` has format byte 2, given null, `IsNone` and a format 1 lineage | the same list instance, byte-identical |
| `ForcesFormatThree` of a format byte 2 `0x0103` | false |
| `ForcesFormatThree`: superseded only; one retired; one entry | false; true; true |

Break-it-once: accept a non-ascending superseded list (the ordering row fails); leave the burn out of
`EncodedEntryLength` (the `EncodedEntryLength` row's sum falls short of `Encode`'s length).

## Task 2: the merge rule, in both paths

New, in `ValueLineage.cs`, the rule as a pure function both merge paths call:

```csharp
internal sealed record ValueHolding(FingerprintSet? Fingerprints, byte[]? Section, byte[]? Plaintext);
internal sealed record LineageCopy(Stamp Version, bool IsTombstone, Stamp? PreviousVersion,
    IReadOnlyList<BurnEntry> Burns, IReadOnlyList<RecordExtension> Extensions,
    ValueHolding? Current, ValueHolding? Previous,
    IReadOnlyDictionary<Stamp, byte[]>? Unsealed);   // the input's SecretRecord.UnsealedDiscards (I-1; null on the metadata path)
internal static class ValueLineageMerge
{
    /// Null only when the merged lineage would be all-zero (R7) and nothing is set aside (the extension list is then merged as today).
    internal static (ValueLineage Lineage, IReadOnlyDictionary<Stamp, byte[]> Unsealed)? Merge(
        IReadOnlyList<LineageCopy> copies, Stamp winnerVersion);
}
```

The rule is the design's §1.1 and §1.4, exactly, with `W` the copy whose `Version` is `winnerVersion`:
- `R` = `W`'s current and previous versions (none for a tombstone).
- `S`, in two steps and in this order: first the union of every copy's `Superseded` and every copy's previous version,
  minus `R`; then the 64 largest of what is left (subtract, then cap: the 65-rotation row depends on it).
- `T` = the union of every copy's `Retired`, the 64 largest kept; `forgotten` = the largest of every copy's `Forgotten`
  and every stamp the cap pushed out of `T`. A merge writes only explicit marks into `T`.
- `B` = `min(stated, known)`: `stated` = `W.ExactFrom` when `W` has a format 1 lineage **and** `W.AsOf == W.Version`
  (for tied winners, R15);
  otherwise `W`'s previous version, or `W`'s version for a tombstone or a first value. `known` = the largest stamp in
  `S ∪ {W's previous}`, or `Stamp.Zero`.
- Entries = (every copy's entries ∪ candidates) minus the stamps in `T`, where the candidates are every copy's current
  version `V` (not a tombstone) with `V > B` and `V ∉ R ∪ S ∪ T`. `S`, `R`, the bound and equality never remove an
  existing entry.
- Per entry stamp, over every copy holding it as current, previous or entry: the holdings must agree, by equal section
  bytes or equal base fingerprint entries (`FingerprintSet.SameBaseEntries`), plaintext only per R2; otherwise
  `RecordConflictException($"two copies hold different values of the discarded version {stamp}")`. The holdings agree
  **pairwise**: every two of them must agree by one of these means directly, and agreement is never chained through
  a third holding, so a format 2 holding and an entry conflict even when a format 3 copy's holding of that stamp
  agrees with each (fail closed; R2's mixed case, GLM r16 M-1, the controller's ruling; R27 decides which text). A section-less
  holding with no plaintext (R1): `RecordConflictException($"a copy lists the discarded version {stamp} without its value section")`.
  Chosen: the section ordinally smallest among non-empty ones (empty only when none is sealed, its plaintext then in
  `Unsealed`); sets joined as `JoinGroup` does (`RecordMerge.cs:378-388`, make it `internal`); acknowledgements the
  union by stamp, the 8 largest (a candidate entry starts with no acknowledgements); burn the earliest found in any copy's `Burns` for that version
  or any copy's entry, ties in `CanonicalBurns`' order (then the reason, ordinal, `RecordMerge.cs:36`). An input's
  empty-section entry takes its plaintext from that input's `Unsealed` (R1); none there is the R1 conflict.
- `AsOf`, `ExactFrom`: `W`'s, unchanged, when `W` has a format 1 lineage (tied winners: R15); both `Stamp.Zero`
  otherwise. A merge never refreshes `AsOf`.
- A tombstone winner keeps its lineage and entries (owner decision 1).

Wiring:
- `RecordMerge.MergeAll` and `MergeAllMetadata` gain an optional `LineageRule rule = LineageRule.Apply`
  (`public enum LineageRule { Apply, WholeList }`, in `RecordMerge.cs`: the methods are public, `RecordMerge.cs:110`, `:196`) and build one `LineageCopy` per input and call `Merge`. When
  `rule` is `WholeList`, any input's `ValueLineageCodec.Read` reports `NewerFormat`, or `Merge` returns null, the
  `0x0103` follows `MergeExtensions` as today and nothing is set aside (R8; `WholeList` is how 0.3.2 merges, which the
  `Older032` helpers use). Otherwise `MergeExtensions` leaves `0x0103` out of the chosen list (as it does `Fields`, `:322`) and the
  merged lineage goes back at the index `0x0103` had in the chosen list (R13: both `Fields` and `0x0103` are left
  out only to encode the tie order, then each is put back at its own index, the lower index first, so `[V, F, A]`
  stays `[V, F, A]`, GLM r11 Minor 7; appended only when the chosen list had none, `Fields` first). A `TswapException` from `Read` becomes
  `RecordConflictException($"a copy's value lineage can't be read ({ex.Message})")`, as for `Fields` (`:337-340`).
- Full path: a holding's section is `input.Sealed[stamp]` (format 3, `SecretRecordCodec.cs:700`) or none (format 2,
  `Sealed` null), its plaintext `input.Value` / `input.Previous.Value`. Metadata path: sections from the input's dictionary,
  no plaintext.
- `SecretRecord` gains `public IReadOnlyDictionary<Stamp, byte[]>? UnsealedDiscards { get; init; }` (not in
  `SameState`; `SecretRecord` is a record, so its synthesized `Equals` compares this dictionary by reference, as it
  does every instance field, body `init` properties included (checked for GLM r13 M-D: two records differing only in
  a body `init` dictionary instance are not `Equals`); don't override `Equals`; never
  compare `SecretRecord`s with `Assert.Equal`, compare `SameState`, the encoded bytes or the lineage bytes instead):
  `MergeAll` sets it from `Merge`'s `Unsealed`: by reference from the inputs, for exactly the entries the result holds. Writes carry it:
  `NextRecord`, `SetFieldsRecord`, the burn branch and `EditLineageRecord` copy `state.UnsealedDiscards` to the record
  they build, minus the stamps of entries the write removes; `Tombstone` keeps those of the entries a tombstone keeps
  (none after a `delete`). The metadata path never has any (format 3 only).
- Update the summaries of `MergeAll` (`:81-108`, the "Versions the winner doesn't retain are ignored" bullet) and
  `MergeExtensions` (`:304-314`).

Tests, `TswapTests/ValueLineageMergeTests.cs`. Every row through `MergeAll` **and** `MergeAllMetadata` (format 3 copies;
the format 2 rows full path only), in every input order, asserting equal encoded lineages between paths and orders:

| Inputs | Outcome |
|---|---|
| A rotates `v0`→`a` at 16:20:16, B `v0`→`b` at 16:20:20 | current `b`, previous `v0`, one entry `a` (origin A) |
| the same, stamps reversed | current `a`, entry `b` |
| A burns `v0`; B rotates `v0`→`b` | no entry; burn history kept |
| A and B burn `v0` | no entry; the earliest burn |
| A holds `v1`; B rotated `v1`→`v2`→`v3`, lineage exact | no entry |
| the same, B built with the extension at `asOf` = `v1`, then its version moved to `v3` with the extension bytes untouched (as 0.3.2 writes) | no entry (not exact, `B` = `v2`) |
| the same, B with no extension | no entry (D2) |
| a 0.3.2-shaped tombstone (no extension, or one with a stale `asOf`) after `v5`; B rotated `v5`→`b` concurrently; the delete wins | tombstone with entry `b` |
| two 0.3.2-shaped first values of one name | the loser is an entry |
| a 0.3.2-shaped tombstone after `v1`…`v5`; a copy holding `v2` (previous `v1`) | entry `v2` (the residual, pinned) |
| a 0.3.2-shaped re-creation of a deleted name, merged with a copy of the earlier life | the earlier life's value an entry (the second residual) |
| inexact `v3` (previous `v2`, no extension); a concurrent value older than `v2` | no entry (the D2 miss, pinned) |
| exact since a first write over an inexact lineage (`v5`, previous `v4`, `exactFrom` = `v4`); a concurrent value older than `v4` | no entry (the `exactFrom` miss, pinned) |
| A, B, C rotate from `v0` | two entries; all 6 orders all at once and every pairwise order give equal bytes |
| a result merged again with each input | byte-identical |
| an entry acknowledged in one copy, open in another | both acknowledgements kept |
| **§1.4a orders**: every row of the design's two §1.4a tables (`X`/`X'`/`Y`/`Z`, and GLM's A/B/C with clear and delete), all at once and the six pairwise orders | the tables' results, byte-identical per row |
| an entry in one copy, its stamp in another copy's `Retired` | no entry |
| an entry `a` in one copy, `a` another copy's previous version | entry `a` kept |
| an entry whose stamp is the winner's previous version | kept |
| A and B rotate to the same value (two stamps) | an entry (equality is display only, Task 4) |
| an entry, then the winner rotates to the entry's value again | the entry kept |
| an entry cleared in B's copy; A's copy still holds it as current; and the same after A burned `x` | no entry, both |
| an entry burned in a copy that holds the value as its current value | the entry burned, earliest burn |
| an entry and the winner's previous at one stamp, different sections and base fingerprints | `RecordConflictException` |
| two entries of one stamp: different sections and base fingerprints; different sections with one set missing (both paths); different sections with equal base fingerprints | conflict; conflict; merged, the smaller section kept |
| a candidate without a set (metadata path) | an entry without a set |
| A deletes after seeing `v1`; B holds `v1` | tombstone, no entry |
| A deletes; B rotates concurrently; the delete later | tombstone with B's value as an entry |
| A and B create the same name | one entry |
| a format 2 loser (full path): its plaintext against a format 3 copy holding it as previous; against an entry with another section | in `UnsealedDiscards`, section empty; merged (plaintexts equal); conflict (R2) with R27's message and `FormatTwoHolding` true |
| two format 2 copies holding one stamp with different plaintexts (full path) | conflict, the "two copies hold different values" text, `FormatTwoHolding` false (R27) |
| R2's mixed case (full path): a format 2 copy and a format 3 copy both holding `S` as their current value (one plaintext; the format 3 one with its section and set), and a third copy, the winner, holding `S` as an entry (sealed, with the set of that plaintext) | conflict, R27's message ("keeps as a value a merge set aside") and `FormatTwoHolding` true, in every input order: the format 3 copy agrees with both, but the format 2 copy and the entry are compared pairwise (GLM r16 M-1) |
| an entry with `sectionLength` 0 read from a file | `RecordConflictException` (R1) |
| A's record created by this release (`create x`, so `ExactFrom` = `Stamp.Zero`), then 65 rotations from `x`; a merge with H, frozen at `x` | no entry: A's `S` is `{x, v1 … v63}`, exactly 64 stamps, so `x` is still knowingly superseded (§1.4a: "its `S` still holds `x`") |
| the same record (created by this release, `ExactFrom` = `Stamp.Zero`) after 66 rotations from `x`; a merge with H at `x` | entry `x`: the cap pushed `x` out of A's `S` (the anti-goals' accepted false warning, a copy more than 64 value changes stale) |
| MiMo's r6 construction (A's record created by this release, `ExactFrom` = `Stamp.Zero`; 65 rotations from `x`, B 64 more after syncing A, H frozen at `x`): all at once; ((A, H), B) | all at once entry `x`; ((A, H), B) no entry (pinned, §1.4a) |
| under the cap: A 30 rotations from `x`, B 30 more after syncing A, H at `x`: all at once and every pairwise order | no entry in any order (`x` in `S` at every step) |
| 65 retirements on one record; a stale copy holding the first retired stamp as an acknowledged entry | the entry back; `Forgotten` ≥ its stamp |
| those 65 retirements merged pairwise in every order and all at once | equal `Forgotten` |
| 65 entries | merged without a cap (no trim, no exception) |
| a malformed format 1 lineage; a format 2 lineage byte | `RecordConflictException`; whole-list rule, nothing set aside (R8) |
| a newer-format `0x0103` on the copy with the **smaller** write stamp, format 1 on the other, with a candidate (the two copies hold concurrent values) | whole-list rule for the whole merge; nothing set aside (the candidate is not an entry); both paths |
| two copies tied at the winning version (same value and previous), one with an exact lineage, one with a stale `AsOf`, against a stale third copy; every input order | the same `B` (exact, R15) and the same bytes in every order |
| claim 3's boundary: A (inexact: `v3`, previous `v2`, no lineage), H holding `h` with `v1` < `h` < `v2` (previous `v1`), B with an exact lineage holding `b` > `v3` (previous `v1`); ((A, H), B) and all at once | all at once entries `v3` and `h`; ((A, H), B) entry `v3` only (the inexact first step's bound `v2` hides `h`: the precondition fails) |
| Claude r7 I-1's shape: A holds `a`, B holds `b`, C holds `c` with previous `a` (A and B rotated from `v0`; `c` > `b` > `a`); ((A, B), C) and all at once | ((A, B), C) holds `a` and `b`; all at once `b` only (`a` is `C`'s previous, so silent in Task 4) |
| an unsealed entry (a `RecordMergeTests.Value` loser) merged again with itself and with its source, both orders | unchanged, the entry still unsealed, `UnsealedDiscards` holding its plaintext |
| a 0.3.2-shaped tombstone (no lineage) over `v5`; a copy (a backup from before the delete) holding `v5` | `v5` an entry on the tombstone (the `known` term kept, design round 8, Claude I-3) |
| a clear on B (`Retired` ∋ `a`); C, which never saw it, writes later; a 0.3.2-shaped merge keeps C's extension list (entry `a`), open and acknowledged | entry `a` back (T61's R4 reports it on B) |

Parity: `ValueLineageMergeTests.BothPaths_Agree_OnRandomCopySets`, seeded, 400 rounds of 2-4 format 3 copies of one
record (rotations from a shared history, deletes, burns, lineages exact, stale or absent, entries, retirements,
acknowledgements, sets present or stripped): `MergeAllMetadata` equals `MergeAll` (winner, extensions, sections) or
both refuse; every permutation gives the same bytes; re-merging the result with any input changes nothing. Count
rounds that set something aside (> 50) and that refused (> 5) and assert both.

`TswapTests/Older032Tests.cs` pins the helpers (Interfaces):

| Case | Outcome |
|---|---|
| `Older032.ValueWrite` over a record whose extensions are `[0x0100, 0x0101, 0x0103, 0x7777]` | the version moved; the list byte-identical (so `AsOf` is stale) |
| `Older032.ValueWrite` over a tombstone carrying `0x0103` | a fresh `Fields`, `0x0103` kept |
| `Older032.Delete` | `0x0100` gone, `0x0101` and `0x0103` byte-identical |
| `Older032.Burn` | extensions byte-identical |
| `Older032.MergeAll` and `.MergeAllMetadata` of two concurrent rotations, either order | the winner's value and the extension list of the larger write stamp; no entry; both paths equal |

Break-it-once, each named in the commit: drop the `S` exclusion (the "two rotations behind" row creates an entry);
treat "has the extension" as exact (the stale-`asOf` row reports `v1`); let `S` remove entries (the previous-version
row loses `a`); let `R` remove entries (the §1.4a demotion rows lose `a`); subtract `T` from existing entries only, not from
candidates (the "entry cleared on B; A's copy still holds it as current" row keeps `a`); drop the `known` term (both 0.3.2 tombstone/first-value rows lose the value);
take the lineage from `tied[0]` alone (the tied-winners row differs between orders); let a holding that agrees with two
others join them (R2's mixed-case row merges); decide R8 from the chosen list's
`0x0103` only (the smaller-write-stamp row sets a value aside); remove an entry whose value equals a retained one (the
"winner rotates to the entry's value again" row loses the entry); cap `S` before removing `R` (the 65-rotation row
creates an entry); make `Older032.ValueWrite` refresh `AsOf` (the stale-`asOf` row through the helper finds it exact).

## Task 3: writes

**Lineage on writes** (pure, in `ValueLineage.cs`, used by both write paths):
`internal static ValueLineage ForNewVersion(ValueLineage? old, Stamp? oldVersion, Stamp? oldPrevious, bool oldIsTombstone, Stamp newVersion, Stamp? restoredDiscarded)`,
`ForTombstone(ValueLineage? old, Stamp oldVersion, Stamp? oldPrevious, Stamp tombstone)`, `Acknowledge(ValueLineage, IReadOnlyList<Stamp> entries, Stamp ack, string? by)`,
`Clear(ValueLineage, IReadOnlyList<Stamp> entries)`. Exact is `old` present and `old.AsOf == oldVersion`.

| Write | Lineage | Entries |
|---|---|---|
| new version over a live record (`create`, `add`, `ingest`, `rotate`, `ingest --rotate`, `import`, `restore`) | the dropped old previous joins `Superseded` (inserted in stamp order; then capped to the 64 largest, as every join below, so `Encode`'s ordering check can't throw); `AsOf` = new; when not exact, `ExactFrom` = old previous, or old version when none; `Retired`, `Forgotten` unchanged | unchanged |
| new version with no record | `AsOf` = new, `ExactFrom` = `Stamp.Zero` | none |
| new life over a tombstone | the tombstone's `Superseded`, `Retired`, `Forgotten` and entries kept (a deleted value never comes back through a stale copy); `AsOf` = new; `ExactFrom` = the tombstone's version when not exact, else unchanged | kept, now earlier-life (R14) |
| `restore --discarded` of entry `e` | as a new version, and `e` joins `Retired` | `e` removed |
| `delete` | current and previous join `Superseded`, each entry's stamp joins `Retired`; `AsOf` = tombstone; `ExactFrom` as a value write | all removed |
| `burn`, `field set`/`unset` | unchanged (none stays none, R7) | unchanged, sections and sets byte for byte |
| `conflicts --ack` | unchanged | an `Acknowledgement(ackStamp, by)` on each named entry, the 8 largest kept |
| `conflicts --clear` | each named entry's stamp joins `Retired` | removed |

Every write carries `Retired` and `Forgotten` unchanged unless it is a person's action that adds to `Retired`
(`--clear`, `restore --discarded`, `delete`); only the cap removes from it. `Superseded` and `Retired` keep their 64
largest; a write that pushes a stamp out of `Retired` raises `Forgotten` exactly as a merge does.

**A newer-format lineage** (R8, round 3 I-7, round 4 I-1): decided from **every input** of the record's merge, not the
merged list, because the whole-list rule can choose a format 1 list over a newer-format `0x0103` with a smaller write
stamp, wherever that one is (the main file or a conflicted copy, either side as the sync tool left it). Fail closed,
before any file is touched (so `RemoveRedundantCopies`, which gets only `(path, bytes)`, needs no flag):
- `CommitWrites` refuses a `ValueWrite`, `DeleteWrite` or `LineageWrite` on an entry with `LineageNewerFormat`
  (Interfaces), with R8's text.
- It refuses a `BurnWrite` or `FieldsWrite` on such an entry, with the same text, when the list it would write doesn't
  carry each of the entry's `NewerLineages` byte for byte (a `0x0103` extension whose `Data` equals it). When it does
  (the newer list is the chosen one), they go on and keep those bytes (`ValueLineageCodec.With` is not called for them);
  every folded copy is then redundant and removed as today.
- `MergeRecords` (`vault merge`) applies the same check to every record it would write, from `LoadedRecord.NewerLineages`
  (this folder's inputs plus the incoming merged record's list, Interfaces, M-1), and refuses the whole merge before its first write and before `beforeWrite` (the keyring save), naming the record in R8's text.
- `Reindex` (`:1401`), `SaveSecrets` (`:1472`) and `WriteSnapshot` (`:1618`) follow the same rule (MiMo r4 I-1): a record
  whose `LoadedRecord.NewerLineages` the written list wouldn't carry byte for byte is refused with R8's text before
  `WriteRecords`, nothing written. `Reindex` and `SaveSecrets` check it per record they would write; `WriteSnapshot`
  writes only into an empty records folder (`:1621-1622`), so it has no such input, and its check is the same code
  (a no-op there). With `With`'s newer-format rule (Task 1), `PrepareDiscarded` and `PrepareV3` leave such bytes as
  they are, so a record whose chosen list is the newer one is rewritten with them unchanged.
- The refusals happen in the staging loop (before `WriteAll`), so nothing is written and every file stays as it was.
  "Nothing written, the keyring included" holds for the cap and newer-lineage refusals of `MergeRecords`, which run
  before `beforeWrite`; the older newer-marker refusal inside `WriteAll` (`RecordVaultStore.cs:1994-1995`) comes after
  it and is unchanged, and no code moves (MiMo r10 M-4). Scope any sentence in the docs the same way.

**Both write paths, in step:**
- `RecordWrites.NewVersion`/`Next` and `RecordVaultStore.NextRecord` gain `Stamp? restoredDiscarded = null`. With it, the
  entry's own burn (if any) is issued again on the new version (`new BurnEntry(version, burn.Stamp, burn.Reason)`), not
  the previous value's (`RecordWrites.cs:92-93`, `RecordVaultStore.cs:1555-1557` stay for plain `restore`). Then the
  lineage per the table, written with `ValueLineageCodec.With` (after T58's `ValueKinds.ForNewVersion`).
  Don't route entries through T58's `ValueKinds` code, which drops entries of stamps no longer retained (design round 3
  amendment 13).
- `RecordWrites.Tombstone` and `RecordVaultStore.Tombstone`: `ForTombstone`. `FieldEdits.ForTombstone` keeps `0x0103`
  (it drops only `0x0100` and `0x0101`, `FieldEdits.cs:116-117`).
- `WriteSnapshot` (`migrate --to-records`): each record a new version with no record.
- New `RecordWrites.EditLineage(RecordMetadata state, Func<ValueLineage, ValueLineage> edit)` and
  `RecordVaultStore.EditLineageRecord(SecretRecord state, Func<ValueLineage, ValueLineage> edit)`: the extension
  replaced, everything else kept, live or tombstone; null when the bytes don't change.
- `PendingWrite.cs`: `ValueWrite` gains `Stamp? RestoredDiscarded = null`; new
  `internal sealed record LineageWrite(string Name, SecretEntry Entry, LineageEdit Edit) : PendingWrite(Name, Entry);`
  and three separate `internal` records beside it in `PendingWrite.cs`: `internal abstract record LineageEdit;`,
  `internal sealed record AckEdit(IReadOnlyList<Stamp> Entries, string? By) : LineageEdit;` and
  `internal sealed record ClearEdit(IReadOnlyList<Stamp> Entries) : LineageEdit;`.
  `CommitWrites` (`:828`) dispatches it on both branches (the ack stamp is `NextStamp()`).
- The cap (§1.4 "Bounds"), in `WriteAll` (`:1989`), so every write path has it: `CommitWrites`, `MergeRecords` (`vault
  merge`, `:1903` → `WriteRecords` → `WriteAll`, T61 I-3) and `Reindex`. `RecordWrite` gains
  `CapExemption Cap = CapExemption.None` (`internal enum CapExemption { None, EntryCount, All }`): `CommitWrites` passes
  `All` for a `ClearEdit` and a `restore --discarded`, `EntryCount` for a `BurnWrite` (a `DeleteWrite` keeps `None`, R20); `MergeRecords` and `Reindex` pass
  `None`. A record is refused when its lineage holds more than `MaxEntries` entries (unless exempt) or when its
  entries' encoded bytes **summed over the record** exceed `MaxEntryBytes` (more than 262,144 bytes; a total of exactly
  262,144 is written; MiMo r14 M-5; each entry measured by `ValueLineageCodec.EncodedEntryLength`, Task 1, its
  acknowledgements, burn and set included, and the lineage header not counted, MiMo r16 I-1, M-4) (unless `All`): throw, nothing written, once per command. **The bytes are measured
  as the entries will be written: sealed, and with the sets this write fills** (GLM r11 Minor 5, GLM r13 M-C, GLM r14
  I-1; chosen: measure after set filling), so the check only ever sees prepared records:
  - **In `WriteAll`**, in this order, immediately after `CheckUnchanged` (`:1997`) and **before `TightenModes()`
    (`:1999`) and the two `CreateDirectory` calls (`:2000-2001`)** (MiMo r14 M-3), so a refusal changes no file mode and
    creates no folder: the `FingerprintKeys` derivation (`:2004`, a pure derivation from the key, moved up); then a
    **pre-pass** running `PrepareDiscarded` (below) over every plaintext-branch write that will be format 3, whose
    prepared records the write loop then encodes (`PrepareDiscarded` needs no write stamp: `SealValue` takes the record
    id and the entry's version); then the check. The metadata branch's sets are already filled before `WriteAll`, by
    `WithMissingSets` in `CommitWrites`.
  - **In `MergeRecords`** (`vault merge`, GLM r9 M-2), right after `CheckUnchanged(writes, loaded)` and **before
    `beforeWrite?.Invoke()`** (`RecordVaultStore.cs:1942-1944`), because `beforeWrite` is `vault merge`'s keyring save:
    R8's check (above); then `PrepareDiscarded(state, key, keys, EntrySets.Keep)` over each of its `writes` that will be
    format 3, the keys derived there once and disposed after; then the check on those prepared records. It hands
    `WriteRecords` the prepared records, so `WriteAll`'s pre-pass finds every entry sealed and changes nothing, and its
    check finds nothing new. Why (GLM r14 I-1): an incoming format 2 loser this merge sets aside is unsealed, and
    sealing it also writes the fingerprint set computed from its plaintext (up to about 12 entries of 29 bytes,
    `FingerprintEntrySize`, `SecretRecordCodec.cs:387`); round 14's estimate (`SealedLength`, the section alone) left
    the set out, so a record passing the early check by less than one set was refused by `WriteAll` after the keyring
    was saved, and "Nothing was written" was false. `SealedLength` is dropped.
  - **One shared method** does the check for both call sites:
    `private static void CheckEntryCaps(IEnumerable<(string FileName, string Name, IReadOnlyList<RecordExtension> Extensions, CapExemption Cap)> records, bool merge)`.
    Each call site hands it each record's extension list from where it holds it (`WriteAll`: `write.State.Extensions`
    after the pre-pass, or `write.Metadata.Extensions`; `MergeRecords`: the prepared `SecretRecord.Extensions`, with
    `CapExemption.None`), and the method reads the lineage only through `ValueLineageCodec.Read` and sums
    `ValueLineageCodec.EncodedEntryLength` over its `Discarded`, so both read and measure entries the same way (MiMo r14's
    fold check, MiMo r16 M-4). `merge` picks `vault merge`'s text. It never measures an unsealed entry (both
    call sites prepare first): an entry with `sectionLength` 0 there is an `InvalidOperationException`.
  - **Which writes are format 3**: one private `bool WritesFormatThree(IReadOnlyList<RecordExtension> extensions, bool reindex, bool forceV3)`
    (`WritesV3 || reindex || forceV3 || ValueLineageCodec.ForcesFormatThree(extensions)`), used by `WriteAll`'s branch
    choice and key derivation and by both pre-passes (`MergeRecords` passes `reindex` and `forceV3` false, as
    `WriteRecords` does). Every record holding an entry is format 3 (`ForcesFormatThree`), so no unsealed entry reaches
    a format 2 encode.

  So a record that passes the check is never larger once written, and a later `burn` (`Keep`) can't find it over the
  cap: before round 14 a value write (`FillMissing`) or `vault reindex` (`Recompute`) could add a set after the check
  and write a record over 256 KiB, which the next `burn` then refused. Why this and not "let a `BurnWrite` pass when its
  entry bytes equal the opened record's": it keeps the cap exact with no extra exemption, and only moves per-record code
  that runs before each write into a loop before all of them. A refused write may have opened set-less entry sections
  in the pre-pass (as `WithMissingSets` already does on the metadata path); their plaintext is zeroed, nothing is
  written (`Keep`, as `vault merge` passes, opens none). A `BurnWrite` stores what a fold grew, up to the codec's 255
  entries and the 256 KiB:
  `Refused: 'x' holds more values a merge set aside than a record can store (64, or 256 KiB). Drop some first with 'sudo tswap conflicts --clear x'. Nothing was written.` (R11).
  `vault merge`'s refusal has its own text (GLM r11 Minor 13), because the entries may be only in the other folder, or
  only appear in the merge: `Refused: after this merge 'x' would hold more values a merge set aside than a record can store (64, or 256 KiB). Drop some first with 'sudo tswap conflicts --clear x' on the machine whose folder holds them (this one, or the one the other folder came from), or remove the stale conflicted copies of 'x' that hold them (the only way when no machine holds them: a backup, or values only this merge would set aside), then merge again. Nothing was written.`
  (`vault reindex` and `CommitWrites` keep the first text). A cap refusal of `vault merge` leaves every file of the
  folder unchanged, the keyring included. The copies stay, and reads are unaffected.
- `WriteAll` (`:1989`): format 3 when `WritesFormatThree(<the record's extensions>, reindex, write.ForceV3)` (above),
  on both the metadata and the plaintext branch; the `FingerprintKeys` derivation (`:2004`) takes the same condition.
  **A value write over a tombstone (a new life) is always format 3** (C-1, design round 12 amendment 1):
  `CommitWrites` sets `ForceV3` on a `ValueWrite` whose entry is a tombstone (both branches), so the new life's `Fields`
  keeps its `Since` and R14 holds. `CarriesEdits` (`:923`) stays as it is. Once a folder holds one format 3 file,
  `WritesV3` (`:155`, through `ProbeFormatThree`, `:1012-1045`) makes every later write format 3 anyway (I-10). On the plaintext branch, in the pre-passes above (so before the cap check and before `PrepareV3`), a new
  `private SecretRecord PrepareDiscarded(SecretRecord record, byte[] vaultKey, FingerprintKeys keys, EntrySets sets)`
  (`internal enum EntrySets { Keep, FillMissing, Recompute }`; `RecordWrite` gains `EntrySets Sets = EntrySets.Keep`):
  - every write seals each unsealed entry from `UnsealedDiscards` (`SecretRecordCodec.SealValue(recordId,
    entry.Version, plaintext, key)`) and fingerprints it from that plaintext, which is already in hand (no section opened);
    the record it returns has `UnsealedDiscards = null` (GLM r9 M-5: once every entry is sealed nothing may read those
    arrays again, so a later zeroing at `SecretEntry.Dispose` can never be mistaken for plaintext; the arrays stay owned,
    and are zeroed, by their decoded input as R1 says);
  - only with `FillMissing` (`CommitWrites` passes it for a `ValueWrite`) or `Recompute` (`Reindex`) does it open
    entry sections (`OpenSealed`): a missing set is filled, and with `Recompute` an older one too (as `PrepareV3`'s
    `For`, `:2069-2075`); the plaintext is zeroed;
  - `vault merge`, `burn`, field writes, `--ack` and `--clear` pass `Keep`: **sealed** entries carried as they are, a
    sealed entry's missing set stays missing (design §1.5, §1.9 "filling none"); an unsealed entry is still sealed and
    fingerprinted by the first bullet, since its plaintext is in hand and no section is opened (MiMo r15 M4);
  - a section that won't open keeps its entry without a set, and the store warns once per record, as `WithMissingSets`
    does (`:965-1003`, the same text); the record stays "not fully fingerprinted" and the write goes on (`--clear`
    still works on such an entry).

  The encoded record never holds an empty section: assert it (`InvalidOperationException`).
- Metadata path: `WithMissingSets` (`:965`) also fills missing entry sets, through `OpenValueSection` with that entry's
  section, but only for a `ValueWrite` (burn, field, ack and clear writes carry entries as they are; a tombstone's only
  through `vault reindex`, since `WithMissingSets` returns early for one, `:996-997`); a section that won't open is kept
  without a set, with its warning, as for retained versions.
- `IsCurrent` (`:1434`) is false when an entry has no set, an empty section, or a set that is not current by
  metadata alone: `set.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(set)`
  (`SecretVariants.cs:60`, `:128`; there is no plaintext for `LacksFormsOf`, `:151`). The entry check runs before
  `IsCurrent`'s early return for tombstones (`:1442`), so `vault reindex` fills a tombstone's entry sets too.

**`VaultWriter`** (all public):
- `public RecordMetadata? Record(string name)`: the opened record's merged metadata, tombstone included; null for no
  record or an unreadable one.
- `public Stamp RestoreDiscarded(string name, string? stamp, DateTime created)`: the refusals below in order, then
  decrypts that one entry (`SecretEntry.DecryptDiscarded`), adds the decrypted bytes to `_values` (so `Dispose` zeroes
  them after the commit, as `Restore` does, `VaultWriter.cs:191`; GLM r7 M-8) and stages
  `ValueWrite(name, entry, value, Always: true, Restored: false, created, RestoredDiscarded: e.Version)`; returns the stamp.
  Refusals: no record or a tombstone without entries `Secret 'x' not found` (unreadable named first, as `VaultWriter.Restore`, `:162-193`; a newer-format lineage before the tombstone decision, the order below);
  no entry `'x' has no value a merge set aside.`; several and no `--stamp`
  `'x' has 2 values a merge set aside; name one with --stamp (see 'tswap conflicts x').`; the `--stamp` texts of Task 5;
  a section that can't be decrypted: `SecretsDb.UnreadableRecordText` (nothing written).
- `public (int Acknowledged, IReadOnlyList<DiscardedValue> Forgotten) Acknowledge(string name, string? stamp, string? by, byte[] thisOrigin)` and
  `public int ClearDiscarded(string name, string? stamp)`: stage a `LineageWrite`; return how many entries they name
  (0: nothing staged). Without `--stamp`, `Acknowledge` names every open entry (design §1.9: those for which
  `ConflictDisplay.Warns`, so neither silent nor acknowledged ones), `ClearDiscarded` every entry. `Acknowledge`
  never acknowledges an entry at or below `Forgotten` (GLM r7 M-4: its state stays `Forgotten` whatever its
  acknowledgements, so the write would quieten nothing and repeat on every call): such entries, named by `--stamp` or
  by the default scope, are left out of the staged edit and returned in `Forgotten`; with none left, nothing is
  staged. Both refuse first as `RestoreDiscarded` does (GLM r16 M-4; the order below): an unreadable record named first, then no
  record or a tombstone without entries `Secret 'x' not found` (nothing staged; `conflicts` exits 1, Task 5). A
  return of 0 (the "none" texts of Task 5, exit 0) means only a record that exists, live or a tombstone with entries,
  holding no entry of that kind.
- All three refuse with R8's text (`Refused: record <file> of '<name>' carries value lineage written by a newer tswap,
  …`) when the opened entry's `LineageNewerFormat` (Interfaces) is true, right after the no-record refusal and before
  they name any entry (round 15, my addition, fail closed). So the order is: unreadable; no record at all
  (`Secret 'x' not found`); a newer-format lineage (R8's text); a tombstone without entries (`Secret 'x' not found`);
  then the entries. A tombstone whose lineage is a newer format gets R8's text, never `Secret 'x' not found`, because
  `Read` gives no lineage for it and "without entries" can't be decided (GLM r17 M2: a newer build may have given it
  entries; both refusals exit 1 and stage nothing, so only the text changes). Why: `ValueLineageCodec.Read` gives no lineage for such a
  record, so without this check they would find no entry and print `'x' has no value a merge set aside.` or `No value
  conflicts for 'x'.`, and stage nothing, so `CommitWrites`' refusal would never run. Task 3's newer-format row expects
  R8's text for `--ack`, `--clear` and `restore --discarded`; it now gets it here.

**`SecretEntry`**: `public byte[] DecryptDiscarded(Stamp version)`: format 3 through `RecordVaultStore.OpenValueSection`
with a one-entry dictionary of that entry's section and its set (so the `ValueDecrypted` seam fires once and a set is
checked against its value, `:1068-1078`); decoded whole: a copy of `Decoded.UnsealedDiscards[version]`, or the sealed
section opened the same way. The caller zeroes it.

Tests, `TswapTests/ValueLineageWriteTests.cs` (both write paths; a new parity test
`RecordWrites_MatchNextRecord_WithLineage_OnRandomStates`, seed `3_12`, 400 rounds, random lineages including stale,
absent, with entries and retirements, over every operation including `EditLineage` and `restoredDiscarded`, compared as
`RecordWrites_MatchNextRecord_OnRandomStates` compares, `RecordWritesTests.cs:485-505`).

The set-less-entry rows (`burn`, `field set`, `--ack`, `--clear`, `vault merge` and value writes on a record whose
entry has no set) are **store-level**: they stage through `VaultWriter` and `CommitWrites` directly, as
`RecordStorePerRecordWriteTests` does (GLM r11 Minor 2). At the CLI a set-less entry makes its record "not
fingerprinted" (Task 4, `LoadMetadata`), so `field set` with a value (`FieldCommand.cs:113-116`), a value write with
fields (`ValueCommandFields.cs:139-142`) and `field adopt` (`FieldCommand.cs:258-261`) refuse vault-wide with
`FieldCommand.NotFingerprintedRefusal` (`:159-162`) until `vault reindex` fills the set; unchanged code, pinned by one CLI
row below and documented (Task 6). `field unset`, `burn` and a value write without fields are not refused.

| Write | Outcome |
|---|---|
| rotate a record holding an entry | entry kept byte for byte; the dropped old previous in `Superseded`; `AsOf` = new |
| rotate a 0.3.2-written record (no extension, previous `p`) | extension created, `ExactFrom` = `p` |
| `burn` and `field set` on a record with no extension | no `0x0103` written (R7); the next merge uses the D2 bound |
| `burn` over a stale `AsOf` | `AsOf` unchanged |
| `--clear` in a folder that writes format 2 | written in format 3, `Retired` kept |
| in a folder with no format 3 file at all: a rotation of a record with only `Superseded` | written in format 2, the extension dropped; the next merge uses D2 |
| in a folder with no format 3 file at all: any write of a record with entries | format 3 |
| in a folder with no format 3 file: a value write over a tombstone (`ingest x` after `delete x`) | written in format 3; `Fields` with `Since` kept |
| a folder with one format 3 file, a 0.1 machine sharing it: a rotation of a record with only `Superseded` | format 3 (`WritesV3`), like every later write by this build |
| `burn`, `field set`, `--ack`, `--clear` and `vault merge` on a record whose entry has no set (full path and metadata path) | no entry section opened (the `ValueDecrypted` seam), the set still missing |
| a value write on that record; `vault reindex` | the set filled, one decryption of that entry each |
| a value write on a record whose set-less entry's section won't open | written; the entry kept without a set; the warning once; still not fully fingerprinted; `--clear` then works |
| `vault merge` whose merged record would hold 65 entries, the other folder's keyring holding a slot this one lacks; `vault reindex` of a record holding 65 | `vault merge` refused with its own cap text (exactly), `vault reindex` with the general one, each before any write; nothing written: every file of the folder byte-identical, the keyring included (no slot added) |
| `vault merge` where this folder holds no entry for `x` and the other folder's copy holds 65 | refused with `vault merge`'s cap text, exactly; nothing written |
| a format 2 loser folded by a write whose value makes the record's entries pass 256 KiB only once sealed (unsealed: under 256 KiB with `sectionLength` 0; sealed, with the set sealing computes: over) | refused with the cap text, nothing written; and a record just under 256 KiB as sealed is written and a later `burn` of it is written too (GLM r11 Minor 5) |
| a record (store-level, built with `burn` reasons padded to the byte) whose entries total exactly 262,144 encoded bytes; the same at 262,145 | written; refused with the cap text, nothing written (MiMo r14 M-5) |
| A and B rotate `x` concurrently from `v0`, A to a value of 65,536 characters, each `€` (U+20AC, 3 UTF-8 bytes: 196,608 bytes), B to a short value that wins; the fold on A; then on A `rotate x`, `burn x`, `field set x k=v` (store-level), `conflicts --ack x` | the first write (`rotate`, the fold) written, no cap text: A's value an entry, sealed, with its set, its `EncodedEntryLength` `37 + 29 × variants + 196,892` (196,987 bytes for this value's 2 variants; at most 197,277, Task 1's arithmetic, corrected in Task 6); each later write written; the entry's version, section and set byte-identical in each (never re-sealed or re-measured larger); after `rotate`, `burn` and `field set` the whole entry byte-identical; `conflicts --ack x` adds one acknowledgement to it (no label: 29 bytes, so its `EncodedEntryLength` grows by 29, to 197,016) and changes nothing else in it (GLM r15 I-2, MiMo r16 I-2) |
| store-level, built with `ValueLineageCodec` directly: that maximal entry (197,277 bytes) with 8 acknowledgements whose labels are 255 UTF-8 bytes each and a burn whose reason is 62,565 bytes; the same with a 62,566-byte reason; a `burn` write staged over each | the first's entries total exactly 262,144 and the write is written; the second's 262,145, refused with the cap text, nothing written (Task 1's arithmetic, the header not counted; MiMo r16 I-1) |
| a record whose entries are under 256 KiB without the set of one set-less entry and over it with that set: `rotate` (`FillMissing`); `vault reindex` (`Recompute`); `burn` (`Keep`) | `rotate` and `vault reindex` refused with their cap texts, nothing written, the opened entry's plaintext zeroed; `burn` written (no set filled, under the cap) (GLM r13 M-C) |
| `vault merge` whose incoming format 2 value this merge sets aside (unsealed), making the record's entries pass 256 KiB only once sealed, the other folder's keyring holding a slot this one lacks | refused with `vault merge`'s cap text before `beforeWrite`; every file of the folder byte-identical, the keyring included |
| `vault merge` whose incoming format 2 value this merge sets aside (unsealed), where the record's entries with that value's sealed section stay at or under 262,144 bytes and pass it only with the fingerprint set sealing computes (by less than one set), the other folder's keyring holding a slot this one lacks | refused with `vault merge`'s cap text before `beforeWrite`; every file of the folder byte-identical, the keyring unchanged (GLM r14 I-1) |
| CLI, on a vault whose one record has a set-less entry: `field set x k=v`; `rotate x --field k=v` (a value write with fields); `sudo field adopt n f --from s`; then `field unset x k`, `burn x`, plain `rotate x` | the first three refused with `NotFingerprintedRefusal`'s text, nothing written; the last three written |
| a newer build's copy (newer-format `0x0103`) with the smaller write stamp, folded beside this build's: `rotate`; `burn` | both refused with R8's text, nothing written, both files byte-identical |
| the newer-format `0x0103` in the **main file**, a format 1 conflicted copy with the larger write stamp: `burn`; `field set` | both refused with R8's text, nothing written, both files byte-identical (MiMo r3 I-1) |
| the newer-format `0x0103` in the file with the larger write stamp (it is the chosen list), a format 1 copy beside it: `burn` | written, the newer bytes kept byte for byte, the copy removed |
| `vault merge` of a folder whose copy of a record carries a newer-format `0x0103` with the smaller write stamp, the other folder's keyring holding a slot this one lacks | refused with R8's text naming the record; nothing written, the keyring included |
| `vault reindex` on a record whose main file carries a newer-format `0x0103`, alone; and with a format 1 conflicted copy with the larger write stamp | alone: rewritten (or current) with the `0x0103` bytes identical; with the copy: refused with R8's text, nothing written, both files byte-identical |
| `SaveSecrets` (a full load, then save) over the same two arrangements | the same two outcomes |
| `WriteSnapshot` (`migrate --to-records`) from a classic vault | no `0x0103` from another build can exist; the records written as Task 3 says (pinned so the shared check runs) |
| delete | entries gone, their stamps in `Retired`, current and previous in `Superseded` |
| `burn`, `field set` on a record with entries | entries byte-identical, sets missing stay missing |
| a value write on a record with a set-less entry (metadata path) | the set filled from its section, one `ValueDecrypted` call for it |
| a 0.3.2-shaped round trip (unknown extension kept) | unchanged bytes |
| `restore --discarded` of a burned entry | the new version burned with the entry's burn stamp and reason, not the previous value's |
| a record at 65 entries in memory: `field set`, `rotate`, `--ack`; then `burn`; then `--clear`, `restore --discarded` | the first three refused with the cap text, nothing written; `burn` written (exempt from the entry cap); the last two written |
| a record at 65 entries in memory: `delete` (R20) | written, no cap text; the tombstone holds no entries, the 65 stamps pushed through `Retired` (64 kept, `Forgotten` raised to the one pushed out); the delete line is the past-64 form, `It also dropped 65 values set aside by a merge. This record keeps only its last 64 drops, so a stale copy still holding an older one can bring it back, shown as open; the others can no longer be restored.` (M-13) |
| a record created by this release with 64 entries: `delete` (R20) | written; no entry added (the tombstone holds none; the current and previous values are in `Superseded`, not entries), the 64 stamps in `Retired` |
| `burn` on a record whose entries pass 256 KiB | refused with the cap text |
| a write command (`rotate`) on a record whose fold of conflicted copies would hold 65 entries | the cap text, once; the copies kept; `sudo conflicts --clear` then writes |
| a 0.3.2-shaped value write over a record with entries (the `0x0103` bytes untouched, version moved) | entries kept; a stale `AsOf`; the next merge uses the D2 bound |
| delete (`Retired` ∋ `a`), `create x` again, a stale copy holding entry `a` folds; `{{x:discarded}}` | no entry `a` (the new life carried `Retired`); the token gives the no-entry text |
| the 65th `--clear` on one record (a write capping `Retired`) | `Forgotten` raised by the write to the stamp pushed out |
| every write (value, burn, field, ack, delete, new life) on a record with `Retired` and `Forgotten` set | both carried unchanged unless the write adds to `Retired` |
| a newer-format lineage: `rotate`, `delete`, `--ack`, `--clear`, `restore --discarded`; `burn`, `field set` | the first five refused with R8's text, nothing written; `burn` and `field set` written, the `0x0103` bytes unchanged |
| entries whose encoding would pass 256 KiB | a write refused with the cap text |
| a format 2 loser folded by a write | the entry sealed under its own stamp; `OpenSealed` of it gives the plaintext; the record `PrepareDiscarded` returned has `UnsealedDiscards` null |
| `vault reindex` | entries' missing and older sets recomputed; a second run rewrites nothing |
| R27, a shared folder: A's main file holds `x` with entry `S` (sealed, with its set, built as Task 2's first row); a conflicted copy `<hash>.sync-conflict-…`, written with `SecretRecordCodec.Encode(record, vaultKey, 2)`, holds `S` as its current value (the same plaintext); on A `get x`, `rotate x`, `sudo vault reindex`, `names`, `list`, `burned`; then the copy moved out of the records folder and `get x` | R27's load line exactly, once per command (`names`, `list` and `burned` included, through `DecodeFormatTwo`; GLM r16 I-1, GLM r17 M7), naming the main file as `<file>` and the copy's file name as `<files>`, with no "damaged" in it, and no `UnreadableText` line ("Restore the file from a backup or another copy …") from any of them; `get x` and `rotate x` refused with `UnreadableRecordText`, `vault reindex` with its unreadable-records refusal; `list` then refused with `SecretsDb.AnyUnreadableText("list", …)` naming the main file, exit 1 (the generic refusal stays, as `UnreadableRecordText` does, R27); `burned` exit 0, its listing without `x`; every file byte-identical; with the copy moved out, `get x` gives the current value (GLM r15 I-1). The two `conflicts` forms of this vault are Task 5's row (GLM r17 M3: `conflicts` exists from Task 5) |
| R27, a line nobody saw (GLM r17 M8): the shared-folder vault above, one store: `LoadMetadata(key, TextWriter.Null, FormatTwoRecords.Decode)`, then a full load with a `StringWriter`; and `LoadMetadata(key, null, FormatTwoRecords.Decode)` on a store opened with no warnings writer, then a full load with a `StringWriter` | R27's load line exactly once in the `StringWriter` in both |
| a tombstone `z` whose file carries a newer-format `0x0103` (format byte 2) and no other `0x0103`: `VaultWriter.Acknowledge`, `ClearDiscarded` and `RestoreDiscarded` of `z` | each refused with R8's text, never `Secret 'z' not found`; nothing staged, every file byte-identical (GLM r17 M2) |
| R27, `vault merge`: A's folder holds `x` with entry `S`; B's folder (no format 3 file, so format 2) holds `x` with `S` as its current value; `vault merge` of B's folder on A; then `sudo vault reindex` in both folders and `vault merge` again | the first: R27's merge warning exactly, `x` skipped, every file of A's folder byte-identical; the second: merged with no warning, `S` one entry of `x` (GLM r15 I-1) |

Break-it-once: drop the format 3 forcing (the `--clear` in format 2 row loses `Retired`); drop the new-life
`ForceV3` (the value-write-over-a-tombstone row is format 2 and C-1's step-table row hands out `c`); pass `FillMissing`
for every write (the `burn` row opens the entry's section); move the cap back into `CommitWrites` (the `vault merge`
cap row writes); run `MergeRecords`' check on its unprepared `writes`, measuring an unsealed entry by its section alone as round 14's
`SealedLength` did (the less-than-one-set `vault merge` row's keyring gains the slot); run it on the unprepared
`writes` measuring an unsealed entry by its in-memory `sectionLength` 0 (the sealed-size `vault merge` row's keyring
gains the slot); run `WriteAll`'s cap check before the `PrepareDiscarded` pre-pass (the
set-filling `rotate` row writes); run `MergeRecords`' cap check after `beforeWrite` (the `vault merge` cap row's keyring gains the slot); decide R8 from the merged list (the smaller-write-stamp `rotate` row writes); let `vault reindex` rebuild the lineage of a
newer-format record (the reindex row's newer bytes are gone); let `burn` skip the
newer-bytes check (the main-file `burn` row writes and the newer lineage is gone); re-issue the previous value's
burn on `restore --discarded` (the burned-entry row fails); start the new life's lineage without the tombstone's
`Retired` (the delete-then-create row brings `a` back); let a value write update a newer-format lineage (the R8 rotate
row writes); apply the entry cap to `burn` (the burn-at-65 row is refused); make `delete` keep its entries instead of retiring them (the delete-at-65 row is refused with the cap text, R20);
set `MaxEntryBytes` back to 65,536 (the 65,536-character row is refused with the cap text); count the lineage header in
the cap (the 62,565-byte-reason row is refused); leave `FormatTwoHolding` unset in
`ValueLineageMerge` (the R27 shared-folder row prints "remove the damaged conflicted copy"); print `UnreadableText` at
`DecodeFormatTwo` (`:1833`) as today (the R27 shared-folder row's `names` prints "Restore the file from a backup");
add a file to R27's set whatever the writer (the line-nobody-saw row's `StringWriter` has no line); decide a tombstone's
"without entries" before its newer-format check (the newer-format tombstone row gets `Secret 'z' not found`).

## Task 4: what a person sees: warnings, `names`, masking

**Display** (new `TswapCore/Keyring/ConflictDisplay.cs`, pure):

```csharp
public enum DiscardedState { Open, OpenHere, Acknowledged, Forgotten }
public sealed record DiscardedView(DiscardedValue Entry, DiscardedState State, string? SameAs, bool EarlierLife); // SameAs: "current" | "previous" | "superseded" | null
public static class ConflictDisplay
{
    public static IReadOnlyList<DiscardedView> Of(RecordMetadata record, byte[] thisOrigin); // [] for none or a newer format
    public static bool Warns(DiscardedView view);   // State != Acknowledged && SameAs is null
}
```
`EarlierLife` per R14 (display and `{{x:discarded}}` only; membership unchanged). `Forgotten` when
`Entry.Version <= lineage.Forgotten` (whatever its acknowledgements); else `Acknowledged` when there is
an acknowledgement and (the entry's origin isn't `thisOrigin`, or one acknowledgement's origin is); `OpenHere` when
acknowledged elsewhere but not here on the writer's machine; else `Open`. `SameAs` (the silence rule, design §1.1, an
OR of three): `"previous"` when the entry's stamp is the record's previous version, or its set and the previous
version's share base entries; `"current"` when its set and the current version's do; `"superseded"` when its stamp is
in the merged `S`. A silent entry (`SameAs` set) is listed by `conflicts` but never counted in `N open conflict(s)` or
`--json`'s `Open`, and never makes `names --json`'s `Conflict` true. `RecordVaultStore` gains `public byte[] OwnOriginId() => OriginId();` (`:2230`).

**Texts and where** (new `TswapCli/ConflictWarnings.cs`; times `yyyy-MM-dd'T'HH:mm:ss'Z'` of the stamp's physical part
via `Hlc.ToDisplayDate`, as `FieldCommand.cs:403`; machine = the first 8 hex of the origin, plus ` (this machine)`;
`tswap` is `ctx.Prefix`; one line each, stderr, no value or fingerprint):
- `internal static void ForSecret(CommandContext ctx, RecordMetadata? record)`: once per secret per command (a
  `HashSet<string> ConflictsWarned` on `CommandContext`), one line per entry for which `Warns`:
  - replaced (R12): `⚠ x: two machines changed its value at the same time. The value machine 5d918462 (this machine) wrote at 2026-11-14T16:20:16Z was replaced by the one machine c7cad1d5 wrote at 2026-11-14T16:20:20Z. tswap kept the replaced value. If a service was updated with it, see 'tswap conflicts x'.`
  - moved on: `… The value machine … wrote at … was set aside by a merge; the current value is the one machine … wrote at …. tswap kept the replaced value. If a service …`
  - tombstone: `⚠ x: it was deleted while machine 5d918462 changed its value (at 2026-11-14T16:20:16Z). tswap kept that value. See 'tswap conflicts x'.`
  - earlier life (R14), whatever R12 says: `⚠ x: tswap kept a value machine 5d918462 wrote at 2026-11-14T16:20:16Z that may be from before 'x' was deleted or created again elsewhere. See 'tswap conflicts x'.`
- `internal static void Summary(CommandContext ctx, IEnumerable<RecordMetadata> records)`:
  `⚠ 1 secret has a value a merge set aside: x. See 'tswap conflicts'.` / `⚠ 3 secrets have values a merge set aside: a, b (deleted), c. See 'tswap conflicts'.`;
  a secret already warned by `ForSecret` in the same command (it is in `ConflictsWarned`) is left out of the list and the count, and nothing prints when that leaves none;
  names ordinal, always joined by `, ` (two names: `a, b`; no "and" between names), at most 5, then ` and N more`
  after the fifth (`⚠ 7 secrets have values a merge set aside: a, b, c, d, e and 2 more. See 'tswap conflicts'.`;
  GLM r7 M-5); the count is of secrets, singular only for 1; tombstones named `x (deleted)`; nothing when none warns.

| Command | Call |
|---|---|
| `run` (every secret a token, `--env` value or `{{@file}}` marker names), `totp`, `get`, `apply`, `field show` | `ForSecret(ctx, view.Record(name))` |
| `rotate`, `ingest` (incl. `--rotate`), `add`, `import`, `restore`, `burn`, `field set`/`unset` | `ForSecret(ctx, writer.Record(name))`, on the record as opened, before staging; `delete`, `restore --discarded` and every `conflicts` mode don't call it (they act on the entries; no explicit call, but the fold hook still warns for them, R23, MiMo r12 M-H). `import` calls it at the point it reads each name's record today, `writer.Find(name)` (`ImportCommand.cs:103`), after the burned skip (`:97-102`, which reads no record and so warns for none) and before the `already exists` skip, so it also warns for a name it then skips as `already exists` (`:103-108`); accepted (GLM r9 M-9): that record exists here and holds the entry, so the warning is true. `writer.Record(name)` goes through `VaultWriter.Open`'s cache (`VaultWriter.cs:262-275`), the same open `Find` made, so no record is read twice and `Import_DecryptsNoVaultValue` keeps its `_records`; it never goes through `Stageable` (`:242-256`), so an unreadable record gives null and is never registered for `Commit`'s refusal (only a staged write registers one, as today; GLM r11 Minor 4) |
| `names`, `burned`, `list`, `check`, `redact`, `tocomment` | `Summary(ctx, view.LoadAll(…).Records)` once |
| `export` | neither `ForSecret` nor `Summary`: its own export warning names the secrets (Task 5); `ConflictCreated` still warns during its loads (R23) (MiMo r12 M-E) |

`VaultView` gains `public RecordMetadata? Record(string name)` (from `LoadAll`'s records when loaded, tombstones
included, else `Open(name)`; null for none or unreadable).

**Fold notes.** `RecordVaultStore` gains `public Action<RecordMetadata>? ConflictCreated { get; set; }`, raised once per
record whose merge created an entry (a stamp no input held as an entry), on every load path (`FoldConflictCopies`,
`OpenFromMetadata`, `LoadMetadata`, `MergeRecords`). `CommandContext.Storage` sets it once, on first use, when the store is
a `RecordVaultStore` (`CommandContext.cs:55-69`): `record => ConflictWarnings.ForSecret(this, record)`. `CopyNote` moves
after the merge on the two paths that print it before (`:1244`, `:1772`) and is not printed for a copy whose current
version became a new entry; it gains the name: `Note: record <file> ('<name>') has a …` (the rest unchanged). A fold of a
copy whose current value was retired raises nothing (design §1.8, M-4). When the merge throws
`RecordConflictException` (GLM r7 M-9), every usable copy's note is still printed, with the name, before the record's
unreadable text, as today (it tells the reader which copies were found, and so which one to remove); nothing raises
`ConflictCreated` then. The notes and the R8 warning below go to the store's `warnings` writer (stderr in the CLI);
`ConflictCreated`'s handler, `record => ConflictWarnings.ForSecret(this, record)`, writes where every `ForSecret`
call writes, the command's own stderr (`ctx.Console.Error`), never the load's writer, so it still prints when that
writer is `TextWriter.Null` (`export`'s metadata view, R23; GLM r15 M-6). Per record the order is the notes, the R8
warning, then the hook's warning. `ConflictCreated` is raised on every command's loads, `delete`, `restore
--discarded` and the `conflicts` modes included (R23).

R8's warning, once per record per command (a per-store `HashSet<string>` of file names), raised where the newer input is
seen: on the full path by `FoldConflictCopies`/`OpenFull` from `NewerLineages`; on a single-record open (`run`, `get`,
`rotate` and every other command through `OpenSecret`/`OpenForWrite`) by `OpenFromMetadata` from `NewerLineages`; on the
metadata path by `LoadMetadata`, which also fills `NewerLineageFiles`, its `DecodeFormatTwo` included (Interfaces;
GLM r16 I-2). (`ConflictDisplay.Of` returns `[]` for such a
record, so `ForSecret` and `Summary` can't raise it.) Mechanism: one private
`WarnNewerLineage(string fileName)` on `RecordVaultStore` that writes the text to the store's `warnings` writer unless
`fileName` is already in the store's `HashSet<string>` (so a command that opens a record on two paths warns once);
each of the three sites calls it after its merge, also when the merge refused. The text: `Warning: record <file> carries value lineage written by a newer tswap; this one keeps it as it is but can't keep, list, use or mask the values a merge set aside for that secret ('tswap conflicts' can't show them and redact and run don't mask them). Upgrade tswap.`
(GLM r15 M-7: such a record's entries are in no index, `ConflictDisplay.Of` gives `[]`, so the reading commands see
none; `conflicts`, `{{x:discarded}}` and `check` refuse or report it, Task 5, rather than say there is none.)

**`names`**: ` [CONFLICT]` after the date and T58's mark, before ` [BURNED]` (`NamesCommand.cs:113-121`), for a secret
with an entry that `Warns`; `NameEntry` gains `bool? Conflict = null` (`CliJson.cs:13`), set to `true` only then.
`names` still decrypts no value.

**Masking** (design §1.10 "Masking"): every entry's set joins the index under the name `<name>:discarded` with
`IsPrevious` false, tombstones included: `VaultView.BuildIndex` (`VaultView.cs:129-142`) and
`FingerprintStreamMatcher.For` (`FingerprintStreamMatcher.cs:64-72`). The label is then `[REDACTED: x:discarded]`.
A value shared by a secret `y` (current or previous) and a `:discarded` entry of `x` masks under the non-discarded name
(`[REDACTED: y]`), in `run` and in `redact` alike. Today's tie-breaks would pick the discarded name whenever it sorts
first (`"db:discarded"` before `"dbuser"`): `FingerprintIndex.Scan` orders hits at one start and length by name,
ordinal (`FingerprintIndex.cs:101-111`), and `SecretMatcher.Compare` (`:478-490` at f2e3a5a) by token, ordinal, after
length, text and burned. So (GLM r13 M-B): `SecretMatcher.Compare` gains a key right after `Text`: a token that doesn't
end in `:discarded` first (before `Burned`, so a burned `y` still wins over a live entry); and
`FingerprintStreamMatcher.FindMatches` (`FingerprintStreamMatcher.cs:77-82`) leaves out a `:discarded` hit whose start
and length equal a non-`:discarded` match's in the same `FindMatches` call, a scan hit or a short-form match alike
(`:84-93`; a short-form match counts as `:discarded` when its label is `[REDACTED: <name>:discarded]`; every match of
one call has a window-relative start, so they compare directly; MiMo r15 M6), so the label (`Label`, `:134-135`) can
only be the other name, whatever order the redactor merges equal matches in. `run`'s own map of its resolved values
(`RunCommand.cs:181-197` at f2e3a5a, `TryAdd`, so the first token in `resolved` order wins a shared form) follows the
same rule (MiMo r15 M5): `Redact` replaces a stored `[REDACTED: <name>:discarded]` label with a non-`:discarded`
token's label for the same form, and never the reverse, so `{{x:discarded}}` before `{{y}}` with one shared value
still masks as `[REDACTED: y]`. In `tocomment`, which `:discarded` occurrences are reported is
R26's rule.
`tocomment` uses the same index (entries included; `BuildIndex` and `FingerprintRedaction.Matcher` gain no parameter)
but writes **no** `:discarded` marker (R22). In `SecretMatcher.ToCommentReport` a `:discarded` hit never reserves a
span against another token (GLM r9 I-1), on every replacement path:
- **Line path** (`SelectToComment`, and `Reportable`'s rejected spans): the selection runs on the hits with every
  `:discarded` hit left out, exactly as today's code without entries; then each `:discarded` occurrence (every hit of a
  `:discarded` token on the line, whether or not `FillsBack` holds for it) is left as it is and reported as
  `SkippedValue(i + 1, i + 1, "x:discarded", SkippedReason.SetAside)` (new enum member, `SecretProcessor.cs`) unless
  R26's (a) (a `taken` span of another token covers its span whole, so that token's replacement removes it) or (b) (a
  rejected span of another token with the same start and length, both as R26 defines the span, is reported
  `NotWholeValue` on this line) holds; a short value's hit that isn't delimited is no occurrence (R26). A
  `:discarded` span is never itself replaced and never reported `NotWholeValue`. Shared spans and the T20 range:
  R26's "Once".
  **Where** (GLM r11 Minor 6, MiMo r12 M-A; lines at f2e3a5a): the line's `:discarded` occurrences are found and
  reported right after `var (taken, rejected) = SelectToComment(original);` (`SecretMatcher.cs:212`), **before** each of
  the three exits that follow: the early-out `if (taken.Count == 0 && rejected.Count == 0) continue;` (`:213`, which a
  line holding only a discarded value reaches, since its hits are out of the selection), the block-content branch
  (`:216-226`, a line T22 keeps whole because it holds an encoded occurrence, which `continue`s at `:225`) and
  `if (taken.Count == 0) continue;` (`:232`). The decision needs only that line's `taken` and `rejected` spans and
  `Reportable`'s and `InsideLeft`'s answers for them, all known there. On a block-kept line (the block-content
  branch) nothing is replaced, so only R26's (b) applies: a `:discarded` occurrence is silenced only by another
  token's span of the same start and length reported there, `UnreplacedLine` for an encoded one (`:216-218`) or
  `InBlockScalar` for a plain one (`:220-224`, GLM r14 Minor 3); a `:discarded` one is reported `SetAside`, never
  `InBlockScalar`. Separately, `ReportKept` (`:311-316`, the text a multi-line replacement keeps on its first and last
  line, `:185-186`) runs the same selection on the kept text, with `:discarded` hits left out, and reports each
  `:discarded` occurrence there as `SetAside`, not `NotWholeValue`, under R26's rule; nothing in kept text is replaced,
  so again only (b) applies, against the spans its `Reportable` call returns (`:314-315`; MiMo r14 M-2). A
  `:discarded` occurrence alone never makes a line block-kept (it is out of `taken` and `rejected`, so
  `EncodedTokens` doesn't see it). So no `:discarded` occurrence is left unreported on any path, a span that fails the
  context rules included, unless R26's (a) or (b) holds (or T30's short-value rule makes it no occurrence).
- **Multi-line values** (`SelectMultiLine`): likewise, a `:discarded` multi-line occurrence takes no span from another
  token's and is never replaced. It is decided **after the loop**, beside the `left` loop (`:273-277`), because only
  then are `replacedRanges` and the other tokens' `left` reports complete (GLM r14 Minor 13): one `SetAside` report over
  its lines (`first`, `last`) unless R26's (a) (a range in `replacedRanges` covers it whole) or (b) (another token's
  `left` occurrence with the same `Start` and `End` is reported by that loop) holds, or a remembered T20 range of its
  own token covers it (it is then part of the block's one report; GLM r15 M-1). A replaced range or another token's
  `left` occurrence that overlaps it only in part, or a `left` occurrence that isn't reported, silences nothing. Its
  lines are in `multiLineLines` (R26, "Its lines"; GLM r15 M-3).
- **T20 literal block** (`WholeValueToken`, `SecretMatcher.cs:198` at f2e3a5a): it returns the best non-discarded token
  by today's tie-breaks (longest, then live over burned, then ordinal) whenever one matches the whole block, and the
  block is adopted as that token; when no non-discarded token matches the whole block and one or more `:discarded`
  tokens do, it returns the first of those by the same tie-breaks (longest, then live over burned, then the ordinally
  first token: today's three keys, kept as they are, GLM r17 M10; `burned.Contains(hit.Name)`, `SecretMatcher.cs:422-440`
  at 66c3620, is false for every `:discarded` hit, whose name is `x:discarded` and never in `burned`, so the middle key
  never separates two of them and the order is in effect longest, then ordinal, as R26's "Once" needs; MiMo r16
  M-3: round 16's "the sole whole-block match" made it return null when two did, `x` and `z` holding one value, and
  then an indented block, whose content lines hold no whole hit, was reported nowhere), and then the block is not
  adopted: the other `:discarded` tokens that match the whole block are the same occurrence (R26's "Once") and are
  not reported; it is reported **once**, `SkippedValue(block.FirstLine + 1, block.EndLine,
  "x:discarded", SkippedReason.SetAside)` (the content lines, 1-based, inclusive) and its line range is remembered. Its
  lines then go through the line path as today, so another secret's value on one of them is still handled; a hit of
  the block's own `:discarded` token inside the remembered range is not reported again, while another `:discarded`
  token's hit there is reported by R26's rule (MiMo r14 I-1 a), and (being left out of the selection above) none is
  ever reported `NotWholeValue`: the block gets exactly one warning for its own token (GLM r9 M-4), also when its
  content is a multi-line occurrence of that token (a value ending in its one line break, in a `|` or `|+` block;
  R26 "Once"), which the after-loop decision then leaves out (GLM r15 M-1).
- **The replaced lines** (GLM r16 M-2). The lines a multi-line replacement removes (`:178-193`) or a T20 adoption
  replaces (`:198-211`) never reach `:212`, and `ReportKept` sees only the kept text, so a `:discarded` hit on such a
  line that runs across the edge of the removed text (it starts in the kept text before `multi.Start` on the first
  line and ends inside the value, or starts inside it and ends after `multi.MarkerEnd` on the last line) was in
  neither and its remainder stayed in the file unreported. In both branches, before the `continue` (`:193` and
  `:210` at 66c3620, GLM r17 M4, MiMo r17 Minor 2), scan each replaced line's original text (`lines[i..(multi.Last + 1)]`,
  inclusive, before the replacement; for T20 the key
  line and the block's lines `i..block.EndLine − 1`) for `:discarded` occurrences (R26's definition, T30's short-value
  rule included; other tokens' hits ignored). An occurrence whose raw span overlaps the removed text
  (`multi.Start`..`multi.MarkerEnd`, the complement of what `ReportKept` reads; for T20 the range added to
  `replacedRanges`) but isn't inside it whole is reported `SetAside` on its line (`line N`, the 1-based line it
  starts on); one inside it whole is removed with it (R26's (a)); one wholly in the kept text is `ReportKept`'s.
  The raw span decides here, not R26's quoted span, because what matters is whether any of the value's characters
  stay in the file. A T20 adoption replaces whole lines, so no line hit there can cross its edge and the scan finds
  none today; it runs all the same, so a later change to the range can't open the gap. A multi-line `:discarded`
  occurrence crossing either edge is the after-loop decision's (its (a) needs whole cover).
- **Continuation lines** (T63, `ToCommentProcessor.ContinuationLines` after a replacement, `SecretMatcher.cs:242-267`):
  unchanged. A continuation line that holds a discarded value is kept as T63 keeps any line holding a stored value:
  commented out (`# ` after its indentation), or left as it is in block content, and reported with T63's reasons
  (`ContinuationLine` or `InBlockScalar`) and the token `x:discarded` from `TokensIn` (`:289-290`); no marker is written
  for it, and `WriteWarnings`' existing texts for those reasons name `x:discarded` (GLM r9 M-4).

So a value equal to the current value of `x` is replaced as `x`, and a value equal to another secret `y`'s current
or previous value is replaced as `y` (live or burned), whatever an entry of any secret holds; the occurrence is left in
place only when no other secret's current or previous value matches it (only values a merge set aside do).
`ToCommentCommand.WriteWarnings` prints for each `SetAside`, on
stderr:
`Warning: line N: the value of 'x:discarded' (or an encoded form of it) was left in place: it is a value a merge set aside, and tocomment writes no marker for one. If it is the secret there, move it out by hand; see 'tswap conflicts x'.`
(`lines N-M` for a multi-line one, as the other skipped values; `tswap` is `ctx.Prefix`). The exit code stays 0 and
the file is written only when something else was replaced, as T50b's other left-in-place values; a file holding only
a discarded value prints the warning and `File unchanged.`, never `No secrets found.` (`ToCommentCommand.cs:42-44`).
`redact`, `run` and the field guard rail mask it. Discarded values are reached only through
`{{x:discarded}}` and `# tswap: x:discarded` in `run` and `apply`, and through `sudo restore --discarded`. `LoadMetadata` counts a record with a
set-less entry as not fingerprinted (`:1797-1798`), so `redact` and `tocomment` refuse and the other readers warn.

Tests, `TswapTests/ConflictWarningTests.cs` (`FleetMachine` A and B sharing a folder, a conflict as
`<hash>.sync-conflict-20261114-162020-ABCDEF`):

| Steps | Outcome |
|---|---|
| burned `sync-conflict-test`; A `ingest --rotate` `from-a` at 16:20:16; B `ingest --rotate` `from-b` at 16:20:20; conflict copy; `names` on A | stderr the summary line naming it; stdout `[CONFLICT]`; `names --json` `"conflict": true`, other entries without the key; no value on either stream |
| the same, `get sync-conflict-test` (sudo bypass) on A | the replaced form, A's origin with ` (this machine)`, both times |
| the same with the copy kept as main and the newer as copy; and the reverse | the same warning (the fold, not the main file, decides) |
| A and B rotate to the same value | no warning, no `[CONFLICT]`; `conflicts` shows ` (same value as the current value)` |
| a same-value entry whose stamp is copy C's current value; C rotates twice before merging; merge | silent: its stamp is in `S(M)` |
| the same, but the two rotations run on the merged record | it warns after the second rotation |
| an entry that is also the previous value | silent; `conflicts` lists it ` (same value as the previous value)`; not counted as open; no `Conflict` in `names --json` |
| B clears `a`; A's copy, still holding `a` current, folds on A | no conflict warning on A |
| A's current `a` against B's entry acknowledged on B | open on A (warning shown), acknowledged on B (none) |
| 9 acknowledgements of one entry, the 8 kept all from other machines | open on the writer's machine, acknowledged elsewhere |
| 65 retirements, a stale acknowledged entry comes back | warns (`Forgotten`) |
| `run` of another secret | no warning |
| a tombstone with an entry, `names` | the summary names `x (deleted)` |
| `names` with 2 secrets that warn; with 7 | `… 2 secrets have values a merge set aside: a, b. See …`; `… 7 secrets have values a merge set aside: a, b, c, d, e and 2 more. See …`, each line asserted exactly |
| the fold of a conflict on a `run` | the full warning instead of the copy's `Note:`; a copy that lost nothing keeps its note, with the name |
| a fold that created an entry for `x` on `names` (so `ConflictCreated` warns for `x`), with `y` also holding an open entry | the full per-secret warning for `x`; `Summary` names only `y` (`1 secret … : y`); with `x` alone, no summary line |
| a record holding a set-aside value, then `import` of a backup naming it and one new secret | the per-secret warning on stderr, exact text as for `rotate`, once, beside the `⚠ Skipped 'x' (already exists)` line; the new secret imported |
| a newer-format lineage | the R8 warning once |
| a newer-format `0x0103` on the input with the **smaller** write stamp, format 1 on the other | the whole-list rule for the whole merge; nothing set aside; the R8 warning once |
| merged `ValueLineage` position: the chosen list has `Fields` then `ValueLineage`; has neither | kept in place; appended `Fields` then `ValueLineage` (R13) |
| the chosen list is `[0x0100, 0x7777, 0x0103, 0x7778]` | the same order after the merge (both replaced in place) |
| the chosen list is `[0x0103, 0x0100, 0x7777]` (`ValueLineage` before `Fields`) | `[0x0103, 0x0100, 0x7777]` after the merge, never `[0x0103, 0x7777, 0x0100]` (GLM r11 Minor 7: put back in ascending index order; putting `Fields` back first, at its index 1 of `[0x7777]`, then `ValueLineage` at 0, gives the wrong order) |
| two copies with the same write stamp whose lists, without `Fields` and `0x0103`, encode equal, one `[0x7777, 0x0103, 0x7778]`, the other `[0x0103, 0x7777, 0x7778]`; both input orders | `[0x0103, 0x7777, 0x7778]` in both (the earlier `0x0103` position, R13) |
| an entry without a set, `redact` | refused as "not fully fingerprinted" |
| the current value rotated after the entry was set aside, `get` | the "moved on" form (R12) |
| a set-less entry whose value equals the current value, its stamp neither in `S` nor the previous | warns (equality needs base entries) |
| `names --json` of a secret with no entries, and of one with only silent entries | no `conflict` key in either |
| an entry whose stamp is the winner's previous version | silent |
| the child of `run` prints an entry's value (not used as a token) | `[REDACTED: x:discarded]` |
| the child prints a value that is secret `y`'s current value and also `x`'s entry | `[REDACTED: y]`, not `x:discarded` |
| `redact` of a file holding a value that is `dbuser`'s current value and also `db`'s entry (`"db:discarded"` sorts first); the same with `dbuser` burned; the same value printed by `run`'s child | `[REDACTED: dbuser]` in each, never `db:discarded` (GLM r13 M-B) |
| `FingerprintStreamMatcher.FindMatches` (unit) over a window holding that shared value | exactly one `StreamMatch` at its start and length, `[REDACTED: dbuser]` (MiMo r14 M-4: pins the filter whatever the redactor does with equal matches) |
| `FingerprintStreamMatcher.FindMatches` (unit) where the shared value is short, so `dbuser`'s match is a short form (`[REDACTED: dbuser]`) and `db`'s entry a scan hit at the same start and length; and `run` with `'{{db:discarded}}'` before `'{{dbuser}}'` in argv (one shared value), the child printing it | one `StreamMatch`, `[REDACTED: dbuser]`; the child's output `[REDACTED: dbuser]`, never `db:discarded` (MiMo r15 M5, M6) |
| `tocomment` on a file holding `contact <value> for help`, `<value>` only `x`'s entry (prose: `FillsBack` fails) | exit 0; stderr the R22 warning line for `x:discarded` exactly and `File unchanged.`, never `No secrets found.`; file bytes unchanged (R26, GLM r13 I-2) |
| `tocomment` on `contact <value> for help` where `<value>` is `y`'s current value and also `x`'s entry | one `NotWholeValue` report for `y`, no `SetAside` report for `x:discarded` (`y`'s rejected span has the same start and length and is reported, R26 (b)) |
| the same with the value quoted, `contact "<value>" for help` | one `NotWholeValue` for `y`, no `SetAside` (both spans start at the opening quote, R26's span; GLM r15 M-2) |
| `tocomment` on `contact <yv> for help` where `y`'s current value `<yv>` holds `x`'s entry value as a proper part (prose, so `y`'s span is rejected and reported) | `y`'s `NotWholeValue` and one `SetAside` for `x:discarded` (a differently sized rejected span silences nothing, R26, GLM r14 Minor 2) |
| `tocomment` on a line where `z`'s value is replaced, `y`'s value overlaps `z`'s span in part (rejected, so `Reportable` drops it, `SecretMatcher.cs:302`), and `x`'s entry value lies inside `y`'s span but outside `z`'s (MiMo r14 I-1's geometry) | `z` replaced; no report for `y` (as today); one `SetAside` for `x:discarded`; `x`'s value still in the file |
| `tocomment` on `key: <zv>` where `z`'s value `<zv>` is replaced and `x`'s entry value starts inside `<zv>` and runs past its end (the replacement covers it only in part) | `z` replaced; one `SetAside` for `x:discarded` on that line (the remainder stays in the file; GLM r15 M-5) |
| `tocomment` on a 6-character entry value of `x` inside a longer word (`abc<v>def`); the same value alone in prose (`use <v> here`); a 20-character entry value inside a longer word | no `SetAside` (T30's short-value rule), `No secrets found. File unchanged.`; one `SetAside`; one `SetAside` (GLM r15 M-4) |
| `tocomment` on a multi-line value of `y` that is replaced, with text kept before it on its first line (`ReportKept`) holding `w`'s current value in prose (reported `NotWholeValue`), `x`'s entry value lying partly inside `w`'s span | `y` replaced; `w`'s `NotWholeValue` and one `SetAside` for `x:discarded` on that line (MiMo r14 M-2) |
| `tocomment` on a multi-line value of `y` left in place (not delimited, so reported after the loop), one of whose lines holds `x`'s entry value as a part of it; and a file where `x`'s entry is itself a multi-line value and `y`'s left occurrence has the same span | the first: `y`'s report and one `SetAside` for `x:discarded` on that line; the second: `y`'s report only (R26 (b), decided after the loop) |
| a T20 literal block equal only to `x`'s entry, one of whose content lines also holds `z`'s entry value as a part | the block's one `SetAside` for `x:discarded` (`lines N-M`) and one `SetAside` for `z:discarded` on that line (MiMo r14 I-1 a) |
| `tocomment` on a file holding only an entry's value (`key: <value>`); `redact` of the same file | exit 0; stderr the R22 warning line exactly and `File unchanged.`, no `No secrets found.`; file bytes unchanged, no `# tswap: x:discarded` written; `redact` shows `[REDACTED: x:discarded]` |
| `tocomment` on a file holding an entry's value and the current value of another secret `y`; the same as a T20 literal block (`key: \|` block equal to the entry's value) | `y` replaced by its marker, the entry's value left in place with the warning (and its line unchanged); the block left in place with the warning, no marker |
| `tocomment` on a file holding a value that is both `x`'s current value and `x`'s same-value entry | replaced as `# tswap: x`, no warning |
| M-11 pin, flipped in round 10 (GLM r9 I-1): a T20 literal block equal both to burned `y`'s value and to `x`'s entry; the same value as a `key: <value>` line | both replaced as `# tswap: y`, no `SetAside` warning (the entry reserves no span, even though `WholeValueToken`'s tie-break would read `x:discarded` as live) |
| live `y` (GLM r9 I-1): `db` holds an entry whose value equals `dbuser`'s current value (`"db:discarded"` sorts before `"dbuser"`); a file with `key: <value>`, the same as a T20 literal block, and the same as a multi-line value | each replaced as `# tswap: dbuser`, no `SetAside` warning, no `# tswap: db:discarded` |
| a T20 literal block (one content line, and three) equal only to `x`'s entry | left in place; exactly one `SetAside` warning (`lines N-M` over the content lines, `line N` for one), no `NotWholeValue` line; file unchanged |
| a one-line block, as `key: \|` and as `key: \|+`, equal only to `x`'s entry whose value ends in its one line break (so the content line with its break is also a multi-line occurrence of `x:discarded`); the three-line block as `key: \|-` | exactly one `SetAside` warning in each, none from the after-loop decision (GLM r15 M-1; corrected in Task 6, GLM t4r1 I1, M10: an unindented block is no T20 block and is untestable here, and `\|-` strips the line break, so the `\|` and `\|+` rows are the ones the break-it-once fails, `ABlockEqualOnlyToAnEntryEndingInALineBreak_IsReportedOnce`) |
| an indented three-line T20 literal block, and a one-line one, equal to both `x`'s and `z`'s entry (one shared value, no other secret holds it) | left in place; exactly one `SetAside` warning, `lines N-M` (or `line N`) naming `x:discarded`, none for `z:discarded`; file unchanged (MiMo r16 M-3) |
| `tocomment` on a multi-line value of `y` that is replaced, where `x`'s entry value starts in the text kept before `y`'s value on its first line and ends inside `y`'s value; and the same at the last line, starting inside `y`'s value (or its consumed marker) and ending in the kept text after it | `y` replaced; one `SetAside` for `x:discarded` on that line in each (the part in the kept text stays in the file; GLM r16 M-2) |
| a replaced value followed by a base64-looking continuation line that holds `x`'s entry value (T63) | that line commented out as T63 does, reported `ContinuationLine` naming `x:discarded`; no `# tswap: x:discarded` written |
| a replaced value followed by a deeper-indented, base64-looking line that is the first line of `x`'s multi-line entry value (it holds no whole hit on its own) | the continuation run stops there; that line and the rest of `x`'s value unchanged in the file; one `SetAside` over its lines (GLM r15 M-3) |
| M-11 pin: `sudo field adopt n f --from s` where the field value equals another secret `x`'s entry (`FieldSecretCheck.Holders`) | refused, the holder named `x:discarded` in the adopt text, nothing written |
| `tocomment` on a multi-line value of `y` that is replaced, with `x`'s entry value in the text kept before it on its first line (`ReportKept`) | `y` replaced; one `SetAside` warning for `x:discarded` on that line, no `NotWholeValue` (GLM r11 Minor 6) |
| `tocomment` on a block-scalar content line holding another secret's encoded value and `x`'s entry value (the block-content branch); and the same line also holding a third secret's plain value | the line kept whole; an `UnreplacedLine` for the other secret (`SecretMatcher.cs:216-218`, GLM r14 Minor 3) and one `SetAside` for `x:discarded`, not `InBlockScalar`; in the second, also an `InBlockScalar` for the third secret |
| `tocomment` on a line holding a value that is both `x`'s and `z`'s entry, and no other secret | left in place; exactly one `SetAside` warning, naming `x:discarded` (GLM r11 Minor 10) |
| a fold on `delete x` that creates an entry for `x`; the same on `restore x --discarded --stamp S` (another entry named) and on `conflicts --ack x` | the per-secret warning once on stderr in each (R23), then each command's own output; for `delete` the "It also dropped …" line counts the new entry |

Break-it-once: drop the writer's-machine rule (the "open on A" row fails); compute discards from the main file only
(the reversed-copies row fails); leave entries out of `tocomment`'s index, as round 3 did (the `tocomment` row prints
`No secrets found.` and no warning); let `tocomment` replace a `:discarded` occurrence (the row writes
`# tswap: x:discarded`); let a `:discarded` hit take part in `WholeValueToken`'s and the line path's tie-breaks (the
live-`y` row leaves `dbuser`'s value in place with a `SetAside` warning); drop the block-range suppression (the
one-content-line block row prints two warnings); let `ReportKept` report a `:discarded` span as `NotWholeValue`
(the `ReportKept` row fails); report a line's `:discarded` occurrences after the `:213` early-out (the "file holding
only an entry's value" row prints `No secrets found.`); suppress `ConflictCreated` on `delete` (the R23 row has no warning); put `Fields` back
before `ValueLineage` (the `[0x0103, 0x0100, 0x7777]` row gives `[0x0103, 0x7777, 0x0100]`); report only the
`:discarded` hits for which `FillsBack` holds (the prose row prints `No secrets found.`, R26); drop `Compare`'s
non-discarded key (the `redact` row shows `[REDACTED: db:discarded]`); drop the stream matcher's equal-span filter (the
`FindMatches` row gets two matches); let any overlapping rejected span silence a `:discarded` report, as round 14 did
(the `<yv>` prose row has no `SetAside`); let a rejected span `Reportable` drops silence one (MiMo's geometry row
reports nothing); let any overlapping span silence one in `ReportKept` (the
`ReportKept`-with-`w` row has no `SetAside`); decide the multi-line `:discarded` occurrence without the `left` loop's
reports, as if (b) never held there (the second multi-line row also reports `x:discarded`); suppress every `:discarded` hit in a remembered block range (the block-and-`z` row
loses `z`'s warning); let a replaced span that covers an occurrence only in part silence it (the M-5 row has no
`SetAside`); compare raw hits in (b) instead of R26's span (the quoted row also reports `SetAside`); drop T30's
short-value rule for `:discarded` hits (the in-a-word row reports `SetAside`); leave the remembered T20 ranges out of
the after-loop decision (the `|` and `|+` rows warn twice); leave `:discarded` multi-line lines out of `multiLineLines` (the
M-3 row removes the line); let `Redact` keep the first label (the `run` row with `{{db:discarded}}` first shows
`[REDACTED: db:discarded]`); compare only scan hits in the `FindMatches` filter (the short-form row gets two matches); make `WholeValueToken` return
null when two `:discarded` tokens match the whole block (the `x`-and-`z` block row reports nothing for the three-line
block); drop the replaced lines' scan (the straddling multi-line row has no `SetAside`).

## Task 5: `tswap conflicts`, `restore --discarded`, `{{name:discarded}}`, export

**Grammar** (one more suffix, every place T58 lists, T58 brief Task 2): `TokenRegex` (`Validation.cs:10`),
`ThrowIfUnknownTokenSuffix` (`:19-29`), `AnyTokenRegex` (`:176`), the malformed-token text (`:54`); `Apply.MarkerRegex`,
`ValidMarkerTail` (`Apply.cs:9`, `:16`), the marker texts (`:74`, `:81`), the base-name split (`:86-89`, strip
`:discarded` too; the previous-value pre-check stays `:previous` only); `Check.MarkerRegex` (`Check.cs:8`) and its split
(`:156-160`: a `:discarded` marker is `Missing` when the secret is (`:161-165`), and also, like `:previous` (`:166-167`),
when the lookup holds no entry for it: a new `ISecretLookup` member `bool HasDiscardedValue(string name) => false;`, a
default interface method so the test fake `CommandValuesTests.CountingLookup` needs no change, `true` in `VaultView`
when the record is live and its lineage holds at least one entry (from metadata, no value decrypted; a newer-format
lineage, which `Read` can't list, gives false), forwarded by `CommandValues`, and the default `false` in `SecretsDb`,
which refuses `:discarded` anyway (GLM r14 Minor 1, fail closed: `check` said `Ok` where `apply` and `run` then
refuse; a record with a newer-format input gives `Missing` too, and the R8 warning the same load prints says why,
GLM r15 M-7, MiMo r15 M1); otherwise `Ok`/`Burned`: the `:discarded` arm calls `db.IsBurnedToken(marker.SecretName)`,
the whole token `x:discarded`, where `Check.cs:173` today passes the stripped name (MiMo r15 M2); the plain and
`:totp` arms keep passing the stripped name, as today (`CommandValues.IsBurnedToken` strips `:totp` itself,
`CommandValues.cs:31`); `check` doesn't test which entry a token would use, so several or earlier-life entries still
give `Ok`); `ToCommentProcessor.ExistingMarker` (`:16`); `SecretMatcher.ConsumedMarker` (`:327` at 66c3620) and `BaseName`
(`:404-405` at 66c3620: strip `:discarded` too, and its doc comment, `:403`, says "without `:previous` or `:discarded`"; T63's `TokensIn`, `:289-290`, and the hit tokens at `:431` and `:455` build `x:discarded` from
the index name with no change); `RunCommand.BracedNameRegex` (`:512`; `:518` at f2e3a5a) and the `--env` text (`:446`, the `exactly` const; `:452` at
f2e3a5a); the encoded-token decoding (`EncodedToken`, `DecodeScriptBlock`, `:526-585`; `:532-591` at f2e3a5a) needs no
change beyond `BracedNameRegex`. Texts:
- `Unknown token '{{x:bogus}}': the suffixes are ':previous' (the value the last rotation replaced), ':totp' (the current code of a TOTP seed) and ':discarded' (a value a merge set aside).`
- `'…' is not a valid token: a token is {{NAME}}, {{NAME:previous}}, {{NAME:totp}} or {{NAME:discarded}}, and fields aren't substituted into commands.`
- `'…' is not a valid marker: a marker is # tswap: NAME, # tswap: NAME:previous, # tswap: NAME:totp or # tswap: NAME:discarded, and fields aren't substituted into commands.`
- `Unknown marker '# tswap: x:bogus' (line N): the suffixes are ':previous', ':totp' and ':discarded'.`
- `the value must be exactly one {{name}}, {{name:previous}}, {{name:totp}} or {{name:discarded}} token`

`{{x:discarded:totp}}` stays two suffixes: refused by T58's rule (my-call row in the design §1.10). `check` is the
exception, kept as it is (GLM r16 M-7, the controller's ruling): `Check.MarkerRegex` (`Check.cs:8`) has no anchor after
its optional suffix, so `# tswap: x:discarded:totp` is checked as `x:discarded`, exactly as `# tswap: x:previous:totp`
is checked as `x:previous` today, while `apply` refuses both as an unknown suffix. No change and no row here; it is a
follow-up for the controller (Out of scope).

**Resolution.** `SecretsDb.DiscardedSuffix = ":discarded"` (`Models.cs:258-261`).
- `CommandValues` passes `x:discarded` to `inner` unchanged, exactly as `x:previous` (the lookup at
  `CommandValues.cs:76-79`), and decides from the returned value as for `:previous`. `NameOf` (`:112-113`) strips
  `:discarded` too. The refusal (`:90-95`) gets a third arm: a `:previous` lookup keeps `PreviousRefusalText`
  (`:119-120`, which names no `get` or `add`), a `:discarded` lookup gets the new
  `internal static string DiscardedRefusalText(string shown, string name, string reason, string prefix, bool windows)`:
  `{shown}: the value of secret 'x' that a merge set aside isn't a usable otpauth URI (<reason>) and can give no code, so nothing was substituted. The user can put it back with 'sudo <prefix> restore x --discarded' and correct it there.`
  (R16 on Windows: `'<prefix> restore x --discarded' (from an elevated command prompt)`); everything else keeps
  `RefusalText` (`:123-127`).
- **Burned advice** (T58's code review added it after a0836c2): `run` ends its burned warning with
  `values.GaveCode(token) ? values.BurnedSeedAdvice(token) : "rotate it after use"` (`RunCommand.cs:154-156`; `:158-160` at f2e3a5a), `apply`
  with `Apply.BurnedAdvice` (`Apply.cs:172-173`). Both act on the current value and are wrong for a discarded one. New
  `public string? BurnedAdvice(string token)` on `CommandValues`: for a `:discarded` token, code or not,
  `it is a value a merge set aside: once nothing uses it, the user drops it with 'sudo <prefix> conflicts --clear x'` (R16);
  otherwise `BurnedSeedAdvice(token)` when `GaveCode(token)`, else null. `run` uses it, falling back to
  `"rotate it after use"`; `Apply.BurnedAdvice` checks it first (when `db` is a `CommandValues`), falling back as today.
  `BurnedSeedAdvice` (`:53-54`) is unchanged.
- `VaultView` (`Split`, `:280-284`, becomes a suffix kind): `ResolveToken` for `x:discarded`, with `shown` = `'{{x:discarded}}'`
  or `'# tswap: x:discarded' (line N)` as `CommandValues.cs:40`: no record → today's not-found path; a record with a
  newer-format input (its file in `VaultMetadata.NewerLineageFiles` when `LoadAll` loaded it, else the opened entry's
  `LineageNewerFormat`), checked before every text below →
  `{shown}: the record of 'x' carries value lineage written by a newer tswap, so this one can't read the values a merge set aside for it. Upgrade tswap.`
  (MiMo r15 M1, GLM r15 M-7: "has no value a merge set aside" would state what this build can't know); a tombstone
  with no entry → `Secret 'x' not found{where}`; a tombstone with entries →
  `{shown}: 'x' was deleted; it has 1 kept value(s): see 'tswap conflicts x'.`; no entry →
  `{shown}: secret 'x' has no value a merge set aside.`; several →
  `{shown}: secret 'x' has 2 values a merge set aside, so the token can't tell which. The user can put one back with 'sudo tswap restore x --discarded --stamp <stamp>' (stamps: 'tswap conflicts x').`
  (earlier-life entries count towards "several"); exactly one and it is earlier-life (R14) →
  `{shown}: the value of 'x' kept from what may be before it was deleted or created again elsewhere can only be put back by the user: 'sudo tswap restore x --discarded'.`;
  (these `sudo tswap restore …` texts follow R16 on Windows through `ConflictDisplay.Elevated`, as every Core text;
  Task 5 r1, GLM t5r1 I-2);
  exactly one current-life entry (open or acknowledged): `SecretEntry.DecryptDiscarded`, cached and zeroed as `:212-221`; an
  undecryptable section → `SecretsDb.UnreadableRecordText`. `IsBurnedToken("x:discarded")`: true when there is exactly one
  entry and it is burned.
- `apply` checks `db.Contains(baseName)` before it resolves anything (`Apply.cs:90`), and `VaultView.Contains` is false
  for a tombstone (`VaultView.cs:165`), so `# tswap: x:discarded` on a tombstone with entries gives
  `Secret 'x' not found (line N)`, not the tombstone text `run` gives. Kept as it is (fail closed, nothing resolved;
  GLM r13 M-F); `restore --discarded` is the way to such a value.
- `SecretsDb.ResolveToken` (`Models.cs:286`): `'{{x:discarded}}': values a merge set aside are read through 'tswap run' on a record vault only.`,
  checked before the name lookup (so an unknown name gets it too) and with no `{where}` appended, as its `:previous`
  refusals (`Models.cs:296-300`) (GLM r11 Minor 13);
  `SecretsDb.IsBurnedToken` (`:273`) false for it. `ISecretLookup`'s summary ("Both give the same answers and the same
  exception texts", `ISecretLookup.cs:6-7`) gains: except `:discarded`, which `SecretsDb` refuses (design round 8, MiMo M-6).
- Otherwise `run` needs nothing else: its burned warning and its masking label come from the token (`RunCommand.cs:152-156`,
  `:179-193`; `:156-160` and `:183-197` at f2e3a5a). The broker is unchanged (it serves names, not tokens).
- An entry without a set, used: `run` adds the set it computes from the decrypted value to that command's matcher
  before the child starts, through a new `public FingerprintSet? ComputedSet(string token, FingerprintKeys keys)` on
  `VaultView` (public because `RunCommand` is in `TswapCli`, which sees no `TswapCore` internals): for a `:discarded`
  token already resolved whose entry has no set, `Fingerprinter.Compute` of the cached decrypted value with the
  caller's keys, the same `FingerprintKeys` `run` builds its index with (as `BuildIndex(keys)` takes them, GLM r14
  Minor 8); null otherwise. `run` builds its matcher with it; nothing is written.

**`--stamp S`** (shared, `ValueLineage.cs`: `public static IReadOnlyList<DiscardedValue> Select(ValueLineage, string name, string? stamp)`):
`<ms>.<logical>@<8 hex>` or `@<32 hex>`, hex in either case: the whole text must match
`^[0-9]+\.[0-9]+@([0-9a-fA-F]{8}|[0-9a-fA-F]{32})\z` (so no sign, which `Hlc.TryParse` would allow, `Hlc.cs:67`;
`\z`, not `$`, which in .NET also matches before a final line break, GLM r7 M-7: `1.2@abcdef01\n` is not a stamp),
with `RegexOptions.CultureInvariant` and no `IgnoreCase` or `Multiline`, then
the HLC part goes through `Hlc.TryParse` (`Hlc.cs:61-70`), whose `long.TryParse` and `uint.TryParse` (`:67-68`)
return false on overflow, so digits past `long` or `uint` give the not-a-stamp text, never an exception (MiMo r14
M-6). A stamp whose physical part is negative (only a planted or damaged record holds one) prints as `-5.0@…`
(`Stamp.ToString`, `Hlc.cs:136`) and can't be named with `--stamp`, since the pattern refuses the sign (fail closed;
GLM r14 Minor 7): such an entry is acknowledged or dropped without `--stamp` (the default scope), or put back by
`restore --discarded` when it is the only one; documented in Task 6, no row. It must
match exactly one entry. With `stamp` null, `Select` returns every entry and the callers narrow it (`Acknowledge` to
those that `Warns`, `ClearDiscarded` keeps every one). Matching is on the parsed values, never the text: the stamp's (ms, logical) against each
entry's version, and its hex digits, read as bytes, as a prefix (8 digits) or the whole (32) of the entry's origin; so
`001.2@…` and `1.2@…` name the same entry, and hex case doesn't matter. Texts (the stamp shown through `Validation.Printable`):
- not a stamp: `'--stamp S' is not a stamp: give it as 'tswap conflicts x' prints it (<ms>.<logical>@<8 hex digits>) or in full (@<32 hex digits>).`
- two 8-hex matches: `Two values of 'x' match the stamp S; give it in full, as 'tswap conflicts x --json' shows it.`
- none: `No discarded value of 'x' has the stamp S; see 'tswap conflicts x'.`

**`TswapCli/Commands/ConflictsCommand.cs`**, registered after `burned` (`CommandRegistry.cs:32`): `Name` `conflicts`,
`HelpUsage` `conflicts [name] [--json] | conflicts --ack <name> [--stamp S] [--by LABEL] | conflicts --clear <name> [--stamp S]`
(each alternative starts with the name, so the sudo-table tokeniser below sees the modes), `RequiresSudo`
false, `Description` `List values a merge set aside, without the values; --ack quietens one, sudo --clear drops it`.
- **Arguments** (GLM r9 M-13; parsed before anything is opened). Exactly these forms, the options of a form in any
  order after its mode: no arguments; `NAME`; `--json`; `NAME --json` / `--json NAME`; `--ack NAME` with at most one
  `--stamp S` and at most one `--by LABEL`; `--clear NAME` with at most one `--stamp S`. Everything else is a usage
  error, exit 1, nothing opened: an unknown option; a value missing after `--ack`, `--clear`, `--stamp` or `--by`; a
  NAME (or a `--stamp`/`--by` value) that starts with `--`, as `restore` refuses one; `--ack` and `--clear` together;
  `--json` with `--ack` or `--clear` (`--ack x --json`); a second NAME, or a NAME beside `--ack`/`--clear` other than
  their own (`conflicts y --ack x`); `--stamp` or `--by` without `--ack`/`--clear`; `--by` with `--clear`; an option
  given twice. The text, for every one of them (a usage line, so the literal `sudo` form, R16):
  `Usage: tswap conflicts [name] [--json] | tswap conflicts --ack <name> [--stamp S] [--by LABEL] | sudo tswap conflicts --clear <name> [--stamp S]`
  (`tswap` is `ctx.Prefix`; thrown as `UsageException` with the text after `Usage: `). The usage check comes before
  `--clear`'s `RequireSudo`, so a malformed `--clear` without sudo gets the usage text.
- Listing (no sudo, `ctx.OpenVault`, `LoadAll(FormatTwoRecords.Decode)`, decrypts no value): one block per secret with
  entries, ordinal, blank line between; R10's lines:
  ```
  sync-conflict-test
    current    2026-11-14T16:20:20Z  machine c7cad1d5
    discarded  2026-11-14T16:20:16Z  machine 5d918462 (this machine)  stamp 1794673216219.0@5d918462  (open)
  ```
  Status: `(open)`, `(open on this machine; acknowledged on machine c7cad1d5 at <time>)` (the newest acknowledgement,
  by stamp, GLM r9 M-6),
  `(acknowledged <time>, machine c7cad1d5, by owner)` (`, by …` only with a label; the newest acknowledgement; the echoed label goes through the same escaping as
  `FieldCommand`'s `Escaped(by)` (called at `FieldCommand.cs:410`; the method, `:424`, is `private`, so this brief
  makes it `internal` and `ConflictsCommand` calls `FieldCommand.Escaped(by)`; MiMo r12 M-B), so a control character or escape sequence in it is shown
  escaped, never raw; MiMo r10 M-3),
  `(open: its retirement may have been forgotten)`, then ` (may be from before 'x' was deleted or created again elsewhere)`
  for an earlier-life entry;
  before it, in order: ` [BURNED 2026-11-15T09:12:00Z: <reason>]` (`: <reason>` only with one; the reason through
  `BurnedCommand.OneLine`, `BurnedCommand.cs:115-123`, made `internal`, so every control character, U+2028 and U+2029
  become one space, as `burned` prints a reason for #396: `burn` takes the reason from argv unchecked and needs no sudo,
  `BurnCommand.cs:16`, so a raw one could forge or hide rows; GLM r11 I-1; `--json`'s `reason` stays the stored text,
  JSON-escaped), ` [not fingerprinted]`,
  ` (same value as the current value)` / `previous value` / ` (replaced knowingly by a later value)` for `"superseded"`. A tombstone: header `x (deleted)`, no `current` line. Then
  `N open conflict(s).` (`1 open conflict.`, `2 open conflicts.`; open = `Warns`), then the four hint lines of the
  design §1.9 naming the secret when exactly one secret's block is listed; with more than one, they say `NAME`
  literally, exactly:
  ```
    Use it once:  tswap run … '{{NAME:discarded}}'
    Put it back:  sudo tswap restore NAME --discarded
    Keep it, stop the warning:  tswap conflicts --ack NAME
    Drop it:      sudo tswap conflicts --clear NAME
  ```
  (`tswap` is `ctx.Prefix`; on Windows the two sudo lines take `ElevatedCommand.Line`'s unquoted form, R33). None: `No value conflicts.` / `No value conflicts for 'x'.`;
  a name with no record, or a tombstone without entries: `Secret 'x' not found` (exit 1, R18). A name is checked with
  `Validation.ValidateName` first, as `restore` does (`RestoreCommand.cs:22`; its text, exit 1); a named record that
  can't be read: `SecretsDb.UnreadableRecordText(name, file)`, exit 1 (GLM r7 M-12); a named record with a
  newer-format input (its file in `VaultMetadata.NewerLineageFiles`): on stderr
  `'x' carries value lineage written by a newer tswap, so this one can't list the values a merge set aside for it. Upgrade tswap.`,
  nothing on stdout, exit 1 (GLM r15 M-7; the R8 load warning precedes it). The named form decides in `VaultWriter`'s
  order (Task 3; GLM r17 M2): an unreadable record, then no record at all, then a newer-format input or own lineage
  (this text), and only then a tombstone without entries (`Secret 'x' not found`), so a tombstone whose lineage is a
  newer format gets this text, never `Secret 'x' not found`. Without a name, unreadable records get
  `LoadAll`'s own warnings, as in `names`, records with a newer-format input get the R8 warning and no block, and the
  listing covers the rest; a listed record whose own `ValueLineageCodec.Read(record.Extensions).NewerFormat` is true
  (its newer bytes won the whole-list rule) is treated the same way, no block and counted as left out, as a second
  guard beside `NewerLineageFiles` (GLM r16 I-2; the named form checks it too, with the newer-format text); when
  `VaultMetadata.Unreadable` or `NewerLineageFiles` is non-empty, or such a record was left out, the exit code is **1**
  (GLM r15 M-8, in R18's spirit: a listing that had to leave records out can't say there are no conflicts, as a name
  it can't find exits 1), and the none line becomes `No value conflicts in the records this tswap could read; see the warnings above.`
  `--json` exits the same way and prints the report of the rest. `--ack` and `--clear` check the name the same way
  (GLM r16 M-4): `Validation.ValidateName` first; an unreadable record `SecretsDb.UnreadableRecordText`, exit 1; no
  record, or a tombstone without entries, `Secret 'x' not found`, exit 1, nothing written (`VaultWriter`'s refusals,
  Task 3); a newer-format record R8's text, exit 1 (Task 3), decided before the tombstone's "without entries" (GLM r17
  M2). Their "none" lines (`No open value conflicts for 'x'.`,
  `No value conflicts for 'x'.`, exit 0) are only for a record that exists, live or a tombstone with entries, and holds
  no entry of that kind.
- `--json`: `ConflictsReport(int Open, List<ConflictJson> Conflicts)`, `ConflictJson(string Name, bool Deleted,
  ConflictVersionJson? Current, List<DiscardedJson> Discarded)`, `ConflictVersionJson(string Stamp, string Machine,
  bool ThisMachine, string Time)`, `DiscardedJson(string Stamp, string Machine, bool ThisMachine, string Time, bool EarlierLife,
  bool Burned, BurnJson? Burn, bool Open, bool Fingerprinted, string? SameAs, List<AckJson> Acknowledged)`,
  `BurnJson(string Time, string? Reason)`, `AckJson(string Time, string Machine, string? By)`; `Stamp` in full
  (`<ms>.<logical>@<32 hex>`); `Open` false for a silent entry, and the report's `Open` counts `Warns` only; nullable
  properties written as null (R9).
  Registered in `CliJsonContext`.
- `--ack NAME` (no sudo, owner decision 2): `--by` through `FieldWhoSource.ValidateBy` plus R5; `ctx.OpenVaultForWrite`,
  `Acknowledge`, `Commit`. Output `✓ Acknowledged 1 value of 'x' that a merge set aside. It is kept until 'sudo tswap conflicts --clear x' or 'sudo tswap restore x --discarded'.`
  (`2 values`); none named: `No open value conflicts for 'x'.`, exit 0, nothing written. For each entry returned in
  `Forgotten`, on stderr before the `✓` line (or alone, when nothing was acknowledged; nothing written then, exit 0):
  `Not acknowledged: the value of 'x' set aside at <time> (stamp <stamp>) may have had its retirement forgotten (more than 64 drops on this secret), so an acknowledgement can't quieten it. Drop it with 'sudo tswap conflicts --clear x --stamp <stamp>' or put it back with 'sudo tswap restore x --discarded --stamp <stamp>'.`
  (`<stamp>` as `conflicts` prints it, R16 on Windows); `No open value conflicts for 'x'.` is printed only when the
  command named no entry at all. With `--stamp`, an entry that is already acknowledged (here or elsewhere) or silent is
  acknowledged again: one more acknowledgement, this machine's, the 8 largest kept, written, and counted in the `✓` line
  (harmless: it only adds the newest acknowledgement; GLM r13 M-H). Without `--stamp` such entries are not named.
- `--clear NAME`: `ctx.RequireSudo("conflicts --clear")` first (`CommandContext.cs:454-466`), then `ClearDiscarded`.
  Output `✓ Dropped 1 value of 'x' that a merge set aside, for good: a copy on another machine that still holds the same value doesn't bring it back. Only an older file put back from before this clear (a sync restore) can, as any rolled-back change can, or a stale copy after 64 later drops on this secret, or a merge done by an older tswap; in those cases tswap warns about it again. A machine that still holds this value as its current value (it hasn't merged yet) loses it too, with no warning there: check 'tswap conflicts x --json' on each machine before clearing. If that machine rotates first, it keeps the value as its previous value until its next rotation after that.`
  (`2 values`); none: `No value conflicts for 'x'.`, exit 0, nothing written.
- Both work on a tombstone. Usage errors and refusals exit 1. No mode decrypts a value.

**`field adopt`** (design §1.7, round 8, Claude I-6): it deletes SECRET (`FieldCommand.cs:309`), so after the "fields of
its own" check (`:280-283`) and before it resolves the value (`:286`), it refuses a SECRET whose `writer.Record(secret)`
holds entries: `'<secret>' has <n> value(s) a merge set aside; see 'tswap conflicts <secret>', then clear or restore them before adopting it.`

**`restore --discarded`** (`RestoreCommand.cs`): `restore <name> [--discarded [--stamp S]]`; `HelpUsage` the same.
Accepted forms: `NAME`, `NAME --discarded`, `NAME --discarded --stamp S` (`--stamp S` before or after `--discarded`).
Every other form is a usage error, exit 1 (GLM r9 M-13): no name, a name starting with `--`, a second name, an unknown
option, `--stamp` without `--discarded` or without a value (or with one starting with `--`), `--discarded` or `--stamp`
twice. **The `UsageException` text stays exactly as it is today, `sudo {prefix} restore <name>`** (`RestoreCommand.cs:21`,
so `Usage: sudo tswap restore <name>`; GLM r9 I-2): the three `CommandArgumentErrorTests` rows (`:37-39`: `restore`,
`restore a b`, `restore --name`) stay green unchanged. Only `HelpUsage` shows the new grammar.
`VaultWriter.RestoreDiscarded(name, stamp, ctx.Time.GetUtcNow().UtcDateTime)`, `Commit`. Output
`✓ Secret 'x' restored to the value machine 5d918462 wrote at 2026-11-14T16:20:16Z, which a merge had set aside (a new version; the value it replaced is now the previous one).`
(on a tombstone: `… set aside (the secret is back).`), then today's burn and "external system" lines (`:36-38`); in
`--discarded`'s burn line the reason goes through `BurnedCommand.OneLine` (the entry's reason came from another
machine's `burn`, GLM r11 I-1). Plain `restore` unchanged (its raw reason is pre-existing, Out of scope).

**`delete`** (`DeleteCommand.cs:32-35`; the count from `writer.Record(name)` before staging): after `✓ Secret 'x' deleted`, when it had entries: `It also dropped 1 value set aside by a merge; it can no longer be restored.`
(`2 values set aside by a merge; they can no longer be restored.`). When the delete pushes any stamp out of
`Retired` (its retirements and the record's earlier ones pass 64, so `Forgotten` rises), instead (computed before
staging from the opened record, `writer.Record(name)`, since `Commit()` returns only `SecretInfo?`: the past-64 form
when the set of the lineage's `Retired` stamps together with the entries' stamps holds more than 64 stamps; GLM r9 M-7): `It also dropped 1 value set aside by a merge. This record keeps only its last 64 drops, so a stale copy still holding an older one can bring it back, shown as open; the others can no longer be restored.`
(`dropped 65 values`; the rest the same).

**`export`** (owner decision 3, I-6): the full load skips tombstones (`LoadSecrets`, `RecordVaultStore.cs:499-500`), so
the warning counts from metadata instead: **only when `ctx.Storage is RecordVaultStore`** (GLM r7 I-1 d: `export` is
`WorksOnClassicVault`, and `ctx.OpenVault` throws `This command needs a record vault.` on a classic vault,
`CommandContext.cs:358-359`), `ExportCommand` opens `new VaultView(store, key, TextWriter.Null)` (not `ctx.OpenVault`,
which passes `Console.Error`, `CommandContext.cs:358-359`: the full load, `ctx.LoadSecrets`, `ExportCommand.cs:47`, has
already printed every `CopyNote` and year-ahead warning (`RecordVaultStore.cs:1244`, `:1164`), and the metadata load
would print its own again (`:1772`, `:1808-1814`); GLM r11 Minor 9; `ConflictCreated` still fires, and `ForSecret`'s
`ConflictsWarned` keeps it to once per secret). **`TextWriter.Null`, never `null`** (GLM r13 I-1): `VaultView.LoadAll`
passes its writer to `LoadMetadata` (`VaultView.cs:51`), whose first line is `warnings ??= _warnings`
(`RecordVaultStore.cs:1677`), and the store's `_warnings` is stderr (the CLI opens the store with it, `CliHost.cs:84`;
`FleetMachine.cs:201` in tests; and `LoadSecrets` sets it again, `RecordVaultStore.cs:492-493`), so a null writer falls
back to the store's and prints every note twice. The view then reads
`LoadAll(FormatTwoRecords.SkipCountingEntries).Records`, tombstones included (entries force format 3, so a record whose main file holds
one is not skipped; no value decrypted), and names each record with entries, a deleted one as `x (deleted)`. A record whose lineage is a newer format is never
named (`Read` gives no entries for it); R8's load warning, printed on stderr by the full load, covers it (GLM t5r1
M10, documented in Task 6).
**The format 2 files** (MiMo r10 M-7; chosen: count them, fail closed): `LoadMetadata` skips a record whose
main file is format 2 (`RecordVaultStore.cs:1712-1718`) or whose copy is (`:1733-1738`), `notFingerprinted++` then
`continue`, so such a record would never reach `Records`. A new member,
`FormatTwoRecords.SkipCountingEntries` (`VaultMetadata.cs:53-60`; doc comment: "As `Skip`, and the format 3 files of
a skipped record have their metadata read to name it in `SkippedWithEntries`; `export` only"), passed only by
`export` (GLM r11 Minor 1: under plain `Skip` the branch runs for every Skip-mode load, `run`, `redact`, `tocomment`,
`check`, `field`, `FieldCommand.cs:113`, `RunCommand.cs:135` (`:139` at f2e3a5a), `FingerprintRedaction.cs:21`, `CheckCommand.cs:40`,
`ValueCommandFields.cs:139`, and they must not pay a metadata decrypt for it). In both skip branches, only in that
mode, read the lineage (`ValueLineageCodec.Read`, no value decrypted) of the main file (`ReadMainMetadata`) when it is
format 3, and of each copy that is format 3 and decodes (in the main-file branch, `:1712-1718`, the copies are not
read yet, since they are read at `:1720-1731`, after it, so in this mode that branch reads each copy itself, as that
loop does, with the same `WarnUnusableCopy` for one that can't be read; GLM r13);
a record where any has entries is added to a new `VaultMetadata.SkippedWithEntries` list (names, tombstones included),
which `LoadAll`'s result carries and `ExportCommand` merges into the warning's names. A copy or main that can't be read
adds nothing (the record stays not fingerprinted, as today). Otherwise the mode behaves as `Skip` (`NotFingerprinted`
counted the same, nothing listed in `Records` for such a record). `Skip`, `Decode` and every caller but `export` are
unchanged.
**A record only the metadata view can't read** (GLM r13, M-1's second point): the full load refuses the export when
any record is unreadable there (`db.ThrowIfAnyUnreadable("export")`, `ExportCommand.cs:48`), but a record in the view's
`VaultMetadata.Unreadable` (hashed file names) is in neither `Records` nor `SkippedWithEntries`, and the view's own
warning went to `TextWriter.Null`. Fail closed: `export` prints, after its warning (or alone), one stderr line per such
file: `Warning: record <file> couldn't be read without its values, so this export can't tell whether it holds a value a merge set aside.`
(R18). For format 3 inputs both paths refuse together (Task 2's parity test), so no CLI row can build one; the lines
are built by `internal static IReadOnlyList<string> ExportCommand.ConflictWarningLines(IReadOnlyList<string> names,
IReadOnlyList<string> unreadableFiles)`, tested directly.
`Secret` and `SecretInfo` gain no count (the design's §1.5 bullet asked for one on `ToSecret`, which can't see
tombstones).
A classic vault's export is unchanged (it has no entries: no `OpenVault`, no warning). `ExportCommand` after the file
is written, on stderr: `Warning: 1 secret has a value a merge set aside (x); this export doesn't include it, nor the record's lineage of dropped values, so after an import a value dropped earlier can come back from a stale copy. Restore or clear it first if it matters.`
(`2 secrets have values … (a, b (deleted)); this export doesn't include them, nor …`).

Regenerate the generated block of `docs/commands.md` in this commit (`TSWAP_REGENERATE_DOCS=1` on
`CommandReferenceIsCurrent`).

**`conflicts` is a fifth mixed-sudo command** (GLM r9 M-3), in this commit, because the sudo-table tests check rows,
`HelpUsage` and behaviour together:
- `docs/commands.md`, "Which commands need sudo": `Four commands mix the two:` becomes `Five commands mix the two:`, and
  after the `field` bullet one more:
  `` - `conflicts` is marked without `sudo`: listing values a merge set aside and `--ack` need none; only `--clear`, which drops such a value for good, needs it. ``
  The table gains two rows after `field adopt`:
  `` | `conflicts --ack` | no | Marks a kept value as seen on this machine; it shows and drops no value | `` and
  `` | `conflicts --clear` | sudo | Drops a value a merge set aside, for good: the only way back to it is an older file put back from before the clear | ``.
  The listing has no row: it is the command itself, not a mode, and the bullet covers it.
- `TswapTests/Docs/CommandReference.cs`, `Subcommands` (`:103-124`): in an alternative that starts with the name and
  has no non-option word after it once groups are removed, its first word after the name, an option, names the mode
  (`conflicts --ack <name> …` gives `--ack`). The alternatives of `slot`, `vault`, `field` and `broker` all have a
  non-option word, so their lists are unchanged (`Subcommands_TokenisesBothUsageShapes`' three assertions stay as they
  are); add a fourth assertion there: `["--ack", "--clear"]` for `conflicts`. `conflicts [name] [--json]` gives none
  (one word once its groups are removed).
- `TswapTests/Docs/CommandReferenceTests.cs`: `MixedCommands` (`:148`) gains `"conflicts"`. This is a test input list,
  not an assertion; the commit message says so. `SudoTableCoversSubcommands` then needs a row for `conflicts --ack` and
  `conflicts --clear`, which the table has. `SudoTableDrive.RunAllAsync` gains two drivers, on a record vault with one
  secret `s` and no entries, without sudo: `results["conflicts --ack"]` from `conflicts --ack s`, its job exit 0 and
  stdout `No open value conflicts for 's'.`; `results["conflicts --clear"]` from `conflicts --clear s`, which refuses
  with `The 'conflicts --clear' command requires sudo` (`ctx.RequireSudo("conflicts --clear")`), as
  `SudoTableMatchesBehaviour` checks.

Tests, `TswapTests/ConflictsCommandTests.cs` and `TswapTests/DiscardedTokenTests.cs` (the `RunEnvTests` `RecordingPty`
harness and value recorder; `FleetMachine.Time` fixed; T58's SHA1 URI at 1111111111.5 s):

| Steps | Outcome |
|---|---|
| the issue case, then `conflicts --json` on B | `open` 1; the entry's machine A's; full stamps |
| `run test '{{sync-conflict-test:discarded}}' = from-a` | exit 0; exactly one value section decrypted, the entry's |
| `{{sync-conflict-test:previous}}` | the original value |
| the child prints `from-a` | `[REDACTED: sync-conflict-test:discarded]` |
| `conflicts --ack sync-conflict-test --by owner`, sync | no warning on A or B; `conflicts` shows acknowledged, `by owner` |
| `conflicts --clear` without sudo | refused ("requires sudo"), the record file unchanged |
| `sudo restore sync-conflict-test --discarded` | current `from-a`, previous `from-b`, no entry; no warning on B after a sync |
| three machines, two entries: `{{x:discarded}}`; `restore --discarded` without `--stamp`; with each `--stamp` | the two refusals; `--stamp` picks one |
| `--stamp` with two entries sharing the 8-hex prefix at one HLC, for `restore --discarded`, `--ack`, `--clear`; a malformed stamp (including a valid stamp with a final `\n`, `+1.2@…`, `99999999999999999999.0@aaaaaaaa` and `1.99999999999@aaaaaaaa`); an unknown one | the ambiguity text for 8 hex, the full form picks one; the not-a-stamp and none texts |
| a discarded otpauth value: `{{t:discarded}}` | child `050471`; URI and seed in neither argv nor output |
| `{{t:discarded:totp}}` | T58's unknown-suffix text |
| the child prints the discarded seed in each spelling T58's `StoredForms` lists | each `[REDACTED: t:discarded]`; a hex key line unmasked |
| a discarded bare Base32 value, `{{t:discarded}}` | the stored text, as `{{t}}` gives for one |
| an unusable discarded otpauth value | `DiscardedRefusalText`, naming `restore t --discarded`, not `get` or `add` |
| a burned discarded otpauth value: `{{t:discarded}}`; `# tswap: t:discarded` through `sudo apply` | the burned warning ends with the `conflicts --clear` advice, not `ingest --rotate` or "rotate"; the same in `apply` |
| a burned discarded plain value, `{{x:discarded}}` | the `conflicts --clear` advice |
| R16: every new text that names `sudo tswap …`, built with `windows` true and false (`ConflictDisplay.Elevated`, `ElevatedCommand.Quoted`, `CommandValues`) | the Unix form, and on Windows `'tswap …' (from an elevated command prompt)` with no `sudo` |
| `{{x:discarded}}` through `SecretsDb.ResolveToken` | its refusal |
| A and B rotate from `v0`; B folds; A rotates again before its folder merges; B rotates; full sync | both of A's values entries on both machines; `conflicts` two entries |
| `{{x:discarded}}` on a tombstone with an entry; `restore --discarded` there | the tombstone text; the secret back |
| B clears `a`; A, never merged, holds `a` current; full sync (and the same after A burned `x`) | `a` gone everywhere, no warning |
| A, B, C: `a` set aside; C acknowledges; B clears; A unchanged; full sync, in each machine order | `a` gone, the same files everywhere |
| a clear on a first-value record, then a stale copy holding the entry; `restore --discarded` likewise | the entry doesn't come back |
| `restore --discarded`, `burn`, `restore` | the discarded value burned and kept as the previous value |
| `--clear` and `--ack` on a tombstone | both work |
| `--ack` twice; `--clear` twice | the second writes nothing, exit 0, the texts above |
| `--ack` of an entry at or below `Forgotten` (65 retirements, then a stale entry back), with and without `--stamp`; and beside an open entry | the "Not acknowledged" line, nothing written (file bytes unchanged), exit 0; beside an open entry, that one acknowledged and the line for the other |
| an entry without a set; one whose section can't be decrypted | ` [not fingerprinted]` in `conflicts`; the unreadable text from `{{x:discarded}}` and `restore --discarded`, nothing written; `--clear` works |
| `run` with `{{x:discarded}}` of a set-less entry, the child prints it | masked; the set stored at the next value write |
| a burned entry in `conflicts` and `--json`; `{{x:discarded}}` of it | ` [BURNED <time>: <reason>]`, `"burn"`; `run`'s burned warning naming `x:discarded` |
| a discarded burn pushed out of the record's burn list by 16 later burns | the entry keeps its burn; the warning still given |
| `export` with an open entry; that export imported | the warning names the secret; no entry decrypted (`ValueDecrypted`); imports without it |
| `delete` of a record with an entry | the delete line printed, and no per-secret conflict warning on stderr (R17) |
| `sudo get x` | the current value, unchanged |
| T58's `Rotate_DecryptsOnlyTheCurrentValue` scenario on a record with entries | still one value decrypted |
| `vault merge` and a full load of a record with entries | no entry decrypted |
| **absence sweep**: every new command and mode, every new warning and refusal, on inert markers | no marker value, seed or URI on stdout or stderr, whole or in any `Redaction.Variants` form (`Redaction.cs:22`) |
| `--by` of 65 characters; of 64 four-byte characters; `--by ""` | the fields text; R5's text; written, the acknowledgement without a label (`conflicts` shows no `, by …`; `--json`'s `by` null) (GLM r15 M-10) |
| an entry from before a delete and re-creation (earlier life): `{{x:discarded}}`; `sudo restore x --discarded`; `get x`; `conflicts` and `--json` | the earlier-life refusal; restored; the earlier-life warning; ` (may be from before 'x' was deleted or created again elsewhere)`, `"earlierLife": true` |
| two machines create `x` concurrently; the loser's value is an entry below the winner's `Since` | `{{x:discarded}}` refused as earlier-life (fail closed); the warning, the refusal and the `conflicts` status with the "may be … created again elsewhere" text; `sudo restore x --discarded` works |
| C-1's steps: a folder with no format 3 file (a 0.1 machine shares it); `x` = `c`, previous `p`; B (offline) burns `x`; A `sudo delete x`; A `ingest x` (new life `n`); B's file arrives as `<hash>.sync-conflict-…`; fold; `run … '{{x:discarded}}'` | the new life is format 3 with `Since` = `n`; `c` is an entry below `Since`, so earlier-life: `{{x:discarded}}` refused, nothing given to the child |
| B (current `b`, entry `a`) clears `a`; A (unmerged, holding `a` current) rotates `a`→`a2`; full sync | `a` is the previous value (`{{x:previous}}` gives it) until A's next rotation, and not an entry; `b` is an entry (§1.1: `b` > `B`, ∉ R ∪ S ∪ T, since A never saw it), so `conflicts` lists `b` on both machines (GLM r13 M-A) |
| `export` with a tombstone holding an entry and a live secret with one | the warning names `a, x (deleted)`; no value decrypted |
| `export` of a record whose main file holds an entry and which has a format 2 conflicted copy; and of a record whose main file is format 2 with a format 3 copy holding an entry | the warning names each; no value decrypted; each still counted not fingerprinted by `names` |
| `run` of another secret, `redact` and `check` (each `Skip`) on a vault holding the first arrangement above | no metadata of that record's main file decrypted (the `RecordDecrypted` seam): no new read under `Skip` (GLM r11 Minor 1) |
| `export` of a vault with a conflicted copy and a record with a year-ahead stamp | each `Note:` and the year-ahead warning exactly once on stderr (GLM r11 Minor 9, GLM r13 I-1) |
| `ExportCommand.ConflictWarningLines`: no names and no files; names `a`, `x (deleted)` and no files; no names and one file; both | none; the warning alone; the unreadable line alone, exactly; the warning, then the line |
| `sudo apply` of a file holding `# tswap: x:discarded`, `x` a tombstone with an entry | `Secret 'x' not found (line 1)`, nothing written, no value decrypted (GLM r13 M-F) |
| `conflicts --ack x --stamp S` of an entry already acknowledged on another machine; of a silent entry | each written with one more acknowledgement (this machine's); `✓ Acknowledged 1 value …` (GLM r13 M-H) |
| a burned entry whose reason (set with `burn x "<reason>"` on the machine whose value became the entry) holds a line feed, and one whose reason holds an escape sequence (`\u001b[2J`), and one holding U+202E (a bidi override); `conflicts`; `conflicts --json`; `sudo restore x --discarded --stamp S` of each; `burned` of a burned secret whose reason holds U+202E and an emoji | each status on one line, the line feed, the escape and U+202E shown as one space each (`[BURNED <time>: a b]`, `[BURNED <time>:  [2J]`), no raw LF, ESC or U+202E on stdout; `burned` likewise, the emoji kept (R25); `--json`'s `reason` the stored text; `restore --discarded`'s burn line likewise one line (GLM r11 I-1) |
| a record whose stored name holds a line feed and an escape sequence (`"db\n  discarded  …  (open)\u001b[2K"`, written with `Older032.Plant` as two conflicting copies, its record id derived as the store derives it, so `import` or a hand-built file is the shape), folded; `conflicts`, `conflicts --json`, `names` (its `Summary` line), `get` of another secret, `sudo export`, and `tocomment` on a file holding the entry's value | in every new text the name is printed with `?` for the line feed and the escape (R24): one `conflicts` block, its header and hint lines escaped, `1 open conflict.` printed once; `Summary`, `CopyNote`, the export warning and R22's warning escaped; no raw LF inside a name or ESC in any text this brief adds (stderr, and `conflicts`' stdout; `names`' own line prints the stored name raw, as today, Out of scope; GLM r14 Minor 4); `--json`'s `name` the stored text (MiMo r12 I-A) |
| `check` of a file holding `# tswap: x:discarded`: `x` live with no entry; with one entry; with one burned entry; with two entries; `x` a tombstone with an entry | `Missing`; `Ok`; `Burned`; `Ok`; `Missing` (GLM r14 Minor 1); no value decrypted |
| `{{x:discarded}}` through `SecretsDb.ResolveToken` with `where` given, and for a name the vault doesn't hold | the refusal text exactly, with no `where` suffix, in both |
| `export` on a classic vault | `ClassicVaultRefusalTests.ClassicVault_EveryOtherCommandRefuses` (`:71`, its export step) and `.ClassicVault_MigrateAndExportStillWork` (`:140`) stay green unchanged; no `OpenVault`, no conflict warning |
| the same with one earlier-life and one current-life entry, `{{x:discarded}}` | the "2 values" text |
| a record re-created by v0.3.0 (no `Fields` extension) holding an entry from before the delete | treated as current-life (documented) |
| `sudo field adopt n f --from s` where `s` holds an entry | refused with the adopt text, nothing written, `s` still there |
| `conflicts` of an entry acknowledged with a hostile `--by` label (an escape sequence, a tab) | the label shown escaped as `FieldCommand` shows it; no raw control character on stdout |
| `conflicts` text of a secret with one open and one acknowledged entry | each status at the end of its line after two spaces, each whole line asserted exactly; the header the name only |
| `conflicts` of a secret with only silent entries; `--json` | listed with their reasons; `0 open conflicts.`; `"open": 0`, each entry `"open": false` |
| `conflicts` usage errors: `--ack x --json`, `--clear x --json`, `--ack x --clear x`, `y --ack x`, `x y`, `--ack`, `--ack --by me`, `--stamp S`, `x --stamp S`, `--clear x --by me`, `--ack x --stamp S --stamp S`, `--bogus`, `--clear --x`; each without sudo | exit 1, stderr exactly the `conflicts` usage line, no vault opened, no record file changed (the `--clear` ones get the usage text, not the sudo refusal) |
| `conflicts --ack x --by me --stamp S` (options in the other order); `conflicts --json x` | accepted, as their usual order |
| `restore x --stamp S` (no `--discarded`), `restore x --discarded --discarded`, `restore x --discarded --stamp`, `restore x --bogus` | exit 1, `Usage: sudo tswap restore <name>` exactly; nothing written |
| `restore x --stamp S --discarded` | accepted, as `--discarded --stamp S` |
| two acknowledgements of one entry, the newer from machine `c7cad1d5`, neither from this machine (the entry's origin this machine) | the status names the newer acknowledgement's machine and time |
| a record whose copy carries a newer-format `0x0103` (with the smaller write stamp) beside a format 1 main file holding an entry: `conflicts x`; `conflicts`; `conflicts --json`; `run … '{{x:discarded}}'`; `check` of `# tswap: x:discarded` | the R8 warning once each; `conflicts x` the newer-format text exactly, nothing on stdout, exit 1; `conflicts` and `--json` without a block for `x`, exit 1, the none line `No value conflicts in the records this tswap could read; see the warnings above.` when nothing else is listed; `{{x:discarded}}` the newer-format refusal exactly, nothing given to the child; `check` `Missing` (GLM r15 M-7, M-8, MiMo r15 M1) |
| `conflicts` (and `--json`) on a vault with one unreadable record and one secret with an open entry | the entry listed as usual, `LoadAll`'s warning for the unreadable one, exit 1 (GLM r15 M-8) |
| a record `x` whose main file is format 2 and whose conflicted copy is format 3 carrying a newer-format `0x0103` (format byte 2), (i) the copy with the smaller write stamp, so the format 2 file's empty list wins the whole-list rule and the merged record holds no `0x0103`, and (ii) the copy with the larger, so the merged record holds the newer bytes; no other record: `conflicts`; `conflicts --json`; `conflicts x` | in both: the R8 warning once each; `conflicts` and `--json` no block for `x`, the none line `No value conflicts in the records this tswap could read; see the warnings above.`, exit 1; `conflicts x` the newer-format text exactly, nothing on stdout, exit 1 (GLM r16 I-2) |
| `conflicts --ack y` and `sudo conflicts --clear y` where no record `y` exists; the same for `z`, a tombstone without entries | `Secret 'y' not found` (and `'z'`), exit 1, nothing written, no "none" line (GLM r16 M-4) |
| R27's shared-folder vault (Task 3's row): `conflicts`, `conflicts x`; then the copy moved out of the records folder and `conflicts x` (GLM r17 M3, moved here from Task 3) | R27's load line exactly, once per command, no `UnreadableText` line; `conflicts x` then `UnreadableRecordText`, exit 1; `conflicts` exit 1 (it left `x` out); every file byte-identical; with the copy moved out, `conflicts x` lists `S` |
| a tombstone `z` whose file carries a newer-format `0x0103` (format byte 2): `conflicts z`, `conflicts --ack z`, `sudo conflicts --clear z`, `sudo restore z --discarded` | `conflicts z` the newer-format text exactly, nothing on stdout; the other three R8's text; each exit 1, nothing written, never `Secret 'z' not found` (GLM r17 M2) |

Break-it-once: strip `:discarded` before the inner lookup (the `= from-a` row gets `from-b`); let `{{x:discarded}}`
bypass `CommandValues` (the TOTP row gets the URI); drop `RequireSudo` from `--clear` (its refusal row fails); drop the
`Since` comparison (the earlier-life row gives the value); count the export warning from `ToSecret` (the tombstone
export row misses `x (deleted)`); call `ctx.OpenVault` without the `RecordVaultStore` check (the classic export row
fails with "This command needs a record vault."); drop the adopt check (the adopt row deletes `s` and its
entry); print the burn reason raw in `conflicts` (the hostile-reason row finds a raw LF); print the stored name raw in the `conflicts` header (the hostile-name row finds a raw LF); keep `OneLine`'s Cc-only test (the U+202E row fails); read the skipped records'
metadata under plain `Skip` (the `run` row's seam fires); open `export`'s view with `null` instead of `TextWriter.Null`
(the notes row prints each `Note:` twice, GLM r13 I-1); leave the copies unread in the main-file branch (the
main-format-2 export row doesn't name the record); drop `check`'s `HasDiscardedValue` test (the no-entry `check` row
gives `Ok`); pass the stripped name to `IsBurnedToken` for a `:discarded` marker (the one-burned-entry `check` row gives
`Ok`, MiMo r15 M2); let `conflicts` exit 0 when the load left records out (the unreadable-record row exits 0); drop the
newer-format check in `VaultView.ResolveToken` (the newer-format row's token gets "has no value a merge set aside");
leave `DecodeFormatTwo` out of `NewerLineageFiles` (the format 2 row's case (i): `conflicts` prints `No value
conflicts.` and exits 0); give `--ack` on a missing record the "none" line (the `conflicts --ack y` row exits 0); decide
`conflicts z`'s "without entries" before its newer-format check (the newer-format tombstone row prints `Secret 'z' not
found`).

## Task 6: docs (last)

- **`docs/commands.md`** (prose; the block was regenerated, and the sudo section's bullet and rows added, in Task 5): a section "Values a merge set aside": when a
  value is kept (§1.1, with the three documented misses: the D2 and `exactFrom` misses, and past 64 rotations or
  retirements), the warning, `[CONFLICT]`, `conflicts` and its modes, `restore --discarded`, `{{name:discarded}}` and
  `# tswap: name:discarded` (one entry; TOTP gives its code; no `:discarded:totp`; `check` reports `Missing` when the
  secret holds no entry, but doesn't test which one a token would use, so several or earlier-life entries pass it), the `--stamp` forms (and that an entry whose stamp prints with a minus sign, which only a damaged or planted record
  has, can't be named with `--stamp`), the masking label, the cap (64 entries, or 256 KiB of entries per record, which
  holds one value of the longest length tswap ingests, 65,536 characters; and that `--clear` and `restore --discarded`
  are exempt from both caps, since each only shrinks the list, so a record a fold grew past a cap can stay past it
  after them until enough values are dropped, and meanwhile a `burn` of it is refused by the 256 KiB cap (`burn` is
  exempt from the count only) and value, field and `--ack` writes by either cap, while `--clear`, `restore
  --discarded` and `delete` still write; MiMo r16 M-5), and burning a discarded value (`sudo tswap restore x
  --discarded`, `tswap burn x "<reason>"`, `sudo tswap restore x`); the `--clear` text's sentence; silent entries
  (the three reasons, listed but not counted); earlier-life entries (only `restore --discarded` brings one back; the
  test can't tell a delete from two machines creating the name at once, so both are refused; a record with no
  `Fields` extension, re-created by v0.3.0 or written in a format 2 folder by a build before this one, can't tell them
  apart); `field adopt` refusing a secret that
  holds entries; the newer-format refusal, and that on a record whose value lineage a newer tswap wrote this one can't
  list, use or mask its set-aside values: `conflicts` says so and exits 1, `{{x:discarded}}` refuses, `check` reports
  `Missing`, and `redact` and `run` don't mask them (GLM r15 M-7); that `conflicts` exits 1 whenever it had to leave a
  record out (unreadable, or newer-format), so a script can rely on exit 0 meaning every record was listed (GLM r15
  M-8); that a machine still holding a cleared value as its current value loses it
  too, with no warning there, so check `tswap conflicts --json` on each machine before clearing, and that if it rotates
  first it keeps the value as its previous value until its next rotation after that; that a discarded bare
  Base32 seed is handed out as its text (store TOTP seeds as otpauth URIs); that on a record with no `Fields`
  extension (above) `{{x:discarded}}` can hand out a value from the deleted life without sudo; that a v0.3.2 `export`
  leaves entries out with no warning (it has no such code); that `tocomment` leaves a discarded value in a file as it
  is and warns about it (R22), so move it out by hand; and that `tocomment`'s exit code is 0 in that case, so the stderr warning (not the exit code) is the signal, and a script must not treat success as "the file holds nothing from the vault"; and that an entry without a set makes its record "not fingerprinted", so `field set` with a value, a value write with fields and `field adopt` refuse vault-wide until `sudo tswap vault reindex` fills the set (or, for a section that won't open, until `sudo tswap conflicts --clear x` drops it; GLM r11 Minor 2).
  The places in `commands.md` that list the token forms gain `:discarded` (GLM r11 Minor 11): the `--env` sentence
  (`docs/commands.md:608`, "exactly one `{{name}}`, `{{name:previous}}`, `{{name:totp}}` or `{{name:discarded}}` token")
  and the "Tokens and markers" table (`:640-645`), one row: `` | `{{name:discarded}}`, `# tswap: name:discarded` | its current code | the stored text | the value | `` (the one value a merge set aside, treated as `{{name}}` treats a value), with the sentence after it (`:648`) also naming `{{name:discarded:totp}}` as not a token.
- **`docs/multi-machine.md`**: "The merge rules" (`:456`) gains a bullet that a merge keeps a concurrent value it
  discards (a pointer to commands.md) and a "Mixed versions" paragraph like the fields one (`:482-489`): a 0.3.x merge
  can still drop a value and a discarded version's burn; a merge here can miss a value on a record whose lineage an
  older build wrote; a value rotated away on 0.3.x can be reported once (both residuals named); a tombstone without an
  exact lineage reports any copy that still holds the deleted value, a `vault merge` of a backup from before the delete
  included; a folder writes format 2 only while it holds no format 3 file at all: the first record this build forces to
  format 3 (a kept conflict, a retirement, a new life, a field) makes it write format 3 for every record from then on
  (`WritesV3`, `ProbeFormatThree`), and a 0.1 machine can't read any record written after that, so **every machine must
  be upgraded** (I-10, design §1.6 at e874448); that two folders that each converted the same format 2 value can keep
  different ciphertexts of one set-aside value after `vault merge` each way (design §1.4a claim 4's exception), and
  one more merge each way converges on the ordinally smaller section (GLM r7 I-1 a); folders made by `init` (format 3)
  don't have this. One more sentence for the mixed-versions paragraph (round 9, MiMo r8 M-2): `:discarded` markers and tokens need this release; an older `check` reads the marker as the plain name, and older `apply`/`run` refuse it.
  And for R2's false conflict (GLM r9 M-8, GLM r15 I-1, R27), its two forms: a format 2 file (written by tswap 0.3.2
  or older, or in a folder that holds no format 3 file) holding, as its value, a version this folder keeps as a
  value a merge set aside can't be compared with it (also when another copy holds that version as its value too, GLM
  r16 M-1). Through `vault merge` (a backup, or hand sync by scp, rsync or a
  USB stick) that record is skipped with a warning that says so; the record keeps this folder's state, nothing is
  lost, the other records are merged, and every later merge skips it again until the format 2 side no longer holds
  that version (two rotations there) or, after every machine using either folder is upgraded, both folders run
  `sudo tswap vault reindex` with this release (both: one side's reindex isn't enough when the other side's set-aside
  value has no fingerprint set; and after it a folder writes only format 3; GLM r16 M-5, MiMo r16 M-1). As a
  sync-conflict copy in a shared folder it makes the record unreadable: every command that needs that secret stops,
  and `export` and `vault reindex` refuse, until every machine sharing the folder is upgraded and that copy is moved
  out of the records folder (kept until it is known to hold nothing needed; to read a value only that file holds,
  swap it back in for the record's other file for a while and change nothing until swapping back, since tswap reads
  a record whose only file is a conflicted copy; MiMo r16 M-1). In both cases nothing is damaged, and the
  texts say so (the general "can't be read" refusal after them still lists damage among its possible causes). Mixed
  versions keep this until legacy support is worth more (owner, 2026-11-30). It also carries the `--clear` output's last two sentences (a machine still
  holding the value as its current value loses it with no warning, or, if it rotates first, keeps it as its previous
  value until its next rotation after that). Then, **numbered**:
  "Upgrading a shared folder: 1. Upgrade every machine that shares the folder (required: once the folder holds a format 3
  file, 0.1 machines can't read records written after it). 2. Then run `tswap conflicts` and deal
  with what it lists. Until a machine running this release writes a record, an older tswap's fold of its conflicted
  copies can drop a set-aside value with no warning anywhere." And the caps' arithmetic: `S` and `T` keep 64 stamps
  over a record's whole life, so a secret rotated daily passes 64 rotations after about two months, after which a copy
  more than 64 rotations stale may be kept or dropped depending on merge order. The provider row (`:592-596`) gains
  (GLM r13 M-G): the first value write of each record by this release adds its value lineage to the encrypted metadata
  (about 88 bytes, plus 28 per superseded stamp, up to 64), which can move the metadata section up one 256-byte bucket
  (`KeyringFormat.PaddingBucketSize`) with no conflict at all; after that, a metadata-only write that grew by a bucket
  or more can mean a conflict was kept (a kept value's sealed section is inside the metadata).
- **`docs/security-model.md`**: the "A reading command decrypting values it doesn't use" row (`:179`) lists `run`'s
  tokens as `{{name}}` / `{{name:previous}}` / `{{name:totp}}` / `{{name:discarded}}` (GLM r11 Minor 11). "What each command decrypts" (`:209`, also at f2e3a5a): `export`, `vault merge`, `migrate`: no entry (`export` decrypts the metadata, not the values, of the format 3 files of records that have a format 2 file, to name them in its warning);
  `run` with `{{x:discarded}}`: that entry only; `restore --discarded`: that entry only; `vault reindex`: entries without
  a current set; value writes: that record's entries without a set; `conflicts` (every mode), `burn`, field writes:
  none, except format 2 records, which `conflicts` decodes whole as `names` does (`LoadAll(FormatTwoRecords.Decode)`).
  One paragraph: an entry is sealed under its own version's key and never decrypted by a merge; `names` decrypts it
  with the metadata, not its value, so its metadata decrypt cost scales with the discarded values' sizes (up to the
  256 KiB cap per record).
- **`TswapCore/Prompt.cs`** (ASCII, `Prompt_IsAsciiOnly`): in "Commands you SHOULD use", after `burned`:
  `` `%CMD% conflicts [name]` - Lists values a merge set aside (no values shown). On a merge warning, tell the user what it says and that `%CMD% conflicts` has the details; never acknowledge, clear or restore one unless the user asks. ``
  The `names` bullet: `[CONFLICT]` marks them.
  In the `run` bullet, after its TOTP lines (ending `` seed is for the user only (`sudo %CMD% get <name>`) ``, `:39`
  at f2e3a5a), one more continuation line (R21):
  `` A value a merge set aside (listed by `%CMD% conflicts`) is used once with `{{name:discarded}}` (or `# tswap: name:discarded` in a file); use it only when the user asks for it, and leave putting it back to the user (`sudo %CMD% restore <name> --discarded`). ``
  Test: a `PromptTests` row asserts that line (prefix `tswap`), next to `Prompt_IsAsciiOnly`. No test pins the prompt's
  hash (`PromptTests` checks `GetHash` is deterministic, prefix-dependent and lowercase hex only), so nothing else
  changes; `tswap prompt-hash` prints a new hash with this release, as for any prompt change, and a line for the release notes
  lines say installed prompts should be refreshed (`tswap prompt`).
- **AGENTS.md**: `conflicts [name] [--json]` and `conflicts --ack <name>` in the No-sudo list (`AGENTS.md:115`);
  `conflicts --clear <name>` and `restore <name> --discarded` in Requires sudo (`:123`); one sentence in "Token
  Substitution" for `{{name:discarded}}`; and `conflicts` in rule 3's list of commands an agent may use (`:349`, after
  `burned`, as `conflicts` (listing and `--ack`; `--clear` needs sudo); GLM r9 M-10); and, where `burned` is listed as
  a command (GLM r14 Minor 11), `conflicts` beside it: the `--json` sentence (`:165`, "`names`, `burned`, `conflicts`
  and `check` accept `--json`") and the `Commands/` class list (`:308`, after `burned`).
- **`docs/agent-integration.md`** (GLM r9 M-10): `conflicts` in the example allow-list (`:101`,
  `ALLOWED_COMMANDS="…|burn|burned|conflicts|check|…"`); a row after `burned` in the command table (`:27`, GLM r14
  Minor 11): `` | `conflicts [name]` / `conflicts --ack <name>` | List values a merge set aside; acknowledge one | Reveals names, stamps and machine ids, no value | ``;
  and in the restricted table (`:80-90`) one row after the one naming `restore <name>` (`:84`):
  `` | `conflicts --clear <name>`, `restore <name> --discarded` | Drop a value a merge set aside; put one back | A dropped value can't be restored; a restored one replaces the value services use | ``; `conflicts --clear` is still refused without sudo by tswap's own
  check, as the sentence above it (`:96-97`) says for the operator's commands.
- **Also, from Tasks 3-5** (the task reports' "For Task 6" lists): in `docs/commands.md`, that a silent entry is listed
  with its reason and no status; that `{{x:discarded}}` also prints `x`'s per-secret warning; that the fields check
  counts entries as stored values (`field set` refuses one without naming it, `field adopt` names the holder
  `x:discarded`); that the existing warning "kept as it is without fingerprints" (`WithMissingSets`, and the pre-pass
  for entries) can print before a cap or R8 refusal, which then writes nothing (MiMo t3r1 M-4: its text is pinned by
  `VaultWriterTests` from before this brief, so the docs say it rather than the text changing); that `export` never
  names a record whose lineage is a newer format (GLM t5r1 M10); `tocomment`'s R29-R31 behaviour (literal blocks read
  as YAML reads them, the R30 warnings and #470, the safety net's text, that it covers folded `>`, replaces the
  R30 warning of a block that holds the value, keeps short values where delimited, and costs about 7%). In
  `docs/security-model.md` "What `run` masks" and `docs/broker-threat-model.md` "Redaction is best-effort" (with a
  clause in `docs/BROKER.md` "Output"): `run` and `redact` mask entries, the broker masks only the served secret (R32).
- **Release notes** are the controller's. Lines for the controller: a merge now keeps a concurrent value it would have
  dropped, warns, and `tswap conflicts` lists it; `{{name:discarded}}`; 0.3.x machines still drop such values in their
  own merges; export leaves them out; **upgrade every machine, then run `tswap conflicts`** (the two numbered steps);
  and the behaviour change of `RecordMergeV3Tests.cs:211` (Task 2, GLM r9 M-12): a record whose winner is a
  lineage-less tombstone over two copies of one stamp holding different values, or one value sealed twice with no
  fingerprint set to prove it (GLM r15 M-12), which 0.3.2 reads as deleted, is now unreadable until the stale copy is
  removed; and R2's false conflict with its two forms and their way out (R27): a format 2 file (from tswap 0.3.2 or
  older, or from a folder that holds no format 3 file) holding a value this release keeps as set aside makes `vault
  merge` skip that record until every machine using either folder is upgraded and both folders run
  `sudo tswap vault reindex`, and, as a sync-conflict copy, makes the
  record unreadable until every machine is upgraded and that copy is moved out of the records folder; the texts say
  this is not damage; and `conflicts` exits 1 when it had to leave out an unreadable or newer-format record (R18); and `tocomment` on a file holding only a set-aside value used to say
  `No secrets found. File unchanged.` and now warns, then says `File unchanged.`, still exit 0, so a script must not
  read success as "the file holds nothing from the vault" (R22; MiMo r10 M-6); and `burned` now shows a reason's
  bidi, format, private-use and unassigned characters as spaces, as it already did control characters (R25); and a new
  life (a value written over a deleted secret) is written in format 3 on every write path, `SaveSecrets` included
  (C-1, R34), so the folder then writes format 3; and `tocomment` reads a literal block as YAML does (R29), warns about
  a block it doesn't read (R30, #470) and reports a multi-line value it finds but couldn't convert (R31), so it can now
  warn on files it used to pass silently; and the prompt changed (`conflicts`, `[CONFLICT]`, R21), so installed copies
  should be refreshed with `tswap prompt` (`tswap prompt-hash` prints a new hash). The implementer's report repeats these lines.
- **The release check** (design "Briefs") is the controller's, not the implementer's (GLM r9 M-11: the sandbox has no
  network and no reads outside the clone, so it can't fetch the v0.3.2 binary): the controller runs the v0.3.2 binary,
  outside the sandbox, on a copy of a vault this build wrote (`names`, `run`, a rotate, a merge of a conflict copy) and
  records the result in the PR. The design's check also has `seen-records.json` and `seen-keyring` in the config
  folder; those are T61's files, so T60's check runs without them and T61's adds them. The implementer does nothing
  for it beyond leaving the branch buildable.

## Out of scope

Part 2 (#197: floors, rollback warnings and refusals, `accept-rollback`, `restore-slots`, R4's gone-entry check, and
the cap text's "accept it first"); changing who wins a merge; a history of values beyond one previous; version
vectors; a combined `:discarded:totp` suffix; the broker serving discarded values; masking discarded values on 0.3.x;
a `burn` of a discarded version in place (the restore, burn, restore sequence covers it).

Pre-existing, out of scope (the controller files issues):
- `vault merge` saves the keyring (`beforeWrite`, `RecordVaultStore.cs:1943`) before `WriteAll`'s newer-marker refusal
  (`:1994-1995`), so that refusal can leave the keyring changed (GLM r11 Minor 12). T60 moves no code there; its own
  cap and R8 checks run before `beforeWrite` (Task 3), and the docs scope "nothing written, keyring included" to them.
- Plain `restore`'s burn line (`RestoreCommand.cs:37`) and `burn`'s "already burned" refusal (`BurnCommand.cs:33-34`)
  print a stored burn reason raw, the #396 shape `burned` fixed. T60 routes only its new texts through `OneLine`
  (GLM r11 I-1).
- `check` accepts `# tswap: x:discarded:totp` as `x:discarded` and `# tswap: x:previous:totp` as `x:previous`
  (`Check.MarkerRegex`, `Check.cs:8`, has no anchor after its suffix), where `apply` refuses both (GLM r16 M-7; kept
  by the controller, a follow-up).
- Secret names (MiMo r12 I-A, R24): `import` doesn't call `Validation.ValidateName` on exported names
  (`ImportCommand.cs:95-128`); `ValidNameRegex` (`Validation.cs:70`) ends in `$`, so `ValidateName` accepts a name
  with a final line feed on every command (`\z` would refuse it); and the texts that exist today (`names`, `burned`,
  `list`, the `Secret 'x' …` lines) print a stored name raw. T60 escapes only the names in its new texts.
