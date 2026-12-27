# The decision table

How the `SecretLocator` library judges a value scalar (`SecretLocator/DecisionTable.cs`): the cell table gives a judgement
from what matched and which exclusion holds, then the first matching row of the override table decides, from the facts
below. Its host's passes outside the table, tswap's, are in
[its design](design/2026-12-171-bootstrap-design.md), under "Detection". The sources name the briefs that decided each
row. `SecretLocator.Tests/DesignDocTableTests.cs` compares these tables with the code.

**Cell table** (36 rows, in the code's order):

| id | row | hit | cell | source |
|----|-----|-----|------|--------|
| cell.value-exclusion.k | ValueExclusion | K | Silent | T72b D6 |
| cell.value-exclusion.v | ValueExclusion | V | ExcludedShape | T72b D6 |
| cell.value-exclusion.kubernetes | ValueExclusion | Kubernetes | Silent | T72b D6 |
| cell.value-exclusion.capability-url | ValueExclusion | CapabilityUrl | Converted | T72b D6 |
| cell.value-exclusion.capability-word | ValueExclusion | CapabilityWord | Converted | T72b D6 |
| cell.value-exclusion.fallback | ValueExclusion | Fallback | Silent | T72b D6 |
| cell.value-exclusion.entropy | ValueExclusion | Entropy | Silent | T72b D6 |
| cell.value-exclusion.f | ValueExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.value-exclusion.chosen | ValueExclusion | Chosen | Converted | B5d decision 4 |
| cell.operator-exclusion.k | OperatorExclusion | K | Silent | T72b D6 |
| cell.operator-exclusion.v | OperatorExclusion | V | ExcludedShape | T72b D6 |
| cell.operator-exclusion.kubernetes | OperatorExclusion | Kubernetes | ExcludedShape | T72b D6 |
| cell.operator-exclusion.capability-url | OperatorExclusion | CapabilityUrl | Suspicious | T72b D6 |
| cell.operator-exclusion.capability-word | OperatorExclusion | CapabilityWord | Silent | T72b D6 |
| cell.operator-exclusion.fallback | OperatorExclusion | Fallback | Silent | T72b D6 |
| cell.operator-exclusion.entropy | OperatorExclusion | Entropy | Suspicious | T72b D6 |
| cell.operator-exclusion.f | OperatorExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.operator-exclusion.chosen | OperatorExclusion | Chosen | Converted | B5d decision 4 |
| cell.built-in-exclusion.k | BuiltInExclusion | K | Silent | T72b D6 |
| cell.built-in-exclusion.v | BuiltInExclusion | V | ExcludedShape | T72b D6 |
| cell.built-in-exclusion.kubernetes | BuiltInExclusion | Kubernetes | ExcludedShape | T72b D6 |
| cell.built-in-exclusion.capability-url | BuiltInExclusion | CapabilityUrl | Converted | T72b D6 |
| cell.built-in-exclusion.capability-word | BuiltInExclusion | CapabilityWord | Converted | T72b D6 |
| cell.built-in-exclusion.fallback | BuiltInExclusion | Fallback | Suspicious | T72b D6 |
| cell.built-in-exclusion.entropy | BuiltInExclusion | Entropy | Suspicious | T72b D6 |
| cell.built-in-exclusion.f | BuiltInExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.built-in-exclusion.chosen | BuiltInExclusion | Chosen | Converted | B5d decision 4 |
| cell.none.k | None | K | Converted | T72b D6 |
| cell.none.v | None | V | Converted | T72b D6 |
| cell.none.kubernetes | None | Kubernetes | Converted | T72b D6 |
| cell.none.capability-url | None | CapabilityUrl | Converted | T72b D6 |
| cell.none.capability-word | None | CapabilityWord | Converted | T72b D6 |
| cell.none.fallback | None | Fallback | Suspicious | T72b D6 |
| cell.none.entropy | None | Entropy | Suspicious | T72b D6 |
| cell.none.f | None | F | Converted | B3a D4 (F takes V's column) |
| cell.none.chosen | None | Chosen | Converted | B5d decision 4 |

Any other (row, hits) input, such as no hit, is silent (`Detection.CellOf`).

**Override table** (in precedence order; facts read: the scalar facts, then the run facts):

| id | facts read | output | source |
|----|------------|--------|--------|
| override.nothing | hits-none | Judgement.Nothing | T72b D6 (no hit: no item; no exclusion row is computed) |
| override.env-name | env-name-known | the cell's judgement with { Action = LeftInPlace, Reason = position, CapabilityUrlCause = false } | B5c D3 (GLM r2 I1: a converted split entry whose name holds a known value) |
| override.chosen | chosen | the cell's judgement with { CapabilityUrlCause = false } | B5d decision 4 |
| override.chosen-suggestion | hits-exactly-k, row-is-none, setting-outcome, is-setting, chosen-suggestion | the cell's judgement | B5d decision 4 |
| override.revived | hits-exactly-k, row-is-none, setting-outcome, is-setting, revived | the cell's judgement | B5b item 1 (the fail-closed demotion) |
| override.setting | hits-exactly-k, row-is-none, setting-outcome, is-setting | Judgement(None, None, Silent, Setting) { StoredOutcome = the cell's judgement } | B5b item 1 |
| override.reference | hits-exactly-k, secret-reference, key-in-a-secret-name | Judgement.Nothing with { Silencer = reference } | B5b item 2; B5f item C.2; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: it comes before the silencers, so token_key: bearer is recorded as reference |
| override.silence.placeholder | hits-exactly-k, placeholder | Judgement.Nothing with { Silencer = placeholder } | B5b item 5; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.configuration-word | hits-exactly-k, configuration-word | Judgement.Nothing with { Silencer = configuration-word } | B5b item 5; decided B6c: under a PIN word a configuration word that is also a setting shape is silenced here; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.count | hits-exactly-k, count | Judgement.Nothing with { Silencer = count } | B5b item 5; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.template | hits-exactly-k, whole-template-action | Judgement.Nothing with { Silencer = template } | B5f item E; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.duration | hits-exactly-k, duration | Judgement.Nothing with { Silencer = duration } | B5f item D.1; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.quoted-boolean | hits-exactly-k, quoted-boolean | Judgement.Nothing with { Silencer = quoted-boolean } | B5f item D.3; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.keep | hits-none, hits-exactly-k, row-is-none, setting-outcome, is-setting, secret-reference, key-in-a-secret-name, placeholder, configuration-word, count, whole-template-action, duration, quoted-boolean | the cell's judgement | T72b D6 (no override applies: the cell's judgement stands) |
| override.fall-through | (none) | none: throws | B6b-2 (unreachable: DecisionTableTests decides every combination of facts by an earlier row) |

**Facts** (the scalar facts, computed once per scalar before the override lookup, then the run facts, which the run's
passes establish; a fact about the value is false when the value is null):

| name | meaning |
|------|---------|
| hits-none | the scalar has no hit (no exclusion row is computed then, and no other fact) |
| hits-exactly-k | the hits are exactly K (the K-only condition every silencer shares) |
| row-is-none | the exclusion row is none |
| setting-outcome | the cell's outcome is one a setting replaces (converted, or left in place for flow, position, block or ambiguous-number) |
| is-setting | `SettingValues.IsSetting` on the value, its path and its last key's words |
| secret-reference | `Exclusions.IsSecretReference` |
| key-in-a-secret-name | `Exclusions.IsKeyInASecretName` |
| placeholder | `Exclusions.IsPlaceholder` |
| configuration-word | `Exclusions.IsConfigurationWord` |
| count | `Exclusions.IsCount` |
| whole-template-action | `Exclusions.IsWholeAction` |
| duration | `Exclusions.IsDuration` |
| quoted-boolean | `Exclusions.IsQuotedBoolean` |
| chosen | `--convert` chose the value (B5d decision 4): a chosen hit |
| chosen-suggestion | `--convert` chose a suggestion (a setting): its hits stay exactly K, with no chosen hit |
| revived | the settings' demotion found a known value in the setting (`SettingShapes.RevivingValue`, B5b item 1) |
| env-name-known | the env-name check's condition (`ExtractScan.CheckEnvNames`, B5c D3): a converted split env value whose name holds a known value |

**A quirk outside the table.** `EmbeddedConfig.ValueCounts` (`EmbeddedConfig.cs:112-138`) keeps its own hand-written
copy of four checks (a placeholder, a configuration word, a count and the setting rule) instead of reading the facts: its
set differs from the override table's (no reference, template, duration or quoted-boolean silencer, and the setting
rule without its K-only, row and setting-outcome conditions), so routing it through the facts would change what an
embedded block counts. No brief decided the difference yet: B6c left it to a later brief, which moves embedded blocks
onto the table's facts.
