# Brief B5f: extract noise found by the public-chart rescan (#557)

Milestone 0.4: before `v0.4.0-rc.2` (#552). Branch `brief/b5f`, made from `main` at b8bd2cd (B5a–B5e merged). Code
citations are at b8bd2cd.

This is a **lighter brief**. It gives the outcome, the owner's decisions, the constraints and the acceptance tests.
How to build it is yours to decide; read the code. If something here is ambiguous, or the code does not do what this
brief says it does, stop and report.

## Background

On 2026-12-15 the owner's orchestrator ran `extract --dry-run --json` over 464 public Helm `values*.yaml` files. The
files came from 37 chart repositories, and the full report is on #557:
https://github.com/stevedcc/TokenSwap/issues/557#issuecomment-7728415733

These files hold no real secrets, yet 798 items were reported, and 86 files ended with exit 2 or 3. No value reached
any output. The owner's priority: extract is the onboarding feature, so the first run on real charts must be
low-noise, **and secrets must never be burned or silently missed**.

Every example below is a real line from that scan, and the brief review (two rounds of probes at b8bd2cd) has checked
each one's current outcome. For each item:
1. **Confirm the cause first.** For every example, find which rule produces today's outcome and say so in the commit.
   The causes named here are the orchestrator's reading and may be wrong.
2. If an example's cause is not the one named, and the decision below does not cover it, stop and report.

## The owner's goals

- **Never burn a secret.** No value, or any part of one, is ever printed, logged or put in `--json`.
- **Never silently miss a real secret.** A change that silences a class of values must leave every value with a
  secret's shape (a V hit, an entropy hit, a Kubernetes or C hit) exactly as today. These rules may only silence
  K-only values. Each item has a "still caught" row to prove it.
- Bring keyword over-breadth under control on real charts.
- **B5b's setting suggestions stay.** A value B5b turns into a suggestion (`token_type: bearer`, `secretType:
  kubernetes.io/tls`, `secretKind: Opaque`) stays a suggestion. New K-only silencers run after B5b's Setting rule, as
  today's do.

## Item H: secret words run together in one word are K words (a real miss)

**Now.** The seeded chart test (#557, https://github.com/stevedcc/TokenSwap/issues/557#issuecomment-7732640204) filled
385 empty secret slots with realistic values and found 4 misses, all in Bitnami Harbor's storage settings:
`persistence.imageChartStorage.s3.accesskey`, `…s3.secretkey`, `…oss.accesskey`, `…oss.secretkey`. An all-lower-case
key with no separator isn't split into words, so `accesskey` and `secretkey` don't match the built-in pairs
(`KeyWords.BuiltInPairs`). The outcomes:
- a passphrase value (`orbit-maple-quartz-river`) or a human password (`Winter2025!`) under them is silent;
- a random value is only suspicious.

The brief review found the same mechanism hides single built-in words too. These are all silent at b8bd2cd, because
`KeyWords.Words` makes one word of each key:
- `dbpassword: hunter2`, `rootpassword`, `adminpassword`, `postgrespassword`;
- `accesstoken`, `refreshtoken`, `authtoken`, `bearertoken`;
- `mysecret`, `mycredentials`.

**Decision.** For a key word (from `KeyWords.Words`, so case is ignored) that is not itself a built-in word:
1. If it **equals or ends with** the concatenation of a built-in pair (`apikey`, `accesskey`, `secretkey`,
   `privatekey`, `clientsecret`, `connectionstring`, …), it counts as that pair. For example `s3secretkey`,
   `minioaccesskey` and `secretaccesskey` (which ends with `accesskey`) count.
2. Otherwise, if it **ends with** one of the long built-in words, it counts as that word. One trailing `s` is
   stripped first, as `KeyWords.IsEntry` does, so `dbpasswords` and `mysecrets` count. The strip applies before both
   rules, so `secretkeys` and `accesskeys` count under rule 1. The long words are `password`,
   `passwd`, `passphrase`, `passcode`, `token`, `secret`, `apikey`, `credential`, `credentials` and `authorization`.
   - Every other built-in word (`pass`, `pin`, `auth`, `pwd`, `dsn`, `otp`, `totp`, `cvv`, …) is exact-match only, so
     `bypass`, `compass`, `spin`, `oauth` and `monkey` don't count.

**How to read a counted word.** A counted word is read as the words it stands for (`secretkey` as `secret key`,
`dbpassword` as `db password`), for K and for every rule that reads the words: B5b's references, and this brief's
item C.

**Accepted parity.** A one-word key built on a long word or a pair now behaves as its camel-case twin does today.
One-word keys built on a short word (`mysqlpwd`, `authkey`, `dbpass`, `userpin`) stay silent, unlike `mysql.pwd`; that
is accepted, to keep `bypass` and `compass` out. Examples of the parity:
- `nexttoken`, `pagetoken` and `csrftoken` are stored, as `nextToken` and `csrfToken` are today;
- this adds a few items to the plain chart scan.

That is deliberate; say so in the docs.

**Tests.**
- The Harbor shape: `s3: {accesskey: "orbit-maple-quartz-river", secretkey: "Winter2025!"}` → both converted.
- A random value under `oss.secretkey` → converted.
- `dbpassword: hunter2`, `ROOTPASSWORD: hunter22`, `accesstoken: orbit-maple-quartz-river`, `mysecret: Winter2025!`,
  `mysecrets: hunter22`, `secretkeys: hunter2` → converted.
- `nexttoken: abc123` → converted, as `nextToken: abc123` is today.
- Unchanged:
  - `accesskeyid: AKIA…` (a V hit) → converted, as today;
  - `monkey: banana`, `bypass: admin`, `compass: north`, `oauth: enabled` → no item.
- **Break-it-once:** remove rule 1, and the Harbor rows fail; remove rule 2, and the `dbpassword` and `accesstoken`
  rows fail.

## Item A: `elsewhere` repeats only for secret-like values, collapsed

**Now.** 443 of the 798 items are `elsewhere` (`ElsewhereScan`): once a value is stored or planned, every other
occurrence in the file becomes an item. A weak example value causes the noise:
- `password: superset` gave 146 items in Superset's chart;
- `access_key_id: enterprise-logs` and `postgresqlUsername: keycloak` gave further cascades.

**Decision (the owner's, 2026-12-15; scope settled from the brief review).**
1. **Which values get repeats listed.** Repeats are listed only for a value that is **secret-like**: it is
   secret-like when **any** judgement that stores or plans it has one of the following, or when it was in the vault
   before this run:
   - a V hit (`ValueShapes.HitsValue`, the value's V, which includes the base64-PEM view);
   - an entropy hit;
   - a Kubernetes hit;
   - a C hit;
   - `RuleHits.Chosen`, meaning the user named it with `--convert` (B5d decision 4).

   A vault value has no judgement in this run; it counts because the user stored it, so it is a known secret.
2. **The other repeats.** A value that isn't secret-like still joins redaction (S) as today. Its repeats get **no
   `elsewhere` item** and don't change the exit code.
   - A repeat token that carries its own judgement (its own V, entropy or K hit) keeps its own item. Today an
     `elsewhere` item replaces a suspicious or Setting item at the same token; when no `elsewhere` item is made, that
     item stays.
3. **Collapse.** Where repeats are listed, the text report shows **one line per value per file**: the value's
   rendered secret name, the number of repeats, and their line numbers. It no longer shows one line per repeat.
   - `--json` keeps one entry per repeat, plus a per-value count; you choose the shape.
   - Update `ExtractInvariantTests`' exact property lists, and `docs/commands.md`.
4. **Accepted cost (state it in the docs).** A weak real password, stored only by its key word and repeated in a
   comment, is no longer pointed out. It is still redacted in extract's output, and `tswap redact` masks it once
   stored.

**Tests.**
- The Superset shape: `password: superset` plus five other lines mentioning `superset` (image, comment, key) → one
  converted item and no `elsewhere` item. The repeats don't change the exit code.
- A secret-like value (a `ghp_…` token) repeated in two comments → one collapsed line with count 2 and both line
  numbers; the exit code is as today.
- Still listed, each in its own row:
  - a value stored in the vault before the run, weak (`hunter22`), repeated in a comment;
  - a Kubernetes `stringData` value, weak, repeated;
  - a `--convert`-chosen weak value, repeated (`ConvertTests.cs:610-621`'s case).
- **Break-it-once:**
  - list every stored value again, and the Superset row fails;
  - drop the vault, Kubernetes or Chosen condition in turn, and its row fails.

## Item B: ordinary camel-case keys are not random-looking

**Now.** 62 of 135 suspicious items are mapping keys that `Detection.JudgeKey` (`Detection.cs:290-302`) flags by
`ValueShapes.Entropy`, printed as `[key]`. Examples:
- `ipv4NativeRoutingCIDR`, `k8sContainerMemoryWorkingSetBytes`, `http2MonitoringEnabled`;
- `servicePortHttp2Name`, `clusterPoolIPv4PodCIDRList`, `k8sServiceLookupConfigMapName`.

Entropy needs a digit, and in these keys every digit belongs to a well-known technical token.

**Decision.** For **keys only**, before the entropy check:
1. Remove every case-insensitive occurrence of a token from this allow-list: `k8s`, `k3s`, `ipv4`, `ipv6`, `http2`,
   `http3`, `h2c`, `oauth2`, `sha1`, `sha256`, `sha384`, `sha512`, `md5`, `utf8`, `utf16`, `x509`, `base64`, `i18n`,
   `l10n`, `e2e`, `s3`, `ec2`, `v1`, `v2`, `v3`, `v4`, `v1beta1`, `v1alpha1`, `v2beta1`, `v2beta2`, `p2p`, `b2b`,
   `0x`, `2fa`, `mfa2`.
2. If no digit remains, the key is not an entropy hit. Only this digit test uses the shortened text; the entropy
   check itself still runs on the full key text.

Everything else is unchanged:
- a key that keeps any digit after the removal goes through today's entropy check unchanged;
- values keep today's rule;
- a V or F hit on a key is unchanged.

**Residual (put it in the design doc).** A random key whose only digits happen to sit inside allow-listed tokens is
not suspicious. This is rare, because a 20-character random key holds several unrelated digits.

**Tests.**
- All six example keys → no item.
- Still suspicious, as today:
  - `aB3xQ9zLm2Pq7RtW5kYv` and the existing `DetectionTests.Keys` row `aB3dE6gH9jK2mN5pQ8rS`;
  - a 40-hex-character key;
  - `k8sXq7Lm2Pz9Rt4Wv8Yn` (an allow-listed token plus other digits).
- **Break-it-once:** remove the allow-list step, and the six rows fail.

## Item C: references to secrets are not secrets

**Now** (outcomes checked by the brief review at b8bd2cd). These are converted:
- `passwordsSecretKeystoreKey: keystore-password`;
- `accessKeyIdKey: accessKeyId` and `secretAccessKeyKey: "secretAccessKey"`;
- `privateKeyKey: "tls.key"`;
- `serviceAccountSecretKey: "credentials.json"`;
- `secretKey: thanos.yaml`;
- `elasticsearchCertificateSecret: elastic-certificate-pem`;
- `adminTokenSecret: "admin-token"`;
- `secretProviderClass: collector-credentials`;
- `secretFieldSelector: "type!=kubernetes.io/dockercfg,…"`;
- `secretNamespace: loki`.

`keystorePasswordSecretKey` is already silent (B5b). `secretType`/`secretKind` values are B5b suggestions and stay so.
`admissionWebhooks.patch.secretType` is converted through a C hit (the `webhooks` path), which this brief accepts.

**Decision.**
1. **Last words that name a kind of thing.** `class`, `selector`, `namespace` and `template` join the built-in last
   words (`Exclusions.cs:158`). None of them is a setting word.
   - This is the built-in exclusion row, as for B5b's `method` and `provider`. So under these keys a V, F or
     Kubernetes hit gives left in place, `excluded-shape`: listed and not stored. An entropy hit stays suspicious and
     a C hit stays converted. This matches `ReferenceTests.AVHit_UnderAMethodKey_IsLeftInPlace_ExcludedShape`.
   - `type`, `kind`, `alg` and `algorithm` are **not** added: they are B5b setting words.
2. **Key-in-a-Secret names.** The last key word is `key`, and **either**:
   - the word before it is `key`, `id`, `keystore` or `truststore`, and the value is **key-name-shaped**: ASCII
     letters, digits, `.`, `_` and `-`, 1 to 253 characters, no white space, **and** at least one `.`, `_`, `-` or
     lower-to-upper camel boundary (`accessKeyId`, `secretAccessKey`, `tls.key`, `keystore-password`; not
     `supersecret`). This covers `accessKeyIdKey`, `secretAccessKeyKey`, `privateKeyKey` and
     `passwordsSecretKeystoreKey`.
     - **Accepted cost:** a real value that has a separator (`orbit-maple-quartz-river`) under such a key, for example
       `secretKeystoreKey`, is silenced. A key named like that holds a key's name by convention.
   - **or** the value is **file-name-shaped**: key-name-shaped and ending in `.json`, `.yaml`, `.yml`, `.key`, `.pem`,
     `.crt`, `.cert`, `.p12`, `.pfx`, `.jks` or `.txt`. This covers `serviceAccountSecretKey: credentials.json` and
     `secretKey: thanos.yaml`.

   Any other `…key` value keeps today's outcome. So `minioSecretKey: minio-secret-123`, `jwtSecretKey:
   correct-horse-battery-staple`, `dbSecretKey: supersecret`, `secretKey: supersecret` and `secretKey: console123`
   stay converted.
3. **`…Secret` keys.** This extends B5b's weak rule. It keeps that rule's conditions:
   - words come before `secret`, so a bare `secret` key is not covered;
   - B5b's built-in pairs are carved out, so `client secret` keeps today's outcome;
   - the value is `Exclusions.IsReferenceShaped` with two or more parts.

   The weak last parts gain `pem` and `token` (not `key` or `password`). This covers
   `elasticsearchCertificateSecret: elastic-certificate-pem` and `adminTokenSecret: "admin-token"`.

Rules 2 and 3 are K-only silencers: a V, entropy, Kubernetes or C hit keeps today's outcome. Rule 1 is the built-in
row described above.

**Tests.**
- Every example above → no converted item.
- Still converted:
  - `minioSecretKey: minio-secret-123`, `jwtSecretKey: correct-horse-battery-staple`, `dbSecretKey: supersecret`;
  - `secretKey: supersecret`, `secretKey: console123`, `accessKey: mattermostadmin`;
  - `clientSecret: my-secret`, `secret: app-key`.
- Still a suggestion: `token_type: bearer`, `secretType: kubernetes.io/tls`, `secretKind: Opaque`.
- Rows that pin `namespace` and `template` without a template action: `secretNamespace: loki`, `secretTemplate:
  my-template`.
- `secretNamespace: ghp_<36 chars>` → left in place, `excluded-shape` (rule 1's row).
- `secretKeystoreKey: supersecret` → converted, as at b8bd2cd (no separator, so not key-name-shaped).
- `secretKeystoreKey: orbit-maple-quartz-river` → silent (the accepted cost).
- C.1's chart examples, both converted at b8bd2cd → silent: `secretTemplate: concourse/{{.Team}}/{{.Pipeline}}/{{.Secret}}`
  and `secretNamespace: '{{ include "loki.namespace" . }}'`.
- **Break-it-once:** remove each rule in turn, and its own rows fail.

## Item D: values under K words that are not secrets

**Now.** These are converted:
- durations: `access_token: '1 hour'`, `id_token: '1 hour'`, `refresh_token: '1 hour and 30 minutes'`;
- a count: `tokenExpiration: 3600`;
- a quoted boolean: `applyAbsoluteExpirationOnRefreshToken: "true"`;
- a role: `GF_AUTH_ANONYMOUS_ORG_ROLE: Admin`;
- an algorithm: `tsigSecretAlg: hmac-sha256`. B5b's setting shapes (`SettingShapes` `Identifiers`) lack the HMAC
  family: add `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512`, which makes it a
  suggestion.

**Decision.** These are K-only silencers that run after B5b's Setting rule, as today's do, so a value B5b suggests
stays suggested.
1. **Durations.** A K-only value that is a duration is not stored:
   - a number followed by a time unit word (`second(s)`, `minute(s)`, `hour(s)`, `day(s)`, `week(s)`, `month(s)`,
     `year(s)`), with further number-and-unit pairs optionally joined by `and` or `,`;
   - or a compact form: `30s`, `5m`, `1h30m`, `24h`, `7d`, `500ms`.

   This applies under any K word (so `password: 30s` is silenced too; accepted).
2. **Counts.** `expiration`, `duration`, `period`, `delay` and `seconds` join `QuantityWords`; none is a setting
   word. Every other `IsCount` condition stays, including its typed-number rule (a quoted `"3600"` is not a count).
3. **Quoted booleans.** `"true"`, `"false"`, `"yes"`, `"no"`, `"on"` and `"off"`, quoted, in any case, are not stored
   under a K word, just as unquoted booleans are not.
4. **Roles.** `role` and `roles` join the built-in last words, which is item C.1's row and outcome. Neither is a
   setting word.

**Tests.**
- Every example → no converted item (or a suggestion, for `tsigSecretAlg` if the setting route works).
- Still converted:
  - `access_token: 'eyJhbGciOi…'` (a JWT, V);
  - `token: "3600abcdefXYZ987"`;
  - `password: "true1"`;
  - `tokenExpiration: "3600"` (quoted, so not a count).
- Still a suggestion: `tokenExpiry: 1h` (B5b's setting rule runs first).
- **Break-it-once:** remove each rule in turn, and its rows fail.

## Item E: a whole-value template action is a template

**Now.** `Exclusions.Template` (`Exclusions.cs:15-16`) matches only a simple path action: `{{ .a.b }}`. A whole-value
action with a pipeline or function, such as `password: "{{ .Values.pw | b64enc }}"`, is stored.

The design decided on purpose (`docs/design/2026-12-171-bootstrap-design.md:548-566`) that wrapping a payload in
template syntax must not silence it. These are pinned by `DetectionTests.cs:310-318` and stay converted:
- `${{ 'hunter2' }}`;
- `${{ secrets.X || 'p4ss' }}`;
- `{{ "hunter2" }}`;
- `prefix-${{ secrets.X }}`.

The chart examples `secretTemplate: concourse/{{.Team}}/…` and `secretNamespace: '{{ include "loki.namespace" . }}'`
are covered by item C.1's `template` and `namespace`.

**Decision.** A value that is **one whole** action is a **K-only silencer**, run after B5b's Setting rule, when:
- its body holds **no quote character** (`"`, `'` or backtick);
- and its body starts with `.`, `$` or a letter, so it is not a bare number literal such as `{{ 123456 }}`.

The body is read after the `{{-` and `-}}` trims and any spaces or tabs. A V, F, Kubernetes, entropy or C hit on
such a value keeps today's outcome; a Kubernetes Secret's `stringData` password holding such an action stays converted.
**`--convert` refuses it** when the run doesn't store it, as it refuses an unstored placeholder (B5e). A value the
run stores anyway, such as the Kubernetes `stringData` row below, keeps B5d's outcome for an already converted value. Use the existing "never stores" error with a
template clause, because storing the action would break the template on fill. The action's form:
- an action is `{{` … `}}`, and the `{{-` and `-}}` trims count;
- optional spaces and tabs around the action count (not line breaks);
- `$` before the action counts, as today.

Nothing else changes: an action with literal text around it, or with a quoted literal inside, is an ordinary value as
today.

**Tests.**
- `password: "{{ .Values.pw | b64enc }}"` → no item.
- `password: "{{- .Values.pw -}}"` → no item.
- The four `DetectionTests.cs:312-315` rows stay converted. (Row 311, `password: "yes"`, becomes silent under item
  D.3; name it in D's commit.)
- `password: "{{ 123456 }}"` stays converted (a number literal).
- `--convert <location>` on `password: "{{ .Values.pw | b64enc }}"` → refused with the "never stores" error, nothing
  written.
- A Kubernetes Secret in block style, `kind: Secret` / `stringData:` / `  password: "{{ .Values.pw | b64enc }}"`, stays
  converted (K and Kubernetes hits).
- `password: '{{ printf "%s" .Values.pw }}'` stays converted, because it holds a quote.
- **Break-it-once:**
  - restore the simple-path rule, and the two rows fail;
  - remove the refusal, and the `--convert` row fails.

## Item F: more placeholder shapes

**Now.** `password: _PASSWORD_` (Temporal, 6 times) is stored.

**Decision.** These are placeholders too. Each inner text is upper-case letters and `_`, at least 2 letters, with no
digits:
- the inner text wrapped in one or more `_` on both sides: `_PASSWORD_`, `__DB_PASS__`;
- the inner text wrapped in `%` (`%PASSWORD%`) or in `@` (`@PASSWORD@`). These two are only valid YAML when quoted.

**Tests.**
- Each shape → no item. Quote the `%` and `@` rows.
- Still converted:
  - `_password`, not wrapped;
  - `_K9X2Q7L4_`, which has digits;
  - `P_ASS_WORD`, not wrapped.
- **Break-it-once:** remove the shapes, and the rows fail.

## Item G: the B5e refusal wording (GLM Minor on B5e)

`ConvertRequest.cs:53` and `docs/commands.md:1410-1411` give the wrong reason when `--convert` names a placeholder:
"storing it would store that text while the file stays unchanged". Give a placeholder-specific clause in the one
registered template (a placeholder is not a secret), and the matching docs half-sentence. Also, the "placeholder -"
row at `ConvertTests.cs:500` should pass its real secret to `NoValue`.

## Constraints

- **Rules:**
  - AGENTS.md: TDD, one commit per item, UK spelling.
  - No hardware suites, `ykman`, `sudo` or real vaults.
- **Every new test** checks that no value appears in stdout, stderr or `--json` (`NoValue`).
- **Every item has "still caught" rows.** Silencing a value with a V, entropy, Kubernetes or C hit is a stop and
  report. Items C.1 and D.4 use the built-in row, whose `excluded-shape` outcome is decided above.
- **Existing tests, B5b's rule.** List every changed existing assertion in its commit: file:line, old → new, and the
  rule that moved it. Item A will change many (`ElsewhereTests`, `ElsewhereJsonTests`, `SettingNotStoredTests:196`,
  `EnvEntriesTests:377`, `ExtractCommandTests:200-262`, the real-run invariants, `ExtractInvariantTests`' property
  lists); that is expected. A changed **outcome** that this brief does not decide is a stop and report.
- **Examples that don't reproduce.** If an example's outcome differs from what this brief states, say so in the
  commit and move on; don't invent a fix.
- **Templates and docs:**
  - New lines are registered with their templates and produced through the command in `StderrTemplatesTests`.
  - Regenerate `docs/commands.md`'s command block if usage changes.
  - Update the "What exclusions do" paragraph and the `elsewhere` description in `docs/commands.md`, and
    `docs/design/2026-12-171-bootstrap-design.md` where it states these rules.
- **Platform tests:** before reporting, grep `[WindowsFact]`, `[MacFact]` and platform early-outs for tests that
  assert an outcome you changed.
- **Order:** H first (a miss), then F, E, C, D, B, and A last, since the others reduce what A sees.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and
  report.

## Acceptance (the orchestrator's, after merge)

On the router VM the orchestrator reruns two scans, comparing each with b8bd2cd:
- **The plain chart scan** (`~/rc040/scan.sh`). At b8bd2cd it gave 798 items, and 86 files ending non-zero.
- **The seeded scan.** At b8bd2cd it caught 381 of 385, with 0 leaks. It must catch all 385, with 0 leaks.
- **The lower-case seeded scan.** This is the same 385 slots, each key written as one lower-case word
  (`rootpassword`, `secretkey`). At b8bd2cd it gave 197 converted, 65 suspicious and 123 silent; after this brief, all
  385 must be converted, with 0 leaks. The orchestrator checked that every key among the 188 not converted
  (57 distinct) ends in a long word or a pair, so item H covers it.

Before merge, the orchestrator checks the seeded slots for item C.2 branch (a) keys (its accepted cost). The seeder
already skips keys ending in `SecretKey`, `PasswordKey` or `TokenKey` (except a plain `secretKey`); any branch-(a) slot
it finds lowers the expected count of both seeded rows by the same number.

Nothing that b8bd2cd converts with a real-looking value may disappear (`supersecret`, `chainlooppwd`, `console123`,
random values), except where an item's "accepted cost" says so.

## Out of scope

- GLM N1–N3 from B5c.
- The B5d wording follow-up on a valid stray marker.
- #577.
- `admissionWebhooks.patch.secretType` and `webhook.image.repository`, which are C hits.
