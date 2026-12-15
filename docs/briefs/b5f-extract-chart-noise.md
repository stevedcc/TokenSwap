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

Every example below is a real line from that scan. For each item:
1. **Confirm the cause first.** For every example, find which rule produces today's outcome and say so in the commit.
   The causes named here are the orchestrator's reading and may be wrong.
2. If an example's cause is not the one named, and the decision below does not cover it, stop and report.

## The owner's goals

- **Never burn a secret.** No value, or any part of one, is ever printed, logged or put in `--json`.
- **Never silently miss a real secret.** A change that silences a class of values must leave every value with a
  secret's shape (a V hit, an entropy hit, a Kubernetes or C hit) exactly as today. These rules may only silence
  K-only values. Each item has a "still caught" row to prove it.
- Bring keyword over-breadth under control on real charts.

## Item A: `elsewhere` repeats only for secret-like values, collapsed

**Now.** 443 of the 798 items are `elsewhere` (`ElsewhereScan`): once a value is stored or planned, every other
occurrence in the file becomes an item. A weak example value causes the noise:
- `password: superset` gave 146 items in Superset's chart;
- `access_key_id: enterprise-logs`, `postgresqlUsername: keycloak`, and a quoted `"true"` gave further cascades.

**Decision (the owner's, 2026-12-15).**
1. **Which values get repeats listed.** Repeats are listed only for a value that is **secret-like**, meaning one of:
   - a V hit (`ValueShapes.Hits`);
   - an entropy hit (`ValueShapes.Entropy` with the value's own key words);
   - a value already stored in the vault before this run. The user stored it, so it is a known secret. (This
     condition is the orchestrator's addition, for "never miss".)
2. **The other repeats.** A stored or planned value that isn't secret-like still joins redaction (S) as today. Its
   repeats are not listed as items, and they do not change the exit code.
3. **Collapse.** Where repeats are listed, the report shows **one line per value**: its generated name, the number of
   repeats, and their line numbers. It no longer shows one item per repeat.
   - `--json` keeps one entry per repeat (it is machine-read), plus a per-value count. Say in the commit how you
     shaped it, and update `docs/commands.md`.
4. **Accepted cost (state it in the docs).** A weak real password repeated in a comment is no longer pointed out. It
   is still redacted in extract's output, and `tswap redact` still masks it once stored.

**Tests.**
- The Superset shape: `password: superset` plus five other lines mentioning `superset` (image, comment, key) gives
  one converted item and no `elsewhere` item, and the exit code is unchanged by the repeats.
- A secret-like value (a `ghp_…` token) repeated in two comments gives one collapsed line with count 2 and both line
  numbers. Its exit code is as today.
- A value stored in the vault before the run, weak (`hunter22`) and repeated in a comment, is still listed.
- **Break-it-once:**
  - List every stored value again, and the Superset row fails.
  - Drop the vault condition, and the `hunter22` row fails.

## Item B: ordinary camel-case keys are not random-looking

**Now.** 62 of 135 suspicious items are mapping keys that `Detection.JudgeKey` (`Detection.cs:290-302`) flags by
`ValueShapes.Entropy`, printed as `[key]`. Examples:
- `ipv4NativeRoutingCIDR`, `k8sContainerMemoryWorkingSetBytes`, `http2MonitoringEnabled`;
- `servicePortHttp2Name`, `clusterPoolIPv4PodCIDRList`, `k8sServiceLookupConfigMapName`.

**Decision (the owner's).** A **key** whose text splits into words is not random-looking. Split it at camel-case
boundaries, `_`, `-` and `.`; it qualifies when every part is a letter run, or a short letter run with at most 2
digits attached (`ipv4`, `k8s`, `http2`, `v1`).
- This applies to keys only. Values keep today's entropy rule.
- A V or F hit on a key is unchanged.

**Tests.**
- All six example keys: no item.
- Still caught, suspicious as today:
  - a random key such as `aB3xQ9zLm2Pq7RtW5kYv`;
  - a key that is a hex digest, 40 hex characters;
  - a base64-looking key, 24 characters.
- **Break-it-once:** remove the word-split check, and the six rows fail.

## Item C: references to secrets are not secrets

**Now.** About 37 converted items are references: the key names a Secret, a key inside one, or a kind of thing, and
the value is a name. B5b's `Exclusions.IsSecretReference` (`Exclusions.cs:86-100`) and the built-in last words
(`Exclusions.cs:158`) don't cover these shapes:
- `keystorePasswordSecretKey: keystore-password`;
- `passwordsSecretKeystoreKey: keystore-password`;
- `accessKeyIdKey: accessKeyId` and `secretAccessKeyKey: "secretAccessKey"`;
- `privateKeyKey: "tls.key"`;
- `serviceAccountSecretKey: "credentials.json"`;
- `secretKey: thanos.yaml`;
- `elasticsearchCertificateSecret: elastic-certificate-pem`;
- `secretStoreKind: ClusterSecretStore`;
- `secretProviderClass: collector-credentials`;
- `secretFieldSelector: "type!=kubernetes.io/dockercfg,…"`;
- `secretType: kubernetes.io/tls`.

On `secretType`: `prometheus-operator-admission-webhook`'s `jobs.secretType` is a suggestion, but `admissionWebhooks.patch.secretType` in kube-prometheus-stack is stored. Find out why the two differ.

**Decision.**
1. **Last words that name a kind of thing.** A last key word of `kind`, `class`, `selector`, `namespace`, `type`,
   `template`, `alg` or `algorithm` joins the built-in last words.
   - Today `name`, `ref`, `file`, `path`, `method`, `scheme`, `provider` and `prefix` do this.
   - Values with a secret's shape stay caught, as the built-in exclusions already ensure. Check that.
2. **Key-in-a-Secret names.** The last key word is `key` and the value is **key-name-shaped**: letters, digits, `.`,
   `_` and `-`, at most 253 characters, with no white space. Examples: `accessKeyId`, `tls.key`, `credentials.json`,
   `keystore-password`. Such a value is a reference whatever the words before `key`.
   - **Exception:** when the whole last key is exactly a secret pair (`secret key`, `access key`, `private key`,
     `api key`), the value is a reference only if it is also **file-name-shaped**: it ends in `.json`, `.yaml`, `.yml`,
     `.key`, `.pem`, `.crt`, `.cert`, `.p12`, `.pfx`, `.jks` or `.txt`.
   - So `secretKey: thanos.yaml` is a reference, but `secretKey: supersecret` and `secretKey: console123` are still
     converted. Real minio and S3 charts hold real keys there.
3. **`…Secret` keys** whose value is reference-shaped (`Exclusions.IsReferenceShaped`) and whose last part is one of
   B5b's weak last parts, plus `pem`, `key`, `token` and `password`, are references
   (`elasticsearchCertificateSecret: elastic-certificate-pem`).
   - `adminTokenSecret: "admin-token"` is a judgement call. Treat it as a reference: lower-case and hyphenated, a
     Kubernetes name.

**Tests.** Every example above gives no converted item.

Still converted:
- `secretKey: supersecret`, `secretKey: console123`, `accessKey: mattermostadmin`;
- `password: chainlooppwd`;
- `client_secret` with a random value;
- `privateKeyKey: "-----BEGIN PRIVATE KEY-----…"` (V hit);
- `secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"` (entropy or V).

**Break-it-once:** remove each of the three rules in turn, and its rows fail.

## Item D: values under token or key words that are not secrets

**Now.** These are converted:
- durations: `access_token: '1 hour'`, `id_token: '1 hour'`, `refresh_token: '1 hour and 30 minutes'`;
- counts: `tokenExpiration: 3600`, `vault.tokenCacheSize: …`, `key_length: 32`;
- a quoted boolean: `applyAbsoluteExpirationOnRefreshToken: "true"`;
- `GF_AUTH_ANONYMOUS_ORG_ROLE: Admin` and `tsigSecretAlg: hmac-sha256` (item C's `alg` covers the second);
- `image.repository: ghcr.io/external-secrets/external-secrets`, which has **no K word in its key**. Find the cause.

**Decision.** Find the cause of each first. Then:
1. **Durations.** A value that is a duration is not a secret under a token or key word: a number followed by a time
   unit word (`second(s)`, `minute(s)`, `hour(s)`, `day(s)`, `week(s)`, `month(s)`, `year(s)`), optionally joined by
   `and` or `,`. Compact forms count too: `30s`, `5m`, `1h30m`, `24h`, `7d`, `500ms`.
2. **Counts.** `expiration`, `expiry`, `ttl`, `lifetime`, `timeout`, `interval`, `delay`, `seconds`, `cache`,
   `duration` and `period` join `QuantityWords`. `IsCount` keeps its other conditions.
   - `key_length: 32` is converted although `length` is already a quantity word. Find why.
3. **Quoted booleans.** `"true"`, `"false"`, `"yes"`, `"no"`, `"on"` and `"off"` (quoted, any case) are not secrets
   under a K word, as unquoted booleans already are not.
4. **Roles.** `role` and `roles` join the built-in last words.
5. **`image.repository`:** fix whatever the cause is, as long as the fix keeps the goals. If the fix needs a decision
   this brief doesn't give, stop and report.

**Tests.**
- Every example gives no converted item.
- Still converted:
  - `access_token: 'eyJhbGciOi…'` (a JWT, V);
  - `token: "3600abcdefXYZ987"` (not a count: a JSON string with letters);
  - `password: "true1"`.
- **Break-it-once:** remove each rule in turn, and its rows fail.

## Item E: templates anywhere in a value

**Now.** `Exclusions.Template` (`Exclusions.cs:15-16`) matches only a whole value that is one simple `{{ .a.b }}`
action. So these are stored:
- `secretTemplate: concourse/{{.Team}}/{{.Pipeline}}/{{.Secret}}`;
- `secretNamespace: '{{ include "loki.namespace" . }}'`.

**Decision.** A value that holds a complete Go or Helm template action anywhere (`{{` … `}}`, any content, `{{-` and
`-}}` trims included) is a template exclusion, as a whole-value template is today. It is not stored: storing it would
break the template on fill.
- A value with a secret's shape outside the actions is still caught, for example `ghp_…{{ .x }}`: a V hit on the
  value.

**Tests.**
- Both examples give no item.
- `password: "{{ .Values.pw | b64enc }}"` gives no item.
- Still caught: `token: "ghp_<36 chars>{{ .suffix }}"`.
- **Break-it-once:** restore the whole-value regex, and the rows fail.

## Item F: more placeholder shapes

**Now.** `password: _PASSWORD_` (Temporal, 6 times) is stored.

**Decision.** These are placeholders too:
- upper-case letters, digits and `_` wrapped in one or more `_` on both sides (`_PASSWORD_`, `__DB_PASS__`);
- wrapped in `%` (`%PASSWORD%`) or `@` (`@PASSWORD@`).

**Tests.**
- Each shape gives no item.
- Still converted: `_password` (not wrapped) and `P_ASS_WORD` (not wrapped).
- **Break-it-once:** remove the shape, and the rows fail.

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
- **Every item** has a "still caught" row. Silencing anything with a V, entropy, Kubernetes or C hit is a stop and
  report.
- **Existing tests:** an existing assertion that must change and is not named in this brief is a stop and report.
- **Templates and docs:**
  - New lines are registered with their templates and produced through the command in `StderrTemplatesTests`.
  - Regenerate `docs/commands.md`'s command block if usage changes.
  - Update the "What exclusions do" paragraph and the `elsewhere` description in `docs/commands.md`, and
    `docs/design/2026-12-171-bootstrap-design.md` where it states these rules.
- **Platform tests:** before reporting, grep `[WindowsFact]`, `[MacFact]` and platform early-outs for tests that
  assert an outcome you changed.
- **Order:** do items F, E, C and D before A, since they reduce what A sees.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and
  report.

## Acceptance (the orchestrator's, after merge)

The orchestrator reruns the chart scan (`~/rc040/scan.sh` on the router VM) and compares it with the 798 items, and 86
files ending non-zero, at b8bd2cd. Nothing converted at b8bd2cd that is a real-looking default (`supersecret`,
`changeit`, `chainlooppwd`, random values) may disappear.

## Out of scope

- GLM N1–N3 from B5c.
- The B5d wording follow-up on a valid stray marker.
- #577.
