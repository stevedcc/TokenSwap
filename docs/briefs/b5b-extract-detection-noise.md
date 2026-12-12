# Brief B5b: extract's first report on real configs is low-noise and trustworthy (#557, #171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (gate before `v0.4.0-rc.2`, #552). Base **`origin/main` at cbcc4e2**; branch `brief/b5b`. Every citation
is at cbcc4e2.

**Owner's goal (2026-12-12, on #557).** People take their existing config files and import the secrets into tswap with
`extract`, and that has to work well. Key-word detection that is too broad, with known false positives, must be brought
under control. **Trying extract must never burn a secret.** A dry run or a real run on someone's real files must never
print a value, so that nobody has to rotate a secret because they tried the tool.

Runs in parallel with B5a (naming: `ExtractNaming.cs`, `KeyPathText.cs`) and B5c (compose list form and embedded YAML:
`ExtractScan.cs`, `YamlScalarReader.cs`, `ExtractWrite.cs`, the marker fill). **File ownership.** You may edit only:
- `TswapCore/Extract/Detection.cs`, `CapabilityUrls.cs`, `ValueShapes.cs`, `Exclusions.cs`, `KeyWords.cs`,
  `ElsewhereScan.cs`;
- one exception, item 8 only: the comment loop in `TswapCore/Extract/ExtractScan.cs:495-500`, and nothing else in that
  file;
- their tests under `TswapTests/Extract/`, plus new test files;
- the "Detection" section of `docs/design/2026-12-171-bootstrap-design.md` (`:453` on) and its amendment history;
- extract's detection text in `docs/commands.md`, if any.

If an item can't be built inside these files, stop and report. Don't reach into another brief's files.

Read AGENTS.md and CLAUDE.md first, then:
- `docs/design/2026-12-171-bootstrap-design.md:453-690`, the Detection section: K (D3), V (D4), X (the exclusions),
  rule C and its fallback (`:556-612`), and the precedence table (`:633-660`);
- `TswapCore/Extract/Detection.cs`:
  - `Judge` `:93-115`, `HitsOf` `:118-136`, `CellOf` `:150-165`, `Outcome` `:168-195`;
  - `JudgeComment` `:228-268`, `SecretDocuments` `:270-277`;
- `TswapCore/Extract/CapabilityUrls.cs`: `CapabilityStems` `:26-27`, `Judge` `:47-59`, `IsStringScalar` `:91-98`,
  `HasCapabilityWord` `:101-102`;
- `TswapCore/Extract/KeyWords.cs`: `BuiltInWords` `:9-13`, `BuiltInPairs` `:16-20`, `Words`, `LastKey`, `Hits`;
- `TswapCore/Extract/Exclusions.cs`: `IsValueExclusion` `:43-61`, `BuiltInLastWords` `:63`, `IsBuiltInKeyExclusion`
  `:66-67`;
- `TswapCore/Extract/ValueShapes.cs`: `Copies` `:89-93`, `Hits` `:185`, `Pem` `:227-249`, `UrlPasswords`, `Entropy`
  `:332-353`;
- `TswapCore/Extract/ElsewhereScan.cs:1-160`, and `TswapCore/Extract/ExtractScan.cs:470-505` (where scalars and
  comments are judged);
- `TswapTests/Extract/DetectionTests.cs` (`JudgeYaml`, `Describe`, `ReadYaml`: the test shape),
  `CapabilityUrlTests.cs`, `SettingShapesTests.cs:152`, `ElsewhereTests.cs`;
- #557: the body and every comment (`gh issue view 557 --comments`). The owner's decisions are in the comments.

**How to work.** One commit per item, test first:
- For each item, write the test, run it and quote the failure, then write the code. A test that pins behaviour that
  already holds passes as soon as it is written; its break-it-once mutation is then the evidence.
- Do a break-it-once check per key test, and name in the commit message the line you changed and the test that failed.
- Run `./runtests.sh --unit` after each item and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never
  sleep.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit explicit paths. No push, merge or
  rebase.
- Stop and report when the brief can't be built as written.

**Existing tests.** Items 1, 2 and 5 change outcomes that existing tests pin. You may change an existing assertion only
where this brief names the case. List every changed assertion in the commit message with its old and new expectation.
Any other existing assertion that fails is a stop-and-report.

## No value is ever printed (applies to every item)

- No new text (report line, note, `--json` field, error, exception message) contains a scanned value or any part of one.
- Items still name only file, line, column, key path, action, reason and secret name, as today.
- Every new silent or suspicious outcome is decided from the value but prints nothing about it.
- Tests use fixtures whose values are unique marker strings (e.g. `B5B-MARK-<n>-` plus padding, shaped as the case needs).
  Every command-level test asserts with `Assert.True(!output.Contains(marker), "<row name>")` over stdout, stderr and the
  `--json` output. Never use `Assert.Equal` over output text, because its failure message prints the actual text.
- **The direction of every relaxation.** Moving a value from converted to silent is allowed only for the exact shapes
  this brief lists. Where the brief says "suspicious", it means suspicious, even though it is noisier: that is the
  fail-closed outcome for a value that may be real.

## What is wrong (evidence)

Two sources, both reproduced:
- **The owner's rc.1 testing** (#557 comments): synthetic Helm, Kubernetes, compose and JSON files, and a public-chart
  scan (`extract --dry-run --json` over 182 `values.yaml` from bitnami, grafana, prometheus-community and argo-helm).
  The scan gave 1,074 items in files that hold no real secrets: 71 converted, 788 suspicious, 191 `elsewhere`, and 24
  other left in place. Every Bitnami file exits 2 or 3.
- **Reproduced on cbcc4e2** (rc.1 build), `tswap extract --dry-run --json b.yaml` on this synthetic file (values fake):

```yaml
auth:
  adminPasswordKey: postgres-password        # converted   (finding 10)
tls:
  privateKeySecret: my-secret                 # converted   (10)
  secretType: kubernetes.io/tls               # converted   (10)
  secret: ca-certs-secret                     # converted   (10)
ingress:
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "https://auth.example.com/oauth2/auth"   # converted (4)
gcp:
  token_uri: "https://oauth2.googleapis.com/token"   # converted (9)
cass:
  numTokens: 256                              # converted   (11)
mq:
  auth: "none"                                # converted   (11)
  auth_method: plain                          # converted   (11)
  sslClientAuth: "required"                   # converted   (11)
  cookieSecret: "XXXXXXXXXXXXXXXX"            # converted   (11)
  apiToken: "YourPingdomApiToken"             # converted   (11)
  password: "<REQUIRED>"                      # converted   (11)
  pass: changeme                              # converted   (11)
notifications:
  logFormat: text                             # suspicious  (12)
sharding:
  mode: replicaset                            # suspicious  (12)
securityContext:
  capabilities:
    drop: ["ALL"]                             # suspicious  (12)
metadata:
  labels:
    argocd.argoproj.io/secret-type: repository   # converted (7; left in place, exit 3, in a flow mapping)
users:
- name: u
  user:
    client-key-data: <base64 of a PEM private key>   # suspicious only by luck; silent when the base64 holds a `/` (6)
## -----BEGIN RSA PRIVATE KEY-----                 # suspicious comment (13)
```

Causes, confirmed in code:
- **12, the C fallback.** `CapabilityUrls.Judge` (`:58`) returns `Fallback` for every string scalar when
  `HasCapabilityWord(s.Path)` holds. That check looks at every word of **every segment of the path** (`:101-102`) for a
  word that starts with a stem in `CapabilityStems` (`:26-27`: `hook`, `webhook`, `callback`, `catch`, `trigger`,
  `notif`, `notify`, `topic`, `invite`, `shar`, `sign`, `presign`, `capab`). `CellOf` makes Fallback suspicious, both
  with no exclusion (`Detection.cs:162`) and in the built-in exclusion row (`:161`).
  - `capab` matches `capabilities`, so every `capabilities.drop: ["ALL"]` is suspicious: 413 of the 788.
  - `notif` puts everything under a `notifications:` block in the fallback, `shar` everything under `sharding:` or
    `shared…:`, and `hook` every `helm.sh/hook` annotation.
  - The design accepted this cost (`design:603-605`, "reports every plain string under a capability-word key path").
    rc.1 testing shows it is far too broad.
- **6.**
  - K has no word for `client-key-data`.
  - `Entropy` returns false for any value holding `/`, `.` or `:` (`ValueShapes.cs:340`), and standard base64 nearly
    always holds `/`.
  - `Pem` sees only raw text: `Copies` (`:89-93`) decodes percent escapes and format characters, not base64.
- **10, 11, 4, 9.** K fires on a key word, and nothing then looks at whether the value can be a secret:
  - a name of a Secret or of a key in one (`postgres-password`, `my-secret`);
  - a type (`kubernetes.io/tls`);
  - a credential-free URL;
  - a placeholder (`XXXX…`, `Your…`, `<…>`, `changeme`);
  - a configuration word (`none`, `plain`, `required`);
  - a count (`numTokens: 256`).

  The only built-in key exclusion is the word `existing` or a last word `name`, `ref`, `file` or `path`
  (`Exclusions.cs:63-67`).
- **7.** Label and annotation keys are matched like any other key (`auth-url` and `secret-type` hold key words).
- **13.**
  - Each value wrongly planned under 10 and 11 becomes a planned value, and `ElsewhereScan` then flags every other
    token holding it. `userPasswordKey: password` makes `password` a planned value, so every comment containing the word
    becomes an `elsewhere` item.
  - Separately, `Pem` (`:227-249`) matches a `-----BEGIN … PRIVATE KEY-----` line on its own. Chart documentation
    comments carry such example headers with no key body.

**Not a cause to touch.** `ElsewhereScan` itself is right: a stored or planned value found anywhere else in the files
is a real exposure, and that check stays as it is. Fixing 10 and 11 removes the planned values that set off the
cascade.

## Item 1: the C fallback looks at the last key only, with whole capability words (finding 12)

**Design.**
- `CapabilityUrls` gets a separate list for the fallback, `FallbackWords`, compared with whole words (D3's `Words`),
  each also with one `s` added: `hook`, `webhook`, `callback`, `topic`, `invite`, `share`, `presign`, `presigned`,
  `signature`, `capability`.
  - Dropped from the fallback, because as setting names they are mostly not secrets: `catch`, `trigger`, `notif`,
    `notify`, `shar` (as a stem), `sign` (as a stem) and `capab` (as a stem).
  - This also means `notifications`, `shared`, `sharding`, `signing` and `capabilities` no longer match.
- The fallback fires only when **the last key** (`KeyWords.LastKey`) has a `FallbackWords` word, **and** the value is a
  string scalar (`IsStringScalar`) holding no white space. A phrase (`post-install, pre-upgrade`) is not a capability
  token.
- Triggers 1 and 2 are unchanged.
- Trigger 3 (`CapabilityWord`: a URL, listed host or host-looking token under a capability-word path) keeps the
  path-wide `HasCapabilityWord` and the full `CapabilityStems`. It fires only on URL-shaped values, which is the
  fail-closed side. Don't change it in this brief; item 9 reports its count.
- `CellOf`: `(TableRow.BuiltInExclusion, RuleHits.Fallback)` becomes `Silent`. `webhook_name: foo`, `topic_ref: x` and
  `existing_webhook: y` are not reported. A value that would otherwise be judged the same way is still caught: C
  triggers 1 to 3 are unchanged in that row (`:160`).

**Tests** (`CapabilityUrlTests.cs`, new theory `Fallback_LastKeyOnly`). Each row is one YAML document judged with
`DetectionTests.JudgeYaml`; the expected outcome is given after the arrow.
- Silent:
  - `securityContext:\n  capabilities:\n    drop: ["ALL"]\n` → silent;
  - `notifications:\n  logFormat: text\n` → silent;
  - `sharding:\n  mode: replicaset\n` → silent;
  - `metadata:\n  annotations:\n    helm.sh/hook: post-install, pre-upgrade\n` → silent (white space; item 3 also
    covers this);
  - `webhook:\n  type: ClusterIP\n` → silent (the last key is `type`);
  - `signing:\n  algorithm: RS256\n` → silent;
  - `webhook_name: my-hook\n` → silent (built-in exclusion row);
  - `trigger: on_push\n` → silent.
- Still suspicious, so the existing `Fallback_IsSuspicious` (`:59-63`) keeps both of its assertions:
  - `topic: my-private-topic\n` → suspicious;
  - `webhook_path: /services/T000/B000/XXX\n` → suspicious;
  - `slackWebhook: T000B000XXXX\n` → suspicious;
  - `invite_code: a1b2c3d4\n` → suspicious;
  - `alerts:\n  topics:\n    - team-alerts-7f3a\n` → suspicious (a sequence entry under a last key `topics`).
- Unchanged: `Triggers`, `Converted` (all 18 rows), `TheResidual_NoItem`, `TypedValues_NoItem`, `OperatorExclusions`
  and `ValueExclusion_SilencesTheFallback`.

**Break-it-once:** go back to `HasCapabilityWord(s.Path)` for the fallback; the `capabilities.drop` and
`notifications.logFormat` rows must fail.

**Design doc:** in `design:556-612`, replace the fallback paragraph, the "Capability words" bullet (keeping trigger 3's
list) and the cost bullet at `:603-605`. Add an amendment-history entry citing #557 finding 12.

## Item 2: references to Secrets and their keys are not stored (finding 10)

**Design.** Add one helper in `Exclusions`, `IsReferenceShaped(string value)`. It is true when all of these hold:
- the value matches `^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$` (a lower-case Kubernetes object or key name; 253
  characters at most);
- each part between `-`, `.` and `_` is either all letters or all digits, so a part like `hunter2` that mixes them makes
  it false;
- no part is longer than 24 characters.

So `postgres-password`, `key-password`, `password`, `my-secret`, `ca-certs-secret`, `tls.crt` and `redis-auth-0` are
reference-shaped, and `hunter2`, `s3cr3t-pw`, `Admin-Password` and `a1b2c3d4e5` are not.

Two rules on the **last key's words** (`w`), applied in `Judge`/`HitsOf` before the cell is taken. They decide the
outcome of a scalar whose only hit is K. Any V, F, Kubernetes, C or entropy hit keeps today's outcome.

- **Strong reference suffix**, outcome **silent** when the value is reference-shaped. `w` ends in one of:
  - `secret name`, `secret ref`, `key ref`, `secret prefix`;
  - `secret key` with at least one word before it (`keyPasswordSecretKey`, `hostedGrafanaIdSecretKey`; but not
    `secretKey` on its own, which is S3 and MinIO's real secret);
  - `password key`, `passwd key`, `pwd key`, `pass key`, `passphrase key`, `token key` (`adminPasswordKey`,
    `userPasswordKey`).
- **Weak reference suffix**, outcome **silent** only when the value is reference-shaped **and** has at least two parts
  **and** its last part is one of `secret`, `secrets`, `tls`, `cert`, `certs`, `key`, `keys`, `creds`, `credentials`.
  `w` is either exactly `secret`, or ends in `secret` with at least one word before it where the last two words are not
  a built-in pair (`client secret` stays K). Examples:
  - `privateKeySecret: my-secret`, `secret: ca-certs-secret` and `tlsSecret: web-tls` → silent;
  - `jwtSecret: mysupersecret`, `adminSecret: my-pass` and `secret: hunter2` → K as today (converted).

- `secretType: kubernetes.io/tls`: add `type` to `BuiltInLastWords` (`Exclusions.cs:63`). The list becomes `name`,
  `ref`, `file`, `path`, `type`, `kind`, `mode`, `method`, `scheme`, `format`, `version`, `algorithm`, `provider`,
  `prefix`. Leave out `header`, `url` and `key`:
  - `authHeader: Bearer eyJ…` is a real secret, and the built-in row would turn its V hit into "left in place";
  - `url` would move a credential URL's V hit to "left in place";
  - `key` is `api key`'s last word.

**Tests** (new `ReferenceTests.cs`, rows judged with `JudgeYaml`):
- Silent:
  - `adminPasswordKey: postgres-password`, `userPasswordKey: password`, `keyPasswordSecretKey: key-password`,
    `hostedGrafanaIdSecretKey: grafana-id`;
  - `existingSecretName: db-creds`, `passwordSecretRef: app-db`, `secretPrefix: myapp`;
  - `privateKeySecret: my-secret`, `secret: ca-certs-secret`, `secretType: kubernetes.io/tls`, `authMethod: md5`,
    `tokenType: Bearer`.
- Converted:
  - `secretKey: minio-secret-123` (no word before `secret key`);
  - `adminPasswordKey: S3cr3t!x` (not reference-shaped);
  - `jwtSecret: mysupersecret`, `secret: hunter2`, `clientSecret: my-secret` (a built-in pair);
  - `privateKeySecret: hunter2-x`.
- Not silent:
  - `awsSecretKey: <40-character mixed-case fixture>` → converted (a capital letter is not reference-shaped);
  - `userPasswordKey: <ghp_ fixture>` → V keeps today's outcome.

**Break-it-once:**
- make `IsReferenceShaped` return true for every value; `adminPasswordKey: S3cr3t!x` and `privateKeySecret: hunter2-x`
  must fail;
- drop the "word before it" condition; `secretKey: minio-secret-123` must fail.

## Item 3: label and annotation keys are not key-word matched (finding 7, and 4's annotation case)

**Design.**
- A value scalar whose **parent** key (the key one level above, sequence indices skipped) has a last word of `labels`
  or `annotations` is a metadata entry. This covers `metadata.labels`, `podLabels`, `commonAnnotations`,
  `ingress.annotations` and `service.annotations`.
- For a metadata entry, K is not applied to its key, and neither is the C fallback (item 1).
- V, F, entropy, the Kubernetes data rule and C triggers 1 to 3 still apply. An annotation holding a vendor token, a
  stored value or a capability URL is still found.

**Tests:**
- Silent:
  - `metadata:\n  labels:\n    argocd.argoproj.io/secret-type: repository\n`;
  - the same in flow form, `metadata: {labels: {argocd.argoproj.io/secret-type: repository}}`. Run it through
    `extract --dry-run` (command test): **no item, exit 0**, where today it gives left-in-place and exit 3;
  - `ingress:\n  annotations:\n    nginx.ingress.kubernetes.io/auth-url: "https://auth.example.com/oauth2/auth"\n`;
  - `podAnnotations:\n  vault.hashicorp.com/agent-inject-secret-db: "database/creds/app"\n`.
- Converted, still caught:
  - `metadata:\n  annotations:\n    note: <ghp_ fixture>\n` (V);
  - `annotations:\n  hook: https://hooks.slack.com/services/T/B/X\n` (C trigger 1).

**Break-it-once:** remove the metadata-entry check; the flow-form command test must fail with exit 3.

## Item 4: a credential-free URL under a key word is not stored (findings 4 and 9)

**Design.** Add `ValueShapes.IsCredentialFreeUrl(string value)`. It is true when every one of these holds:
- the whole value is one URL, with scheme `http`, `https`, `ws`, `wss` or `ldap`/`ldaps`, `scheme://authority[/path]`,
  and no white space;
- the authority has no `@` (no user info);
- there is no `?` and no `#` (a query or fragment can carry a token);
- no path segment, percent-decoded once, is 16 or more characters long while holding both a letter and a digit (a token
  in the path, e.g. `bot123456:AA…` or `/services/T0/B0/xyz`).

A scalar whose **only** hit is K and whose value is a credential-free URL is **silent**. A `dsn` with a database scheme
(`postgres://host/db`) is outside this rule (the scheme isn't listed) and stays as it is today. C triggers 1 to 3 run
first and win as today, so a listed host or a hook path is still converted.

**Tests:**
- Silent:
  - `token_uri: "https://oauth2.googleapis.com/token"`, `auth_uri: "https://accounts.google.com/o/oauth2/auth"`;
  - `authUrl: https://auth.example.com/oauth2/auth`, `tokenEndpoint: https://idp.example.com/realms/x/protocol/openid-connect/token`.
- Converted:
  - `authUrl: https://idp.example.com/cb?token=abc123`;
  - `token_url: https://user:pw@idp.example.com/token`;
  - `secretUrl: https://api.example.com/v1/AbC123dEf456GhI789`;
  - `webhookToken: https://hooks.slack.com/services/T/B/X` (C, unchanged);
  - `dsn: postgres://u:p@db/app`.

**Break-it-once:** drop the path-segment condition; `secretUrl: …/AbC123dEf456GhI789` must fail.

## Item 5: placeholders, configuration words and counts are not stored (finding 11)

**Design.**
- **Placeholders**, new value exclusions in `IsValueExclusion` (the X row: they silence K, and what they do to V, F and
  C is set by the table as for every value exclusion). The whole value, after trimming, is one of:
  - one non-alphanumeric or `X`/`x` character repeated, at least 4 times: `XXXXXXXXXXXXXXXX`, `********`, `xxxx`,
    `----`. Repeated digits are not a placeholder (`pin: 0000`);
  - `<` + 1 to 62 characters, none of them `<`, `>` or a line break, + `>`: `<REQUIRED>`, `<your-token>`;
  - starting with `your`, in any case, followed by `-`, `_`, a space or an upper-case letter: `YourPingdomApiToken`,
    `your-api-key`, `YOUR_API_KEY`, `your token here`. `yourock12` does not match;
  - one of these words, ignoring case, `-`, `_` and spaces: `changeme`, `changeit`, `replaceme`, `todo`, `tbd`, `fixme`,
    `placeholder`, `redacted`, `notset`, `none`, `null`, `nil`, `undefined`, `required`, `optional`, `disabled`,
    `enabled`, `plain`.
- **Configuration words.** A scalar whose only hit is K and whose whole value, ignoring case, is one of these is
  **silent**:
  - `basic`, `bearer`, `digest`, `oauth`, `oauth2`, `oidc`, `ldap`, `saml`, `kerberos`, `ntlm`, `jwt`, `md5`,
    `scram-sha-256`, `scram-sha-1`, `trust`, `peer`, `ident`, `cert`, `tls`, `ssl`, `mtls`, `anonymous`;
  - `internal`, `external`, `default`, `auto`, `local`, `any`, `all`.

  This sits apart from the value exclusions because it applies to K only.
- **Counts.** A YAML plain scalar or JSON number that `PlainScalarTypes` reads as an integer or float, whose only hit is
  K, and whose last key has one of these words, is **silent**: `num`, `number`, `count`, `max`, `min`, `size`, `limit`,
  `length`, `len`, `ttl`, `timeout`, `expiry`, `expire`, `expires`, `expiration`, `lifetime`, `duration`, `interval`,
  `age`, `retries`, `attempts`, `port`, `bits`, `rounds`, `iterations`, `cost`, `workers`, `threads`, `capacity`.
  - `numTokens: 256`, `maxTokens: 4096`, `tokenTTL: 3600`, `passwordMinLength: 12` and `authPort: 389` → silent.
  - `pin: 1234`, `password: 12345678` and `otp: 123456` → converted, as today.
- **Confirm first, before coding:** why `user: guest` was stored in the owner's scan. `user` is not a K word. Find the
  hit: a `PairName`, or the path? Report it in the commit. If it is a pair name from a sibling `name:` that holds a key
  word, leave it alone and say so: it is correct.

**Tests** (new `PlaceholderTests.cs`):
- Silent, each under `password:`, `apiToken:` and `cookieSecret:` keys:
  - `XXXXXXXXXXXXXXXX`, `********`, `<REQUIRED>`, `YourPingdomApiToken`, `your-api-key`, `changeme`, `CHANGE_ME`,
    `none`, `required`, `plain`;
  - `auth: none`, `auth_method: plain`, `sslClientAuth: required`, `authType: oauth2`;
  - the five count rows above.
- Converted:
  - `password: 0000`, `password: secret_pw`, `password: yourock12`, `password: X1X1X1X1`, `pin: 1234`, `otp: 123456`;
  - `password: changeme2024` (not the whole word);
  - `auth: <ghp_ fixture>`.

**Existing tests:** no existing row should change. If one does, it is a stop-and-report.

**Break-it-once:**
- drop the "whole value" anchor of the `your` rule; `yourock12` must fail;
- drop the quantity-word condition from counts; `pin: 1234` must fail.

## Item 6: a kubeconfig private key is caught (finding 6)

**Design.**
- Add `key data` to `BuiltInPairs` (`KeyWords.cs:16-20`). `client-key-data` gives words `client key data`, so K fires
  on the pair `key data`.
- V gets a base64 view: when a value is 40 or more characters of standard or URL-safe base64 (padding optional, no white
  space), decode it. If the decoded bytes are UTF-8 text in which `Pem` finds a private key, that is a V hit, with the
  match being the whole raw value.
  - It is not a new `Copies` entry, because comments and the elsewhere scan use `Copies` and must not change. It is a
    separate check in `Hits`/`Matches`, for value scalars only.
- `client-certificate-data` and `certificate-authority-data` are public and stay silent: `certificate data` is not a
  pair, and the decoded text holds a CERTIFICATE label, not a private key.

**Tests:**
- Converted:
  - `client-key-data: <base64 of a fixture PEM private key whose encoding holds a "/">`;
  - the same value under `blob:` (a V hit with no K).
- Silent:
  - `client-certificate-data: <base64 of a fixture CERTIFICATE PEM>`;
  - `blob: <base64 of 60 bytes of fixture text>`.
- The fixture PEM is built in code from a fixed byte pattern, never a real key.

**Break-it-once:**
- remove `key data` from `BuiltInPairs`; the `client-key-data` row must still be converted (V);
- then also remove the base64 view; it must fail.

## Item 7: no new `elsewhere` cascade from common words (finding 13, first half)

**Design.** No change to `ElsewhereScan`'s matching. This item **pins** that the cascade has gone. Use one YAML file
with the owner's pattern:
- `auth:\n  userPasswordKey: password\n`;
- 20 documentation comments that hold the word `password` (`## @param auth.password Password for the user`);
- one real secret, `db:\n  password: <fixture marker value>`, and one comment repeating that fixture value.

**Test (plan level):**
- exactly one converted item (`db.password`);
- exactly one `elsewhere` item, the comment with the fixture value;
- no other item.

**Break-it-once:** revert item 2's strong-suffix rule; the item count must jump (an `elsewhere` per comment).

## Item 8: an example PEM header in a comment is not suspicious on its own (finding 13, second half)

**Design.**
- `Detection.JudgeComments(IReadOnlyList<ScannedComment> comments, DetectionRules rules)` judges a file's comments
  together:
  - A **block** is a run of comments on consecutive lines, each the only thing on its line.
  - In a block, a comment whose only V match is a PEM private-key header is suspicious **only if** the block also holds
    a comment that, after the leading `#` characters and white space are removed, is 40 or more characters of
    `[A-Za-z0-9+/=]`: the body of a commented-out key.
  - Every other judgement is `JudgeComment`'s, unchanged.
- At `ExtractScan.cs:495-500` (the one edit allowed in that file), call `JudgeComments` once with `result.Comments`, in
  place of the per-comment loop. The result is the same list of `(comment, judgement)` for suspicious comments. B5c
  owns the rest of `ExtractScan.cs`. If B5c lands first, rebase onto it is not your job: say so in the report and the
  owner rebases.

**Tests:**
- Silent:
  - `## -----BEGIN RSA PRIVATE KEY-----\n## ...\n## -----END RSA PRIVATE KEY-----\nk: v\n` → no suspicious comment;
  - a PEM header comment, then a code line, then a comment holding a 64-character base64 run → silent (different
    blocks).
- Suspicious:
  - the same block with three 64-character base64 fixture lines between the header and the footer → one suspicious
    comment, the header line, as today.

**Break-it-once:** make the block check always true; the first row must fail.

## Item 9: the before-and-after count, on fixture charts, in the suite

**Design.**
- Add a test data folder `TswapTests/Extract/Data/ChartShapes/` with six synthetic `values.yaml` files, written for
  this brief:
  - a Bitnami-style PostgreSQL;
  - a Bitnami-style Redis;
  - a Grafana;
  - a kube-prometheus-stack excerpt;
  - an Argo CD;
  - a Keycloak.
- Together they hold every no-secret shape listed in #557's comments 1 to 3:
  - `capabilities.drop: ["ALL"]`, `type: RuntimeDefault`, `type: ClusterIP`, `size: 8Gi`, `logFormat: text`,
    `path: /api/webhook`, `helm.sh/hook: post-install, pre-upgrade`, `resourcesPreset`, `externalTrafficPolicy`;
  - all of item 2's references, item 5's placeholders, the `## @param` and `## ref:` comments, and the example PEM
    header.
- Plus exactly **five** real-looking fixture secrets in known places:
  - `auth.postgresPassword: <fixture>`;
  - `grafana.ini.database.password: <fixture>`;
  - `kube-prometheus-stack…smtp_auth_password: <fixture>`;
  - a `client-key-data` (item 6);
  - an `apiToken: <ghp_ fixture>`.
- One test runs the plan over the folder and asserts:
  - exactly 5 converted items;
  - 0 suspicious;
  - 0 left in place;
  - exit 0.

**Before writing the code of items 1 to 8,** run this test at cbcc4e2 and quote its counts (converted, suspicious, left
in place) in the item 9 commit. It is the in-suite version of the owner's scan.

**Break-it-once:** none of its own; items 1 to 8 each fail it when reverted. Show one: revert item 1 and quote the
suspicious count.

**After merge (owner, not the implementer):** rerun the public-chart scan in `~/rc040/pub` on the router VM, and post
the before-and-after counts on #557.

## Out of scope

- Naming (B5a), compose list form and embedded YAML (B5c), XML input (#558).
- Changing trigger 3, the capability-host list, `ElsewhereScan`'s matching, or the operator's rules file format.
- Judging documentation comments (`## @param`) differently, beyond item 8.
- Any change to what is printed for an item, beyond its new outcome.

## Amendment history

- 2026-12-12: written from #557's findings 4, 6, 7, 9 to 13 and the owner's goals on #557.
