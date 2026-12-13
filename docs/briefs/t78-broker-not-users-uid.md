# Brief T78: the broker's non-dumpable tests prove "not the user's" on their own

Read AGENTS.md and CLAUDE.md first. Base `origin/main` at ea5cd25; branch `brief/t78`. One commit per item, TDD where
a test can fail first, break-it-once as stated, final review. Test code only: no production file changes.

Background: PR #562 made `BrokerServeEndToEndTests` compare the owner of a non-dumpable process's `/proc` entries
with `BrokerHarness.VisibleRootUid` (0 on a host, the overflow uid in the agent sandbox) instead of `0u`. Its MiMo review
left two Minors, which this brief does.

## Item 1: an explicit "not the user's" assertion at both non-dumpable checks

What is wrong now: the check that a non-dumpable process's `/proc` entries are *not the user's* rests only on
`VisibleRootUid != MyUid`. That holds on a host and in the agent sandbox, but it silently becomes no check if the test
user is the overflow uid itself (65534, `nobody`): then `Assert.Equal(VisibleRootUid, owner)` would pass for a process
the user still owns.

Where (at ea5cd25):
- `TswapTests/BrokerServeEndToEndTests.cs:170`:
  `Assert.Equal(BrokerHarness.VisibleRootUid, BrokerNative.LStat($"/proc/{serve.Id}/environ")!.Value.Uid);`
- `TswapTests/BrokerServeEndToEndTests.cs:255`: `Assert.Equal(BrokerHarness.VisibleRootUid, ProcOwner(serve));`

What to do: directly after each of these two lines, add an `Assert.NotEqual(BrokerHarness.MyUid, <the same owner
expression>)`. Read the owner once into a local and use it in both assertions, so the two lines check the same value.
Nothing else in either test changes.

Tests: the two tests themselves (`Serve_IsNonDumpable_UnlocksPerRequest_KeepsItsConfigOnABadSighup_AndCleansUpOnSigterm`,
`Unlock_ThenLock_ThenLockedAgain`) must pass, in your sandbox:
`TSWAP_TEST_KEY=$(openssl rand -hex 32) dotnet test TswapTests/TswapTests.csproj --filter "FullyQualifiedName~BrokerServeEndToEndTests"`.
Break-it-once: in a scratch change you do not commit, make the owner local at line 255's site read
`BrokerHarness.MyUid` instead of `ProcOwner(serve)`; `Unlock_ThenLock_ThenLockedAgain` must then fail on the new
`NotEqual` (not only on the `Equal`). Revert it and say in your report which assertion failed.

## Item 2: the `VisibleRootUid` comment says what is true

What is wrong now: the doc comment on `BrokerHarness.VisibleRootUid` (`TswapTests/BrokerTestSupport.cs:313-319` at
ea5cd25) says "in a user namespace that maps uid 0, it is 0". That is not always so: in a rootless-podman-style
namespace (`uid_map` line `0 <the user's uid> 1`) uid 0 is mapped, so the getter returns 0, yet a non-dumpable process's
`/proc` entries show the overflow uid there, because real root is not mapped. The tests are not run in such a namespace
(CI runs on hosts; the agent sandbox maps no uid 0), so the code stays as it is.

What to do: reword the comment only. It must say:
- it returns 0 when the namespace maps some uid to inside uid 0, and the overflow uid otherwise;
- that matches root ownership on a host and in a namespace without uid 0 (the agent sandbox), the two places these
  tests run;
- in a namespace that maps uid 0 to a non-root user (rootless podman), the getter returns 0 while root-owned entries
  show as the overflow uid, so tests that use it are not meant for that environment.
Keep the existing reference to the PR #562 review. No code change in the getter.

Tests: none (a comment). The spelling and doc tests in the suite must still pass:
`dotnet test TswapTests/TswapTests.csproj --filter "FullyQualifiedName~SpellingTests"`.

## Finish

- Run `./runtests.sh --unit` once at the end (TSWAP_TEST_KEY via `openssl rand -hex 32`) and report its summary line.
- Completion report: one line per item with its commit, the break-it-once result, the commands with their summary
  lines.

## Out of scope

- Any change to `VisibleRootUid`'s logic, to production code, or to other tests.
- The rootless-podman environment itself (no test is made to run there).
