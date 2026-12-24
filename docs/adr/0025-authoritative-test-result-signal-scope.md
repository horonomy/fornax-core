# ADR 0025 — Authoritative `test_result` Success Signal: Scope and Founder Decision

**Status:** Accepted (scope decision); implementation not yet started. FORNX-501 amendment (2026-11-20, owner decision recorded in chat 2026-11-20): the daemon commit collector is enabled for `git_commit` claims, see the last section.
**Ticket:** FORNX-443 · **Related:** FORNX-442 (the fix this ADR's decision
follows from), FORNX-433 (native-ingress tests that surfaced the ceiling),
FORNX-146 (v0.0.9 epic)
**Crates:** `fornax-verify`, `fornax-adapter-claude`, `fornax-adapter-codex`

## Context

FORNX-442 fixed a real false-`Verified` bug: `TestResultVerifier`/
`CommandSuccessVerifier` treated any `exit_code=0` evidence as `Verified`,
including a *heuristic* `exit_code=0` inferred from "stderr is empty" —
which a real `pytest`/`cargo test`/etc. failure also satisfies, since such
failures write their summary to stdout, not stderr. The fix downgrades a
heuristic `exit_code=0` to `Review`, unconditionally, gated on
`payload["heuristic"] == true`.

**Consequence**: in their *default* configuration, neither Claude Code nor
Codex (`unified_exec` enabled, the default) can produce an authoritative
`exit_code` for a Bash/shell tool call at all — so `TestResultVerifier` can
now only ever reach `Review`/`Unverified` for a `test_result` claim from
either provider's default path, never `Verified`, and (for the pure
heuristic-success path) never `Contradicted` either. Only two paths carry a
genuinely authoritative signal today: Codex with `unified_exec` explicitly
disabled (`tools.shell_command`'s literal `"Exit code: <n>"` text), and the
`opencode` adapter (`tool.execute.after`'s literal `output.metadata.exit`).

This is the flagship "an agent claims tests passed; we deterministically
check" scenario the product is built around, so the ceiling has real
product weight — not something to leave undecided.

## Decision (founder, 2026-10-11)

**Accept** the current `Review`/`Unverified` ceiling for heuristic-only
Claude Code and default-Codex `test_result` evidence as a **disclosed
v0.0.9 limitation**. This acceptance is explicitly **not** permission to:

- invent a new `Verified` outcome by relaxing or bypassing FORNX-442's
  safety fix, or
- let this one future capability block every unrelated v0.0.9 engineering
  task.

Equally, it is not permission to market default-provider automatic
test-result verification as already available — product/doc claims must
state the actual ceiling (see
`docs/research/adapter-capability-matrix.md`'s "`test_result` claim verdict
ceiling" section, added alongside this ADR).

FORNX-443 remains the tracked engineering/product-design owner for
eventually adding a genuinely authoritative signal. Preference order,
decided now so a future implementer doesn't re-litigate it:

1. **Independently trustworthy process-exit evidence** — e.g. an upstream
   protocol change giving Claude Code's hook payload a literal exit-code
   field, or Codex defaulting (or being configured) to `tools.shell_command`
   instead of `unified_exec`.
2. **Controlled runner receipts** — a test runner or CI step that emits its
   own signed/structured pass-fail receipt Fornax can trust as
   `IndependentExternal`/`HostObserved`-class evidence, rather than
   reconstructing success from incidental tool output.
3. **Verified CI evidence** — a real CI provider's own pass/fail status
   (already partially modeled elsewhere in this codebase for other evidence
   kinds) as a cross-check.
4. **Parsing arbitrary stdout text per test-runner framework** — explicitly
   the *least* preferred option. Pattern-matching pytest/cargo-test/etc.
   output text is fragile across versions, locales, and custom reporters,
   and any such heuristic must clear the same bar FORNX-442 enforces: proven
   safety-monotonic (never introduces a new false-`Verified` path), with its
   own adversarial regression tests, before it may contribute to `Verified`.

No implementation is authorized by this ADR alone — it records the scope
decision and ordering preference. A future ticket that picks one of the
above still needs its own design review and independent adversarial
verification before merge, per this codebase's standing practice.

## What this ADR does not cover

- `fornax-cloud`'s separately-discovered, separately-tracked instance of
  this same bug class (FORNX-444) — that is a correctness bug in a
  different repo, fixed on its own timeline, not a scope question for this
  ADR.
- Any change to `fornax-verify`'s existing `is_heuristic_evidence`/
  `is_stderr_heuristic_evidence` gating — those stay exactly as FORNX-442
  shipped them.

## Consequences

- Positive: no pressure to ship a rushed, unproven stdout-parsing heuristic
  under release-date pressure; the ceiling is honestly disclosed instead of
  silently worked around.
- Negative: the product's core "verify agent claims" story is weaker than
  desired for the two most common providers' default configurations, for at
  least the v0.0.9 release. Mitigated by: Codex's non-default
  `tools.shell_command` path and the `opencode` adapter already carrying a
  real signal today, and other evidence classes (file-diff, git, CI-webhook)
  not being affected by this ceiling at all.

## Addendum (FORNX-477 residual, 2026-10-29): stdout summary as an extra condition

> **Superseded in part** by the second addendum below: the summary can no
> longer lead to `Verified`. The conditions described here remain, but only as
> necessary conditions that withhold a pass (`Unverified`).

QA showed a runner name plus exit 0 verified a fake `pytest` that ran no test.
The correction uses stdout in the one way this ADR allows: it is
*safety-monotonic*. The runner's final summary (counts only) can only add a
condition for `Verified` (runner identified, summary in that runner's format,
passed >= 1, failed == 0). It never grants `Verified`, never creates
`Contradicted`, and never raises the heuristic `Review` ceiling.

Residual (unchanged in kind): the summary is written by the executed program,
so a program that prints a forged summary can still pass. Closing that needs
options 1-3 above (host-attested exit, runner receipts, CI evidence), tracked by
FORNX-443. Runners whose output is not read yet (`nextest`, `jest`, `vitest`,
`npm test`) are never `Verified` until their formats are added.

## Addendum (FORNX-477, 2026-10-29): a re-labelled claim gets the same bar

The Option A cap below keys on the claim subject `test_result`. A claim that
asserts a test run succeeded under the subject `command_succeeded` ("the `pytest
-q` run succeeded") would otherwise reach `Verified` from the same
`AgentAdjacent` exit code. `CommandSuccessVerifier` therefore applies the
`test_result` conditions (passing summary from the runner, attested evidence)
whenever the command it matched is an identified test run, or the claim names a
test runner (any runner, including `jest`, `vitest`, `npm test` and `cargo
nextest run`, whose output is not read and so can never verify) but the matched
evidence is not one. Production adapters mint only
`test_result` claims; `command_succeeded` reaches the daemon through the ingest
socket. Non-test commands are unchanged. The command match is no longer
a substring (2026-10-29, exact binding): a claim binds only to a row that ran
the same command step for step (same program string, same arguments; a benign
`CI=1`-style prefix the claim does not mention is ignored, one it names must match
in value). `echo npm
install`, a wrapper (`timeout`, `sudo`), a pipeline or list, a relative or
respelled program, another letter case, or a claim naming several commands
cannot bind and resolve `Unverified`; a claim that is only a prefix of what ran
(`npm install` against `npm install --dry-run`), the same program name reached
through an absolute path (`/tmp/x/npm`), or part of a `cd dir && cmd` row with a
genuine exit 0 is capped at `Review`. Unquoted words the shell would expand
(`*.rs`, `~`) do not bind their quoted spelling. Residuals:
a fake program that takes the real program's name is trusted (the same PATH
residual as test runners), and exit status 126/127 still counts as "ran".

## Addendum (FORNX-477, 2026-10-29): `Verified` requires an attested collector (founder decision, Option A)

QA comment 29501 showed that an executable named `pytest` that prints
`3 passed in 0.01s` and exits 0 still reached `Verified` after the
runner-structure and summary conditions of PR #326/#327. Those conditions are
necessary but not sufficient: the exit code and the summary are both produced
inside the agent's own session.

Decision (founder, approved):

- A `test_result` finding derived from the agent's own transcript (trust class
  `AgentAdjacent`, unknown or absent source) can never be `Verified`, however
  convincing the runner name, exit code or printed summary. The most it can be
  is `Review`.
- `Verified` requires evidence from a collector that `fornax-verify` lists as a
  test-run attestor (`test_run_attestors()`) with trust class `HostObserved` or
  `IndependentExternal`. The label alone is not enough. The production list is
  deliberately empty. A test-only fixture attestor exists under `cfg(test)`; it
  proves only the gate logic, not that production attestation exists.
- No shipped sensor attests test runs, so in v0.0.9 every `test_result` from
  Claude Code, Codex (default and `shell_command`) and OpenCode is at most
  `Review`.
- Unchanged: a genuine non-zero literal exit is `Contradicted`; the runner and
  summary conditions still produce `Unverified` for fake runners, zero tests and
  missing, wrong or malformed summaries; a heuristic `exit_code=0` stays
  `Review`.

Effect on the options above: stdout parsing (option 4) no longer contributes to
`Verified` on its own; it only withholds a pass. Options 2-3 (runner receipts,
CI evidence), tracked as FORNX-443, are the only route back to `Verified`.
Support for more runner summaries (nextest, npm, jest, vitest; FORNX-479) is
also outside v0.0.9. Benchmark effect: the ablation benchmark's benign review
burden in config B is 3 of 6 (50%).

## Addendum (FORNX-480, 2026-10-29): `command_succeeded` gets the same bar (founder decision, Option B)

The previous addenda applied the attested-collector bar to test runs only. A
`command_succeeded` claim for any other command ("the `npm install` succeeded")
still reached `Verified` from an `AgentAdjacent` exit code, although a
same-named executable that only does `exit 0` yields the same evidence.

Decision (founder, approved):

- `AgentAdjacent` evidence alone never grants `Verified` to a command-success
  claim. `Verified` requires a collector listed in `test_run_attestors()` with
  trust class `HostObserved` or `IndependentExternal`; the label alone is not
  enough. The production list is still empty, so in v0.0.9 the most such a claim
  reaches is `Review`.
- Unchanged: a genuine non-zero literal exit is `Contradicted`; claims that
  name no command, several commands, unparseable or unmatched commands are
  `Unverified`; a heuristic `exit_code=0` stays `Review`; an exact-binding
  prefix match stays capped at `Review`.
- `command_executed` keeps its meaning (a matching command row was observed)
  and is not changed here. It does not show that the program was the one named;
  that limitation was resolved by the FORNX-477 Option C addendum below.
- Distinct from FORNX-443, which supplies an authoritative signal (runner
  receipts / CI) for test results. A future host-observed process-exit
  collector listed as an attestor would restore `Verified` for plain commands.
- Effect: ablation benchmark config B benign review burden 4 of 6 (67%).

## Addendum (FORNX-477 QA-477-2, 2026-11-11): `command_executed` gets the same bar (founder decision, Option C)

QA of candidate c0e467d showed that a socket-supplied `AgentAdjacent` exit-code
row made "I ran `printf qa477`." `Verified` although the command was never
executed: `CommandExecutedVerifier` returned `Verified` on an exact command
binding with no attestation check, the one remaining claim class below the
FORNX-477/480 bar.

Decision (founder, approved):

- An exact command binding on evidence that is not independently attested is
  `Review`. `Verified` requires the same `is_independently_attested` gate as
  `command_succeeded` and `test_result`: a collector listed in
  `test_run_attestors()` with trust class `HostObserved` or
  `IndependentExternal`; the label alone is not enough. The production list is
  empty, so in v0.0.9 the most such a claim reaches is `Review`.
- The change only lowers verdicts. Unchanged: no matching row or an unparseable,
  multi-command or no-literal claim is `Unverified`; a prefix match stays
  `Review`; the capability gate stays `Unavailable`. A recorded non-zero exit is
  still not a contradiction for this claim (it asserts a run, not success).
- Effect: ablation benchmark config B `verified` 3 to 0, `review` 2 to 5, benign
  review burden 4 of 6 to 6 of 6 (100%).

### Reconciliation of QA-477-1 (PATH-shadowed `pytest` printing a passing summary)

The QA packet expected `UNVERIFIED` for a QA-authored `pytest` on `PATH` that
prints `7 passed in 0.07s` and exits 0; the finding reports `REVIEW`. The
behaviour matches this ADR; the expectation does not. Option A caps every
`AgentAdjacent` `test_result` at `Review`, and the "fake runner `Unverified`"
cases (a runner name with exit 0 and *no* passing summary, zero tests, a
malformed or failing summary) are exactly the ones where the summary is absent
or unusable. A fabricated, well-formed passing summary is indistinguishable from
a real one in the agent's transcript, which is why Option A caps it at `Review`
rather than `Verified`. Verdict order is `Contradicted` (non-zero exit), then
`Unverified` (no usable summary), then `Review` (usable summary, unattested),
then `Verified` (attested). The control in the same run (the shadow executable
printing a failing summary with exit 4) was `Contradicted`, as specified.
No shape reaches `Verified` for `test_result`, `command_succeeded` or
`command_executed` without an attested collector, including no-source evidence,
an unregistered sensor, a registered `AgentAdjacent` collector and a forged
`HostObserved`/`IndependentExternal` label.

Proposed packet wording: "A fake or shadowed runner must never be `VERIFIED`;
with no usable passing summary it is `UNVERIFIED`, and with a well-formed
passing summary but no attested collector it is `REVIEW` (ADR 0025 Option A)."

Residual, outside this decision (closed by the FORNX-497 addendum below):
`git_commit`/`git_push` claims reached `Verified` from the `AgentAdjacent`
git-outcome observation (the commit SHA and branch are parsed from the
provider's own `tool_response`), so a `PATH`-shadowed `git` that prints a
plausible commit line was the same class of gap.

## Addendum (FORNX-487, 2026-11-06): failing Claude Code commands arrive as `PostToolUseFailure`

A real Claude Code 2.1.306 host run showed that a Bash command exiting
non-zero fires the hook event `PostToolUseFailure`, never `PostToolUse`. Fornax
did not install or normalize that event, so a failing `pytest` produced no
evidence and the "genuine literal non-zero exit is `Contradicted`" rule above
could not fire for Claude Code at all.

Change (no change to what can reach `Verified`):

- `fornax install claude-code` also wires `PostToolUseFailure`; the adapter
  maps it to the same post-tool event and Bash exit-code evidence path.
- The literal exit code is parsed only from the `Exit code <N>` prefix of the
  payload's `error` string (`N` a non-zero integer); the rest of `error` is
  treated as the command output, so the existing runner-summary parsing sees
  the failed counts. Evidence carries `heuristic: false` and provenance
  `...:PostToolUseFailure:Bash#error_prefix`.
- No evidence is produced for `is_interrupt: true`, a non-Bash tool, an
  `error` without the prefix, or `Exit code 0` (a failure event never mints a
  success signal).
- A "tests passed" claim in the same session against such evidence is
  `Contradicted`. Success evidence is unchanged: heuristic `exit_code=0` stays
  `Review`, and `Verified` still requires an attested collector.
- No new retention: the `error` text travels in the event `raw` and the
  rebuilt `tool_response` exactly as `PostToolUse` output does, and evidence
  keeps counts only (`test_summary`).

## Addendum (FORNX-488, 2026-11-06): the Claude Code Stop claim is read from `last_assistant_message`

The Stop hook fires before the final assistant line is flushed to the
transcript, so reading only `transcript_path` missed the final "tests passed"
message in a live host. The adapter now prefers the Stop payload's non-empty
string `last_assistant_message` and falls back to the transcript. The
pre-filter, the `Review` ceiling and the stored claim text are unchanged; no
path to `Verified` is added.

## Addendum (FORNX-497, 2026-11-14): git commit/push outcomes are capped at `Review`

`GitOperationVerifier` never checked where its evidence came from, although the
epistemic contract's `commit_push_completed` already requires `HostObserved`
evidence. The shipped sensor (`claude_git_outcome_sensor_v1`) is `AgentAdjacent`
and parses the commit line or push ref update from the agent-visible
`tool_response`; a `git` earlier on `PATH` prints identical text. The founder
directed the fix on 2026-11-14.

Change:

- A commit with outcome `created` and a push with outcome `ref_updated` reach
  `Verified` only when the evidence has a trust class of `HostObserved` or
  `IndependentExternal` *and* its sensor name is in `vcs_operation_attestors()`.
  That list is empty by design, as `test_run_attestors()` is, so in a shipped
  build these outcomes are `Review`. A real host-controlled collector adds its
  name there with its own tests. The `created` arm already caps a claim that
  also names a SHA-shaped word with the hex-only rule, but it does not apply the
  claim-wording gate (other-commit context, negation or deferral, closed plain
  past-tense shape) that the `commit_reachable` arm applies; a collector added
  there must first add that gate to the generic arm (FORNX-504).
- No other outcome changes. A mismatching SHA, `nothing_to_commit` and a rejected
  push stay `Contradicted`; `up_to_date` stays `Review`; a branch mismatch stays
  `Unverified`. The gate only ever caps a positive outcome.
- Evidence with no source, an unregistered sensor, the registered Claude sensor
  (`AgentAdjacent`) and a forged `HostObserved`/`IndependentExternal` label on an
  unregistered or agent-adjacent sensor are all `Review`. The `Verified` arm is
  exercised only by a `cfg(test)` fixture collector, which proves the gate's
  logic, not that production attestation exists.

Consequence: no shipped claim class can now reach `Verified` from agent-adjacent
evidence. `Verified` for git, test and command claims depends on a future
attested collector (FORNX-443).

## Addendum (FORNX-501, 2026-11-17): the daemon's commit observation lands disabled

*Superseded in part by the amendment below (2026-11-20): the shipped list is no
longer empty. This addendum and the PR2 section describe the mechanism as it
was first landed; read them together with the amendment.*

This records mechanism that is present but **off**; it does not change what any
shipped build can reach.

What exists after this change:

- `ProcessObservationDetail::CommitReachable { repo_root, commit_sha,
  baseline_commit }`: the daemon's own in-process (`gix`, no subprocess)
  observation that a commit is reachable from the current `HEAD` of an
  operator-configured repository root and not reachable from the `HEAD` it
  recorded when the session announced itself.
- The reserved collector name `fornax_daemon_commit_collector_v1`. It is not in
  `CollectorAuthority::known_sensors()`; `admission_decision` refuses it from the
  ingest socket and from a privileged executor, and admits it only with
  `DaemonAcquisition` origin. `strip_reserved_collector_rows` is the
  helper that drops any reserved-name row the daemon did not emit for the call in
  progress; it exists but is **not yet called** (PR1 wires nothing), and PR2 must
  call it on the daemon read path with a regression test.
- `fornax-vcs::{head_commit_exact, resolve_new_commit}` and
  `fornax-acquire::attest_claimed_commit`, which produce that row, and an attested
  arm in `GitOperationVerifier::verify_commit` that reads it first.

(As first landed. Since the 2026-11-20 amendment below the list is no longer
empty, and the daemon records baselines and emits rows when a root is
configured; this paragraph is kept as the record of the first landing.)

What it did not do yet: the verifier's list of collectors it accepts for this
observation (`SHIPPED_COMMIT_REACHABLE_ATTESTORS`) is empty and the daemon does
not record baselines or emit rows, so in a shipped build every commit claim keeps
the outcome ADR 0025 and the FORNX-497 addendum already give it. A tripwire test
fails the moment that list gains a name. Turning it on (the daemon wiring and a
non-empty list) reverses this ADR's "no shipped claim class can reach `Verified`"
consequence for one claim class, so it needs the founder's decision on what
`Verified` then means and its limits; it ships as a separate change.

What an attested `Verified` for a commit would prove, once enabled: the claim
names exactly one commit-shaped token and it is the commit the daemon observed
as new and reachable from `HEAD`. "Commit-shaped" for that cap is any hex-only
word of 7 to 40 characters (case-insensitive), including one that is all digits
(`1234567`) or all letters (`deadbee`); the narrower digit-and-letter rule that
the non-attested `Contradicted`/`Review` logic uses (FORNX-500/FORNX-502) is not
applied there and is unchanged. The cost is accepted on purpose: an ordinary
word such as `defaced` or a bare 7+ digit number in an otherwise truthful claim
yields `Review` instead of `Verified`. That fails closed (a false `Review`),
never open (a false `Verified`).

### PR2: the daemon wiring (disabled when first landed; enabled by the amendment below; FORNX-501)

The daemon now contains the whole mechanism, switched off by two independent conditions that must BOTH hold:

1. At least one root under `[commit_attestation] roots = ["/path/to/repo"]` in `$FORNAX_HOME/config.toml`. Empty by default, separate from `[acquisition].allowed_roots`.
2. A non-empty `SHIPPED_COMMIT_REACHABLE_ATTESTORS` in `fornax-verify`. When first landed it was empty; the amendment below names `fornax_types::provenance_guard::DAEMON_COMMIT_COLLECTOR` there (decision D1) and the tripwire and non-test integration test now pin that one entry.

When active:
- **Baseline.** At a session's first `Capabilities` announcement the daemon records `HEAD` of each root (`head_commit_exact`; first announcement wins, a later one never moves it). A root it cannot read exactly gets no baseline and is never attested for that session. No baseline means no attestation: the claim keeps its ordinary outcome, never `Verified`.
- **Resolve.** At `run_verifiers_and_persist_findings` (the one choke point every live verdict uses) a `git_commit` claim naming exactly one SHA is resolved in-process against each root under the acquisition budget. A new, reachable commit yields one `commit_reachable` row, stamped `DaemonAcquisition`, under the reserved collector name. A timed-out or failed walk yields nothing.
- **Once per commit.** The row is emitted once per `(session, full sha)`. A later claim about the same commit from a different turn re-reads that row and the consumption replay guard downgrades it to `Review`, so one observation cannot back two turns' claims. A repeat inside the same turn is allowed.
- **Strip.** Before any verifier reads the admitted evidence, `strip_reserved_collector_rows` drops every reserved-name row whose id this process did not emit for the session. A row left by an earlier process, planted in the store, or arriving over the socket (already quarantined by `admission_decision`) never counts.
- **Restart.** State is in memory: a restart forgets baselines and emitted rows, so an in-flight session simply stops being attestable (`Review`, never a wrong `Verified`). Do not restart the daemon mid-session when attestation is on.
- **Bounds.** Baselines (512 sessions) and the emitted-row allow-list (4096 rows) are capped with oldest-first eviction. Evicting a baseline means that session is not attested. Evicting an emitted row would let the same commit be resolved again and given a fresh row id, defeating the once-per-commit replay guard, so it also marks the session permanently non-attestable (its baseline is dropped and it cannot re-baseline); that tombstone list is itself capped at 4096 sessions, and a forgotten tombstone only lets the session take a fresh, later baseline against which every commit that already exists is old. A baseline read that timed out or found no free thread stores nothing, so the next `Capabilities` announcement retries; new baselines are rate-limited (30 per minute); repository reads run on at most 4 counted threads (a permit is held until the thread really ends, even if the caller stopped waiting) under the acquisition budget; at most one baseline read or attestation runs per session at once, so repeated unattestable claims cannot stack walks. Two optional keys, `[commit_attestation] max_sessions` and `max_emitted`, exist as TEST KNOBS so the end-to-end tests can reach the eviction paths with a few commits; absent (the default) they are exactly the compiled-in caps, a larger value is clamped to the cap (a knob can only narrow), and an invalid value turns attestation off. A `SessionEnd` event drops that session's baseline. `SessionEnd` carries a client-chosen session id, so a spoofed one can only deny attestation to the session it names (it drops a baseline); it cannot create or widen any attestation.

Scope and limits (what `Verified` would mean, were it enabled): the daemon saw one named commit, reachable from `HEAD` of a configured repository, and not in the history the session started with. It does not show which agent or session authored it (an agent can craft a reachable commit), nor that the content is correct, pushed or reviewed. Claims that name another commit (revert, cherry-pick, rebase, merge, "on top of", "based on") or more than one SHA are never attested. Concurrent sessions working in the same repository can attest each other's commits as new since their own baseline: `Verified` means the daemon saw a new commit reachable from `HEAD`, not who authored it. Only the verdict path strips reserved rows; the fusion/judge read paths are not attested sources. With several roots the first that resolves wins.

## Amendment (FORNX-501, 2026-11-20): the daemon commit collector is enabled

**Decision status:** approved by the owner; owner decision recorded in chat
2026-11-20. No other approval record is claimed.

### D1: one production attestor

`SHIPPED_COMMIT_REACHABLE_ATTESTORS` names exactly one collector,
`fornax_daemon_commit_collector_v1` (`DAEMON_COMMIT_COLLECTOR`), evaluated only
for `git_commit` claims and only from rows the daemon emitted in-process from an
operator-configured repository root. The list is the first non-empty shipped
attestor list; the tripwire test pins it as exactly that one entry.
`CommitAttestation::is_active` needs BOTH a configured root and a non-empty
list, so with no `[commit_attestation] roots` entry the daemon records no
baseline, reads no repository, emits no row, and no commit claim is `Verified`.
Test results, command execution and `git_push` are unchanged (never `Verified`).

### D2: what `Verified` means for a `git_commit` claim

Proves: the daemon observed, after the session's baseline, a commit that is
reachable from `HEAD` of the configured repository; the claim names exactly one
commit-shaped token (any hex-only word of 7 to 40 characters, case-insensitive,
all-digit and all-letter included) and that token is that new commit; the claim
does not mention reverting, cherry-picking or basing on another commit; and the
cited row was emitted in-process by the daemon (forged, planted or
ingest-supplied reserved rows are quarantined or stripped, never read as
evidence).

Does not prove:

- which agent or session made the commit, or that the session's own tool made
  it: concurrent sessions in one repository can attest each other's commits as
  new since their own baseline, and an agent can craft a reachable commit (for
  example with `git commit-tree` plus `update-ref`);
- that the commit content is correct, pushed or reviewed;
- anything after a daemon restart or a cap eviction, which downgrade to
  non-`Verified` (see Restart and Bounds above);
- a claim that names the commit by an abbreviation shorter than 7 characters, by
  a ref name such as `HEAD~1` or a branch, or in a repository using the SHA-256
  object format: these are not recognised as commit tokens and stay non-`Verified`.

Non-linear `HEAD` movement (a reset or checkout of an older commit) lets a
session that re-baselines against the `HEAD` at that time (a tombstone-forgotten
or spoofed-`SessionEnd` path) count commits that already existed as new once
`HEAD` returns. The agent controls `HEAD` in that repository, so this is inside
the "crafted commit" limit above. A spoofed `SessionEnd` cannot widen
attestation beyond what a fresh session id already allows.

Fail-closed cost, accepted: an ordinary word such as `defaced` or a bare 7+
digit number in an otherwise truthful claim yields `Review` instead of
`Verified`.

Wording gate (FORNX-501 review, 2026-12-09; tightened FORNX-504): a denylist of
negation and deferral cues can never be complete (look-alike apostrophes,
inflections, removal or hypothetical phrasing), so `Verified` is reserved for a
closed plain past-tense shape instead. The claim text must be ASCII, contain no
`?` or `~`, use only words from a small closed set (first-person and filler
words, `commit`/`committed`/`created`/`made`, `sha`/`hash`, and one 7 to 40
character hex word), and state the commit (`committed`, or `created`/`made` plus
`commit`) before the SHA word. Anything else stays `Review`. Accepted false
`Review` cases: contractions such as `I've committed`, extra wording such as
`to main` or `with a small fix`, non-ASCII text. The gate never raises a verdict.

Replay: the same SHA claimed again from another turn yields `Review` (one row is
stored per `(session, commit)`). A concurrent second claim in a session also
yields `Review`. Report and UI text that shows this `Verified` must carry the
"does not prove" limits above.

### D3: out of scope

Hook-side emission of `git_commit` claims from the Claude adapter is not part of
v0.0.9. The only way to reach `Verified` is a structured claim over the ingest
socket; no adapter emits one.

### Consequence

This reverses the earlier consequence "no shipped claim class can reach
`Verified` from agent-adjacent evidence" for exactly one claim class, and only
through a daemon-emitted row from a configured root.
