#!/usr/bin/env bats
# Tests for scripts/release-readiness.sh (FORNX-516 FX04-T02 / FX04-T03 offline part).
#
# Fixture mode only: --evidence-dir and --repo-fixture-dir replace Jira and `gh api`, so no network,
# GitHub, Jira or git remote is touched. Every case runs the real production script.
#
# NOT covered here (needs a policy decision or a workflow change, see FORNX-516 notes):
#   - empty/partial `applies_to_repos` rejection (FX04-T02 steps 1 and 4), and
#   - CI check status of the pinned commit (FX04-T03): the script has no such input today.
# The first is recorded below as a skipped POLICY-PENDING test plus a test that pins today's behavior.

setup() {
  SCRIPT="${BATS_TEST_DIRNAME}/../../scripts/release-readiness.sh"
  D="$(mktemp -d)"
  mkdir -p "$D/ev" "$D/repo"
  CORE_SHA="aaaaaaa1111111111111111111111111111111aa"
  CLOUD_SHA="bbbbbbb2222222222222222222222222222222bb"
  printf '{"commit_exists":true,"compare_status":"identical"}' >"$D/repo/horonomy__fornax-core.json"
  printf '{"commit_exists":true,"compare_status":"behind"}' >"$D/repo/horonomy__fornax-cloud.json"
  write_manifest '["fornax-core","fornax-cloud"]' "$CORE_SHA" "$CLOUD_SHA"
  for gate_key in QA-1 SEC-1 DOC-1 STG-1; do
    write_ticket "$gate_key" "done" "Done" "Signed off v0.0.9 core ${CORE_SHA:0:7} cloud ${CLOUD_SHA:0:7}"
  done
}

teardown() { rm -rf "$D"; }

# write_manifest <applies_to_repos json> <core sha> <cloud sha>
write_manifest() {
  cat >"$D/manifest.json" <<JSON
{"version":"v0.0.9","repos":[
 {"owner":"horonomy","name":"fornax-core","sha":"$2","publishes_artifact":false},
 {"owner":"horonomy","name":"fornax-cloud","sha":"$3","publishes_artifact":false}],
 "evidence":[
 {"gate":"qa","jira_key":"QA-1","applies_to_repos":$1},
 {"gate":"security","jira_key":"SEC-1","applies_to_repos":$1},
 {"gate":"docs","jira_key":"DOC-1","applies_to_repos":$1},
 {"gate":"stage","jira_key":"STG-1","applies_to_repos":$1}]}
JSON
}

# write_ticket <key> <status_category> <status_name> <text>
write_ticket() {
  jq -n --arg k "$1" --arg c "$2" --arg n "$3" --arg t "$4" \
    '{key:$k,exists:true,status_category:$c,status_name:$n,text:$t}' >"$D/ev/$1.json"
}

run_gate() {
  run "$SCRIPT" "$D/manifest.json" --evidence-dir "$D/ev" --repo-fixture-dir "$D/repo" \
    --this-repo-owner horonomy --this-repo-name fornax-core
}

check_status() { jq -r --arg n "$1" '.checks[] | select(.name == $n) | .status' <<<"$output"; }
check_detail() { jq -r --arg n "$1" '.checks[] | select(.name == $n) | .detail' <<<"$output"; }

@test "bound sign-off naming both candidate SHAs passes" {
  run_gate
  [ "$status" -eq 0 ]
  [ "$(jq -r .ready <<<"$output")" = "true" ]
  [ "$(check_status evidence.qa.QA-1.candidate_reference)" = "pass" ]
}

@test "changing the candidate commit makes the old sign-off fail and names the repo" {
  write_manifest '["fornax-core","fornax-cloud"]' "ccccccc3333333333333333333333333333333cc" "$CLOUD_SHA"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(jq -r .ready <<<"$output")" = "false" ]
  [ "$(check_status evidence.qa.QA-1.candidate_reference)" = "fail" ]
  [[ "$(check_detail evidence.qa.QA-1.candidate_reference)" == *"fornax-core (expected sha prefix ccccccc)"* ]]
}

@test "a sign-off that names only one of the bound repos fails for the other" {
  write_ticket QA-1 done Done "Signed off v0.0.9 core ${CORE_SHA:0:7} only"
  run_gate
  [ "$status" -eq 1 ]
  [[ "$(check_detail evidence.qa.QA-1.candidate_reference)" == *"fornax-cloud (expected sha prefix bbbbbbb)"* ]]
  [ "$(check_status evidence.security.SEC-1.candidate_reference)" = "pass" ]
}

@test "binding to a repo that is not in the manifest fails" {
  write_manifest '["fornax-core","fornax-ghost"]' "$CORE_SHA" "$CLOUD_SHA"
  run_gate
  [ "$status" -eq 1 ]
  [[ "$(check_detail evidence.qa.QA-1.candidate_reference)" == *"fornax-ghost (unknown repo in manifest)"* ]]
}

@test "a ticket that is not Done fails the gate" {
  write_ticket SEC-1 indeterminate "In Progress" "v0.0.9 ${CORE_SHA:0:7} ${CLOUD_SHA:0:7}"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(check_status evidence.security.SEC-1.done)" = "fail" ]
}

@test "a recorded BLOCK verdict fails even when the ticket is Done and bound" {
  write_ticket QA-1 done Done "Verdict: BLOCK v0.0.9 ${CORE_SHA:0:7} ${CLOUD_SHA:0:7}"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(check_status evidence.qa.QA-1.not_blocked)" = "fail" ]
}

@test "a missing evidence ticket fails closed" {
  rm "$D/ev/STG-1.json"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(check_status evidence.stage.STG-1.exists)" = "fail" ]
}

@test "a missing required gate fails the presence check" {
  jq 'del(.evidence[] | select(.gate == "docs"))' "$D/manifest.json" >"$D/m2.json" && mv "$D/m2.json" "$D/manifest.json"
  run_gate
  [ "$status" -eq 1 ]
  [[ "$(check_detail manifest.gates.presence)" == *"docs"* ]]
}

@test "a pinned commit that is not an ancestor of main fails; a missing commit fails" {
  printf '{"commit_exists":true,"compare_status":"diverged"}' >"$D/repo/horonomy__fornax-core.json"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(check_status repo.horonomy/fornax-core.sha_on_main)" = "fail" ]
  printf '{"commit_exists":false,"compare_status":"error"}' >"$D/repo/horonomy__fornax-core.json"
  run_gate
  [ "$status" -eq 1 ]
  [ "$(check_status repo.horonomy/fornax-core.sha_exists)" = "fail" ]
}

@test "EXISTING BEHAVIOR (FX04-I02): empty applies_to_repos is satisfied by the version string alone" {
  write_manifest '[]' "ccccccc3333333333333333333333333333333cc" "$CLOUD_SHA"
  for k in QA-1 SEC-1 DOC-1 STG-1; do write_ticket "$k" done Done "Approved v0.0.9"; done
  run_gate
  # Pins today's weakness: a different commit passes on version text alone. If this test starts failing the
  # gate was tightened; replace it with the POLICY-PENDING test below.
  [ "$status" -eq 0 ]
  [ "$(check_status evidence.qa.QA-1.candidate_reference)" = "pass" ]
}

@test "POLICY PENDING (FX04-T02 steps 1 and 4): empty or one-repo applies_to_repos must fail" {
  skip "POLICY PENDING: requiring per-repo sign-off coverage tightens the release gate (FORNX-516 excludes new gates)"
}

@test "POLICY PENDING (FX04-T03): the gate must reject a pinned commit whose required checks failed, skipped or are absent" {
  skip "POLICY PENDING: release-readiness.sh takes no check-status input today; adding one is a gate change"
}
