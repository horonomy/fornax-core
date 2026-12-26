import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_cli_daemon_contract as c

DAEMON = '''
        .route("/api/status", get(api_status))
        .route("/api/fusion", get(api_fusion))
        .route("/api/acquire-evidence", post(api_acquire))
struct StatusQuery {
    session: Option<String>,
}
struct FusionQuery {
    claim: String,
    session: String,
    #[serde(default)]
    risk: Option<String>,
}
struct AcquireQuery {
    claim: String,
}
async fn api_status(
    State(s): State<AppState>,
    Query(q): Query<StatusQuery>,
) -> Json<Value> {
}
async fn api_fusion(
    Query(q): Query<FusionQuery>,
) -> Json<Value> {
}
async fn api_acquire(
    Query(q): Query<AcquireQuery>,
) -> Json<Value> {
}
'''

OK_CLI = '''
fetch_json(&format!("{}/api/status", base_url())).await
let u = format!("{}/api/fusion?claim={}&session={}", b, claim, session);
fetch_json(&u).await
let p = format!("{}/api/acquire-evidence?claim={}", b, claim);
post_json(&p).await
'''


class Contract(unittest.TestCase):
    def test_consistent_client_and_daemon_have_no_problems(self):
        self.assertEqual(c.check(DAEMON, OK_CLI), [])

    def test_parsers(self):
        self.assertEqual(c.daemon_routes(DAEMON)["/api/acquire-evidence"], ("post", "api_acquire"))
        self.assertEqual(c.struct_fields(DAEMON, "FusionQuery"), {"claim": True, "session": True, "risk": False})
        self.assertEqual(c.struct_fields(DAEMON, "StatusQuery"), {"session": False})
        self.assertEqual([x["method"] for x in c.client_calls(OK_CLI)], ["get", "get", "post"])

    def test_client_using_the_wrong_method_is_reported(self):
        cli = OK_CLI.replace("post_json(&p)", "fetch_json(&p)")
        self.assertEqual(c.check(DAEMON, cli), ["/api/acquire-evidence: client uses GET but the daemon route is POST"])
        cli = OK_CLI.replace("fetch_json(&u)", "post_json(&u)")
        self.assertIn("/api/fusion: client uses POST but the daemon route is GET", c.check(DAEMON, cli))

    def test_client_calling_an_unknown_path_is_reported(self):
        cli = OK_CLI + '\nlet q = format!("{}/api/fusionn?claim={}", b, claim);\nfetch_json(&q)\n'
        self.assertEqual(c.check(DAEMON, cli), ["/api/fusionn: client calls a path the daemon has no route for"])

    def test_renamed_query_parameter_is_reported_both_ways(self):
        cli = OK_CLI.replace("claim={}&session={}", "claim_id={}&session={}")
        found = c.check(DAEMON, cli)
        self.assertIn("/api/fusion: client sends 'claim_id' which FusionQuery does not accept", found)
        self.assertIn("/api/fusion: required field 'claim' of FusionQuery is not sent by the client", found)

    def test_optional_fields_may_be_omitted_but_unknown_ones_may_not(self):
        self.assertEqual(c.check(DAEMON, OK_CLI), [])  # risk omitted
        cli = OK_CLI.replace("session={}", "session={}&risk={}&extra={}")
        self.assertEqual(c.check(DAEMON, cli), ["/api/fusion: client sends 'extra' which FusionQuery does not accept"])

    def test_a_daemon_side_rename_is_caught_too(self):
        daemon = DAEMON.replace("    claim: String,\n    session: String,", "    claim_id: String,\n    session: String,")
        self.assertTrue(any("claim_id" in p or "'claim'" in p for p in c.check(daemon, OK_CLI)))

    def test_routes_without_a_client_call_are_listed(self):
        self.assertEqual(c.uncovered_routes(DAEMON, OK_CLI.replace("post_json(&p)", "x")), [])
        self.assertEqual(c.uncovered_routes(DAEMON + '\n.route("/api/reverify", post(h))', OK_CLI), ["/api/reverify"])

    def test_the_real_cli_and_daemon_agree_and_the_only_unreached_route_is_reverify(self):
        daemon, cli = c.load(Path(__file__).resolve().parent.parent)
        self.assertEqual(c.check(daemon, cli), [])
        self.assertGreaterEqual(len(c.client_calls(cli)), 16)
        self.assertEqual(c.uncovered_routes(daemon, cli), ["/api/reverify"])  # dashboard-only; needs a live daemon


if __name__ == "__main__":
    unittest.main()
