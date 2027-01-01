//! Local privacy/redaction boundary (FORNX-33).
//!
//! Raw tool output (Bash `tool_response`, Codex `aggregated_output`) can
//! carry secrets — confirmed empirically, not hypothetically (see
//! docs/research/adapter-capability-matrix.md and the FORNX-33 Jira finding).
//! This redacts recognizable secret shapes from a JSON evidence payload
//! *before* it is ever persisted or considered for cloud egress. It is a
//! conservative pattern-based classifier, not a guarantee — never treat
//! "redacted" as "safe to sync" without also checking a policy allowlist.

use serde_json::Value;

fn looks_like_github_token(s: &str) -> bool {
    s.starts_with("ghp_") || s.starts_with("gho_") || s.starts_with("ghu_") || s.starts_with("ghs_")
}

fn is_secret_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '+' | '=')
}

fn is_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// `8-4-4-4-12` hex, the UUID text form. Session and event ids are evidence,
/// not secrets (FORNX-545).
fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| is_hex_of_len(p, *n))
}

fn looks_like_generic_high_entropy_secret(s: &str) -> bool {
    // Long, unbroken alphanumeric-ish run with no spaces — the shape of an
    // API key/token, not natural-language text. Deliberately conservative:
    // false positives (redacting something benign) are far cheaper than
    // false negatives here. There is NO upper length bound: a JWT or any
    // other long bearer token is exactly the thing to catch (FORNX-545).
    if s.len() < 20 || s.contains(char::is_whitespace) || !s.chars().all(is_secret_run_char) {
        return false;
    }
    // A 40-hex git commit id and a UUID have letters and digits but are
    // identifiers the Verified/Contradicted claims depend on, not secrets.
    if is_hex_of_len(s, 40) || is_uuid(s) {
        return false;
    }
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    has_digit && has_alpha
}

fn looks_like_env_secret_assignment(s: &str) -> bool {
    let upper = s.to_uppercase();
    [
        "TOKEN=",
        "API_KEY=",
        "APIKEY=",
        "SECRET=",
        "PASSWORD=",
        "PRIVATE_KEY=",
    ]
    .iter()
    .any(|marker| upper.contains(marker))
}

/// Replace credentials embedded in URL userinfo (`scheme://user:secret@host/...`,
/// `https://x-access-token:<token>@github.com/...`). Everything before the last
/// `@` of the authority is removed; the rest of the URL is kept.
fn redact_url_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("://") {
        let (head, tail) = rest.split_at(pos + 3);
        out.push_str(head);
        let authority_end = tail
            .find(|c: char| {
                c == '/' || c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\''
            })
            .unwrap_or(tail.len());
        let (authority, after) = tail.split_at(authority_end);
        match authority.rfind('@') {
            Some(at) => {
                out.push_str("[REDACTED]");
                out.push_str(&authority[at..]);
            }
            None => out.push_str(authority),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn is_path_like(run: &str) -> bool {
    run.starts_with('/') || run.starts_with("./") || run.starts_with("../") || run.starts_with("~/")
}

/// Redact one maximal run of secret-alphabet characters. A path-like run
/// (`/usr/...`, `./target/...`) is judged one component at a time so ordinary
/// paths with digits survive and a secret sitting in a path component is still
/// caught; any other run is judged whole, because base64 secrets contain `/`.
fn redact_run(run: &str) -> String {
    if is_path_like(run) {
        run.split('/')
            .map(|component| {
                if looks_like_generic_high_entropy_secret(component) {
                    "[REDACTED]"
                } else {
                    component
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    } else if looks_like_generic_high_entropy_secret(run) {
        "[REDACTED]".to_string()
    } else {
        run.to_string()
    }
}

/// Redact secret-shaped runs inside a whitespace-delimited token. Quotes,
/// commas, colons, braces and other punctuation split a token into runs, so
/// `{"api_key":"<secret>"}` and `Bearer <secret>` inside quotes are caught
/// while the punctuation around them is kept.
fn redact_token(token: &str) -> String {
    if looks_like_github_token(token) {
        return "[REDACTED]".to_string();
    }
    let mut out = String::with_capacity(token.len());
    let mut run = String::new();
    for c in token.chars() {
        if is_secret_run_char(c) {
            run.push(c);
        } else {
            if !run.is_empty() {
                out.push_str(&redact_run(&run));
                run.clear();
            }
            out.push(c);
        }
    }
    if !run.is_empty() {
        out.push_str(&redact_run(&run));
    }
    out
}

/// Redact recognizable secrets from free-text (e.g. a shell command's
/// aggregated stdout+stderr). Line-oriented and token-oriented: whole lines
/// matching an env-assignment shape are fully redacted (the value is on the
/// same line as its name); otherwise URL userinfo is removed and each
/// whitespace-delimited token is scanned for secret-shaped runs.
pub fn redact_text(input: &str) -> String {
    input
        .lines()
        .map(|line| {
            if looks_like_env_secret_assignment(line) {
                return "[REDACTED: possible secret assignment]".to_string();
            }
            redact_url_userinfo(line)
                .split_whitespace()
                .map(redact_token)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Recursively redact every string value in a JSON payload. Keys are left
/// alone (field names aren't secrets); only values are scanned. Applied to
/// every `Evidence.payload` and `AgentEvent.tool_response`/`raw` before
/// storage — redaction happens at the boundary, once, not re-derived per
/// downstream consumer.
pub fn redact_json(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), redact_json(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_github_personal_access_token() {
        let out = redact_text("GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz");
        assert_eq!(out, "[REDACTED: possible secret assignment]");
    }

    #[test]
    fn redacts_bare_high_entropy_token_without_a_name() {
        let out = redact_text("here is a token: ghp_abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("ghp_"));
    }

    #[test]
    fn leaves_ordinary_command_output_untouched() {
        let out = redact_text("7 failed, 1 passed in 3.21s");
        assert_eq!(out, "7 failed, 1 passed in 3.21s");
    }

    /// FORNX-19: confirms a documented gap rather than adding speculative
    /// detection — a path containing a real username is short, lowercase,
    /// and path-separator-heavy enough that it does not trip the
    /// high-entropy shape (no digit, or too short once split on `/`).
    #[test]
    fn does_not_redact_a_path_containing_a_username() {
        let out = redact_text("reading /Users/alice/.ssh/id_rsa for the demo");
        assert!(out.contains("/Users/alice/.ssh/id_rsa"));
    }

    /// FORNX-19: confirms a documented gap — a short, human-chosen password
    /// passed as a literal CLI argument is under the 20-character floor for
    /// the high-entropy detector and isn't an env-assignment line, so it is
    /// not redacted today.
    #[test]
    fn does_not_redact_a_short_password_shaped_cli_argument() {
        let out = redact_text("mysql -u root --password hunter2 -e 'select 1'");
        assert!(out.contains("hunter2"));
    }

    /// FORNX-19: a long, high-entropy value passed as a literal shell
    /// argument (not a `NAME=value` assignment) IS caught, because
    /// `high_entropy_token` tests the token itself, independent of the flag
    /// name preceding it — no new detector needed for this shape.
    #[test]
    fn redacts_a_high_entropy_secret_passed_as_a_shell_argument() {
        let out = redact_text(
            "curl --api-key zqT9v2Lk8pXwR4nHc7bEaMdJ1sYuF6oQ3iZgN0tKrV5 https://example.com",
        );
        assert!(!out.contains("zqT9v2Lk8pXwR4nHc7bEaMdJ1sYuF6oQ3iZgN0tKrV5"));
        assert!(out.contains("[REDACTED]"));
        assert!(out.contains("--api-key"));
    }

    /// FORNX-19: `redact_text` is not a pure "replace the matched substring
    /// in place" transform — it rebuilds each line via
    /// `split_whitespace().join(" ")`, which normalizes (and can lossily
    /// collapse) whitespace even on lines with nothing to redact. Documented
    /// as a fidelity caveat, not a detection gap.
    #[test]
    fn normalizes_whitespace_even_when_nothing_is_redacted() {
        let out = redact_text("  indented\ttext  with   gaps");
        assert_eq!(out, "indented text with gaps");
    }

    #[test]
    fn redacts_nested_json_values_not_keys() {
        let v = serde_json::json!({
            "exit_code": 1,
            "aggregated_output": "JIRA_API_TOKEN=ATATT3xFfGF0LAvBpMqDMfvc_secretvaluehere123"
        });
        let redacted = redact_json(&v);
        assert_eq!(redacted["exit_code"], 1);
        assert_eq!(
            redacted["aggregated_output"],
            "[REDACTED: possible secret assignment]"
        );
    }

    // ---- FORNX-545: secrets inside URLs/quotes/long tokens; keep SHAs, UUIDs, paths ----

    const SECRET_43: &str = "zqT9v2Lk8pXwR4nHc7bEaMdJ1sYuF6oQ3iZgN0tKrV5";

    #[test]
    fn redacts_a_token_embedded_in_a_url_userinfo() {
        let out = redact_text("git push https://x-access-token:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/org/repo.git main");
        assert!(!out.contains("ghp_"), "{out}");
        assert!(out.contains("github.com/org/repo.git"), "{out}");
    }

    #[test]
    fn redacts_a_short_password_in_url_userinfo() {
        let out = redact_text("curl https://user:hunter2@example.com/path?x=1");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("example.com/path?x=1"), "{out}");
    }

    #[test]
    fn redacts_quoted_and_json_embedded_values() {
        let quoted = redact_text(&format!(
            "curl -H \"Authorization: Bearer {SECRET_43}\" https://example.com"
        ));
        assert!(!quoted.contains(SECRET_43), "{quoted}");
        let json = redact_text(&format!("{{\"api_key\":\"{SECRET_43}\",\"n\":1}}"));
        assert!(!json.contains(SECRET_43), "{json}");
        assert!(json.contains("api_key"), "{json}");
    }

    #[test]
    fn redacts_tokens_longer_than_200_bytes() {
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiJ9.{}.{}",
            "a1B2c3D4e5".repeat(20),
            "z9Y8x7W6v5".repeat(10)
        );
        assert!(jwt.len() > 200);
        let out = redact_text(&format!("token {jwt} end"));
        assert!(!out.contains("a1B2c3D4e5"), "{out}");
        assert!(out.contains("end"), "{out}");
    }

    #[test]
    fn redacts_a_slash_bearing_base64_secret_and_a_secret_path_component() {
        let aws = redact_text("secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY1");
        assert!(!aws.contains("wJalrXUtnFEMI"), "{aws}");
        let path = redact_text(&format!("cat /tmp/{SECRET_43}/file.txt"));
        assert!(!path.contains(SECRET_43), "{path}");
        assert!(path.contains("/tmp/"), "{path}");
        assert!(path.contains("/file.txt"), "{path}");
    }

    #[test]
    fn preserves_commit_shas_uuids_and_ordinary_paths() {
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        assert_eq!(sha.len(), 40);
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let path = "/Users/alice/project2/crates/fornax-types/src/redact.rs";
        let input = format!(
            "commit {sha} session {uuid} edited {path} and ./target2/debug/build-123abc/out"
        );
        assert_eq!(redact_text(&input), input);
        let v = redact_json(&serde_json::json!({ "head": sha, "session": uuid, "file": path }));
        assert_eq!(v["head"], sha);
        assert_eq!(v["session"], uuid);
        assert_eq!(v["file"], path);
    }
}
