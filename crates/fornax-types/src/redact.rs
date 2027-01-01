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

fn looks_like_generic_high_entropy_secret(s: &str, exempt_ids: bool) -> bool {
    // Long, unbroken alphanumeric-ish run with no spaces — the shape of an
    // API key/token, not natural-language text. Deliberately conservative:
    // false positives (redacting something benign) are far cheaper than
    // false negatives here. There is NO upper length bound: a JWT or any
    // other long bearer token is exactly the thing to catch (FORNX-545).
    if s.len() < 20 || s.contains(char::is_whitespace) || !s.chars().all(is_secret_run_char) {
        return false;
    }
    // A 40-hex git commit id and a UUID have letters and digits but are
    // identifiers the Verified/Contradicted claims depend on, not secrets --
    // unless they sit in a credential context (`exempt_ids == false`).
    if exempt_ids && (is_hex_of_len(s, 40) || is_uuid(s)) {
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
const MAX_USERINFO_SCAN: usize = 512;

/// Schemes whose URLs carry `user:password@host` far more often than `host:port/path@x`.
fn url_scheme_bears_credentials(head: &str) -> bool {
    let before = head.strip_suffix("://").unwrap_or(head);
    let scheme: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        scheme.as_str(),
        "redis"
            | "rediss"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "mariadb"
            | "mongodb"
            | "mongodb+srv"
            | "amqp"
            | "amqps"
            | "ftp"
            | "ftps"
            | "sftp"
            | "smtp"
            | "smtps"
    )
}

fn floor_char_boundary(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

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
        // `user:secret` before the first '@' means a password may follow that itself contains
        // `/`, `?`, `#`, quotes or another '@', ending the "strict" authority early. Then the
        // userinfo runs to the LAST '@' of the whitespace-delimited token (fail closed). `git@host`
        // (no ':' before the '@') and a legitimate '@' in a path (`/@scope/pkg`) are left alone.
        let userinfo_has_password = match authority.find('@') {
            Some(first_at) => authority[..first_at].contains(':'),
            None => {
                let credential_scheme = url_scheme_bears_credentials(head);
                !authority.starts_with('[')
                    && authority.rsplit_once(':').is_some_and(|(_, port)| {
                        port.is_empty()
                            || !port.chars().all(|c| c.is_ascii_digit())
                            // `scheme://user:123/x@host`: for database/broker/file-transfer
                            // schemes a numeric "port" followed by a later '@' is a password.
                            || credential_scheme
                    })
            }
        };
        if userinfo_has_password {
            // Bounded scan (a password longer than this is not scanned past): keeps the cost per
            // `://` constant so adversarial input cannot make redaction quadratic.
            let limit = floor_char_boundary(tail, MAX_USERINFO_SCAN);
            let token_end = tail[..limit].find(char::is_whitespace).unwrap_or(limit);
            if let Some(at) = tail[..token_end].rfind('@') {
                out.push_str("[REDACTED]");
                out.push_str(&tail[at..token_end]);
                rest = &tail[token_end..];
                continue;
            }
        }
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

/// Roots of ordinary filesystem paths. A bare leading `/` is NOT enough to call
/// a run a path: a base64 secret can start with `/` too, so an unknown root is
/// judged by `looks_like_slashed_base64` first (fail closed).
const PATH_ROOTS: &[&str] = &[
    "usr",
    "Users",
    "home",
    "tmp",
    "var",
    "etc",
    "opt",
    "private",
    "mnt",
    "Volumes",
    "srv",
    "root",
    "bin",
    "sbin",
    "lib",
    "lib64",
    "proc",
    "sys",
    "dev",
    "run",
    "workspace",
    "app",
    "data",
    "Library",
    "Applications",
    "nix",
    "snap",
];

fn is_path_like(run: &str) -> bool {
    if run.starts_with("./") || run.starts_with("../") || run.starts_with("~/") {
        return true;
    }
    match run.strip_prefix('/') {
        Some(rest) => {
            let root = rest.split('/').next().unwrap_or("");
            PATH_ROOTS.contains(&root)
        }
        None => false,
    }
}

/// A run that can only be base64 (no `.`, `-`, `_`) with mixed case and a
/// digit: the shape of an AWS-style secret, which may legitimately contain `/`.
fn looks_like_slashed_base64(run: &str) -> bool {
    run.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        && run.chars().any(|c| c.is_ascii_uppercase())
        && run.chars().any(|c| c.is_ascii_lowercase())
        && run.chars().any(|c| c.is_ascii_digit())
}

/// A name, not a secret: every `-`/`_`/`.` piece is a commit id, a UUID, digits, lowercase
/// letters, or a very short (<= 5) piece, as in `0001-pr-governance-migration.md`,
/// `<sha>..<sha>`, `<sha>.patch` or `rollout-2026-10-15T12-00-00-<uuid>.jsonl`. A base64url token
/// (random mixed-case pieces joined by `-`/`_`) and a hyphenated random secret such as
/// `abcd1234-efgh5678-ijkl9012` are not name-like.
fn is_name_like(text: &str, exempt_ids: bool) -> bool {
    let masked;
    let text = if exempt_ids && text.is_ascii() {
        masked = mask_embedded_uuids(text);
        masked.as_str()
    } else {
        text
    };
    // At most two short pieces may mix letters and digits (`15T12` in a timestamp, `v0`): a grouped
    // product-style key (`AB12C-DE34F-GH56J-...`, `a1b2-c3d4-e5f6-...`) has many.
    let mut mixed_short = 0;
    let name_like = text.split(['-', '_', '.', '+']).all(|piece| {
        let mixed = piece.chars().any(|c| c.is_ascii_digit())
            && piece.chars().any(|c| c.is_ascii_alphabetic());
        if piece.len() <= 5 {
            if mixed {
                mixed_short += 1;
            }
            return true;
        }
        (exempt_ids && (is_hex_of_len(piece, 40) || is_uuid(piece)))
            || piece.chars().all(|c| c.is_ascii_digit())
            || piece.chars().all(|c| c.is_ascii_lowercase())
    });
    name_like && mixed_short <= 2
}

/// Replace a UUID that sits between separators (`...-<uuid>.jsonl`) with a short placeholder,
/// because its own hyphens would otherwise split it into 8-hex pieces. ASCII only.
fn mask_embedded_uuids(text: &str) -> String {
    let bytes = text.as_bytes();
    let boundary = |b: u8| matches!(b, b'-' | b'_' | b'.');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_start = i == 0 || boundary(bytes[i - 1]);
        if at_start
            && i + 36 <= bytes.len()
            && is_uuid(&text[i..i + 36])
            && (i + 36 == bytes.len() || boundary(bytes[i + 36]))
        {
            out.push('x');
            i += 36;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// A secret-shaped run/component is redacted unless it is clearly a name.
fn is_secret_and_not_a_name(text: &str, exempt_ids: bool) -> bool {
    looks_like_generic_high_entropy_secret(text, exempt_ids) && !is_name_like(text, exempt_ids)
}

/// Redact one maximal run of secret-alphabet characters. URL remainders
/// (`//host/path`), known-root and relative paths are judged one `/`-component at
/// a time so ordinary URLs and paths with digits survive and a secret sitting in
/// a component is still caught; any other run containing `/` is judged whole only
/// when it is shaped like slashed base64, and per component otherwise.
/// The value of a `NAME=value` run; the run itself when it has no identifier-shaped name side.
fn assigned_value(run: &str) -> &str {
    match run.split_once('=') {
        Some((name, value))
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) =>
        {
            value
        }
        _ => run,
    }
}

fn redact_run(run: &str, exempt_ids: bool) -> String {
    // In a credential context (`secret_key=<v>`, `Bearer <v>`) the whole run is judged first: a
    // slash-bearing secret must not escape through per-component judging.
    if !exempt_ids
        && (looks_like_slashed_base64(assigned_value(run.trim_start_matches('/')))
            || !(run.starts_with("//") || is_path_like(assigned_value(run))))
        && looks_like_generic_high_entropy_secret(run, false)
    {
        return "[REDACTED]".to_string();
    }
    let per_component = run.starts_with("//")
        || is_path_like(run)
        || (run.contains('/') && !looks_like_slashed_base64(run));
    if per_component {
        let mut after_credential_component = false;
        run.split('/')
            .map(|component| {
                let ids_exempt = exempt_ids && !after_credential_component;
                after_credential_component = names_a_credential(component);
                if is_secret_and_not_a_name(component, ids_exempt) {
                    "[REDACTED]"
                } else {
                    component
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    } else if is_secret_and_not_a_name(run, exempt_ids) {
        "[REDACTED]".to_string()
    } else {
        run.to_string()
    }
}

const CREDENTIAL_SEGMENTS: &[&str] = &[
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwd",
    "pwd",
    "bearer",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "cookie",
    "key",
    "keys",
    "apikey",
    "pat",
    "reset",
    "invite",
    "magic",
    "otp",
];

/// Whether a word (a preceding token, or the text before a value inside a token
/// such as `"api_key":"`) names a credential. Matching is per alphanumeric
/// segment, so `api_key`, `--api-key` and `GITHUB_TOKEN` match while `monkey`,
/// `author` and `session_id` do not. In a credential context even a 40-hex or
/// UUID value is treated as a secret.
fn names_a_credential(word: &str) -> bool {
    // Break camelCase (`accessKey` -> access, Key) as well as non-alphanumerics.
    let mut spaced = String::with_capacity(word.len() + 4);
    let mut previous_lower = false;
    for c in word.chars() {
        if c.is_ascii_uppercase() && previous_lower {
            spaced.push(' ');
        }
        previous_lower = c.is_ascii_lowercase();
        spaced.push(c);
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .any(|segment| {
            CREDENTIAL_SEGMENTS.contains(&segment.as_str())
                || [
                    "token",
                    "secret",
                    "password",
                    "apikey",
                    "accesskey",
                    "secretkey",
                    "privatekey",
                ]
                .iter()
                .any(|suffix| segment.ends_with(suffix))
                || ["authkey", "signingkey", "encryptionkey", "masterkey"]
                    .iter()
                    .any(|suffix| segment.ends_with(suffix))
        })
}

/// `NAME=value` / `"name":"value"` / `--flag=value`: does the part before the first `=` or `:` name
/// a credential? A token with no assignment has no name side.
fn token_names_credential(token: &str) -> bool {
    // Every `=`/`:` in the token ends a name: in compact JSON (`{"id":1,"access_token":"<v>"}`)
    // the credential key is not the first one. The name is the identifier run just before the
    // separator.
    token
        .match_indices(['=', ':'])
        .any(|(pos, _)| names_a_credential(trailing_name(&token[..pos])))
}

/// The identifier run at the end of `text`, ignoring closing quotes and brackets.
fn trailing_name(text: &str) -> &str {
    let text = text.trim_end_matches(['"', '\'', '`', ']', ')']);
    let start = text
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .last()
        .map_or(text.len(), |(i, _)| i);
    &text[start..]
}

/// A 64-hex SHA-256 digest with positive digest context (`sha256:<hex>`, `sha256-<hex>`,
/// `image@sha256:<hex>`). A bare 64-hex run stays redacted.
fn is_labelled_digest(out_so_far: &str, run: &str, exempt_ids: bool) -> bool {
    if !exempt_ids {
        return false;
    }
    // Only the last 7 bytes are inspected, so this stays O(1) per run.
    let bytes = out_so_far.as_bytes();
    let labelled = bytes.len() >= 7 && {
        let tail = &bytes[bytes.len() - 7..];
        tail.eq_ignore_ascii_case(b"sha256:") || tail.eq_ignore_ascii_case(b"sha256-")
    };
    (labelled && is_hex_of_len(run, 64))
        || (run.len() == 71
            && run.is_char_boundary(7)
            && run[..7].eq_ignore_ascii_case("sha256-")
            && is_hex_of_len(&run[7..], 64))
}

/// Bare words that are ordinary English/command words as often as credential labels
/// (`git reset <sha>`, `cd auth <sha>`); they set credential context only with a flag or `=`/`:`.
fn is_ambiguous_credential_word(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "reset" | "auth" | "key" | "keys" | "magic" | "invite" | "otp" | "pat" | "login"
    )
}

/// Redact secret-shaped runs inside a whitespace-delimited token. Quotes,
/// commas, colons, braces and other punctuation split a token into runs, so
/// `{"api_key":"<secret>"}` and `Bearer <secret>` inside quotes are caught
/// while the punctuation around them is kept.
fn redact_token(token: &str, exempt_ids: bool) -> String {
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
                if is_labelled_digest(&out, &run, exempt_ids) {
                    out.push_str(&run);
                } else {
                    out.push_str(&redact_run(&run, exempt_ids));
                }
                run.clear();
            }
            out.push(c);
        }
    }
    if !run.is_empty() {
        if is_labelled_digest(&out, &run, exempt_ids) {
            out.push_str(&run);
        } else {
            out.push_str(&redact_run(&run, exempt_ids));
        }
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
            let mut previous_names_credential = false;
            let mut previous_ambiguous_credential = false;
            redact_url_userinfo(line)
                .split_whitespace()
                .map(|token| {
                    // Credential context: the previous token (`Bearer <v>`, `--api-key <v>`) or the NAME
                    // side of this token (`"api_key":"<v>"`, `token=<v>`). A credential word that is
                    // only a directory in a path (`/etc/auth/key/...`) does not count here; path
                    // components after such a word are handled in `redact_run`.
                    // A lone operator (`token = <v>`, `key => <v>`) carries the context across.
                    // It also turns a bare ambiguous word (`pat = <v>`, `auth : <v>`) into an
                    // assignment name, exactly like the attached forms `pat=<v>` / `auth:<v>`.
                    if token.chars().all(|c| matches!(c, '=' | ':' | '>')) {
                        if previous_ambiguous_credential {
                            previous_names_credential = true;
                            previous_ambiguous_credential = false;
                        }
                        return token.to_string();
                    }
                    let in_token = token_names_credential(token);
                    let exempt_ids = !(previous_names_credential || in_token);
                    // A bare word (`git reset <sha>`, `cd auth <sha>`) is not a credential prefix;
                    // a flag, a trailing `=`/`:` or an auth scheme word is.
                    let introduces_value = token.starts_with('-')
                        || token.ends_with(['=', ':'])
                        || !is_ambiguous_credential_word(token);
                    previous_names_credential = in_token
                        || (introduces_value && !token.contains('/') && names_a_credential(token));
                    previous_ambiguous_credential =
                        !introduces_value && !token.contains('/') && names_a_credential(token);
                    redact_token(token, exempt_ids)
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Like `redact_text`, but with no identifier exemption (commit ids / UUIDs are redacted too).
fn redact_text_strict(input: &str) -> String {
    input
        .lines()
        .map(|line| {
            if looks_like_env_secret_assignment(line) {
                return "[REDACTED: possible secret assignment]".to_string();
            }
            redact_url_userinfo(line)
                .split_whitespace()
                .map(|token| redact_token(token, false))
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
    redact_json_in(value, false)
}

/// `credential_key`: the enclosing object key names a credential (`api_key`,
/// `token`, ...), so string values below it get no identifier exemption.
fn redact_json_in(value: &Value, credential_key: bool) -> Value {
    match value {
        Value::String(s) if credential_key => Value::String(redact_text_strict(s)),
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| redact_json_in(v, credential_key))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        redact_json_in(v, credential_key || names_a_credential(k)),
                    )
                })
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

    #[test]
    fn redacts_userinfo_whose_password_contains_url_delimiters() {
        for pw in ["pa/ss", "pa?ss", "pa#ss", "pa\"ss"] {
            let out = redact_text(&format!(
                "git clone https://user:{pw}word@example.com/r.git now"
            ));
            assert!(!out.contains(&format!("{pw}word")), "{out}");
            assert!(out.contains("@example.com/r.git now"), "{out}");
        }
        let scoped = "npm i https://registry.example.com/@scope/pkg/-/pkg-1.0.0.tgz";
        assert_eq!(redact_text(scoped), scoped);
        let port = "curl https://example.com:8443/x@y";
        assert_eq!(redact_text(port), port);
    }

    #[test]
    fn a_slash_leading_base64_secret_is_redacted_but_a_known_root_path_is_kept() {
        let out = redact_text("key /wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY1 used");
        assert!(!out.contains("wJalrXUtnFEMI"), "{out}");
        let path = "/usr/local/lib/python3.12/site-packages/pkg2/mod.py";
        assert_eq!(redact_text(path), path);
    }

    #[test]
    fn identifier_shapes_are_redacted_in_a_credential_context() {
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        for input in [
            format!("Authorization: Bearer {sha}"),
            format!("curl --api-key {uuid} https://example.com"),
            format!("{{\"api_key\":\"{uuid}\"}}"),
            format!("token={sha} x"),
        ] {
            let out = redact_text(&input);
            assert!(!out.contains(sha) && !out.contains(uuid), "{out}");
        }
        let v = redact_json(
            &serde_json::json!({ "api_key": uuid, "nested": { "token": [sha] }, "head": sha }),
        );
        assert_eq!(v["api_key"], "[REDACTED]");
        assert_eq!(v["nested"]["token"][0], "[REDACTED]");
        assert_eq!(v["head"], sha);
    }

    #[test]
    fn keeps_ordinary_urls_with_digits_and_long_paths() {
        for input in [
            "git push https://github.com/horonomy/fornax-core/pull/335",
            "curl https://api.example.com/v1/organizations/12345/members",
            "see docs/migration/0001-pr-governance-migration.md and v0.0.9/FORNX-545/fix/redactor_urls",
            "cat crates/fornax-types/src/redact.rs crates/fornax-daemon/src/main.rs",
        ] {
            assert_eq!(redact_text(input), input);
        }
    }

    #[test]
    fn keeps_sha_ranges_patches_and_author_context() {
        let a = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        let b = "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        for input in [
            format!("git diff {a}..{b}"),
            format!("git am {a}.patch"),
            format!("git log --author {a}"),
            format!("monkey {uuid} keyboard {a}"),
        ] {
            assert_eq!(redact_text(&input), input);
        }
        let v = redact_json(&serde_json::json!({ "session_id": uuid, "turn_id": uuid }));
        assert_eq!(v["session_id"], uuid);
        assert_eq!(v["turn_id"], uuid);
    }

    #[test]
    fn redacts_the_whole_password_when_it_contains_an_at_sign_and_a_slash() {
        let out = redact_text("git clone https://user:p@ss/word@host.example.com/x.git now");
        assert!(!out.contains("p@ss"), "{out}");
        assert!(!out.contains("word"), "{out}");
        assert!(out.contains("@host.example.com/x.git now"), "{out}");
        assert_eq!(
            redact_text("ssh://git@host.example.com/x.git"),
            "ssh://[REDACTED]@host.example.com/x.git"
        );
    }

    #[test]
    fn stays_linear_on_many_scheme_separators() {
        let input = "https://a.example/x ".repeat(20_000) + &"://".repeat(50_000);
        let started = std::time::Instant::now();
        let _ = redact_text(&input);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "redact_text is not linear"
        );
    }

    #[test]
    fn redacts_base64url_tokens_in_url_paths_and_keeps_name_like_components() {
        let token = "Xy3_kL9-pQ2wR7tV5nB8mC1zA4dF6gH0jSeU";
        let out = redact_text(&format!(
            "curl https://host.example.com/download/{token}/file.zip"
        ));
        assert!(!out.contains(token), "{out}");
        assert!(out.contains("host.example.com/download/"), "{out}");
        let kept = "see ./rollout-2026-10-15T12-00-00-550e8400-e29b-41d4-a716-446655440000.jsonl";
        assert_eq!(redact_text(kept), kept);
    }

    #[test]
    fn redacts_userinfo_with_empty_user_or_leading_slash_password() {
        for url in [
            "redis://:pa/ss@host.example.com/0",
            "postgres://user:/pass@host.example.com/db",
        ] {
            let out = redact_text(&format!("connect {url} ok"));
            assert!(!out.contains("pa/ss") && !out.contains("/pass"), "{out}");
            assert!(out.contains("@host.example.com"), "{out}");
        }
    }

    #[test]
    fn camel_case_and_concatenated_credential_keys_redact_identifier_values() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        for key in [
            "accessKey",
            "secretKey",
            "privateKey",
            "apiKey",
            "signingkey",
            "authToken",
        ] {
            let v = redact_json(&serde_json::json!({ key: uuid, "other": { key: sha } }));
            assert_eq!(v[key], "[REDACTED]", "{key}");
            assert_eq!(v["other"][key], "[REDACTED]", "{key}");
        }
        assert!(
            !names_a_credential("monkey")
                && !names_a_credential("author")
                && !names_a_credential("session_id")
        );
    }

    #[test]
    fn a_credential_named_slashed_secret_is_redacted_whole() {
        for input in [
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "curl --client-secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY https://x.example.com",
            "api_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ] {
            let out = redact_text(input);
            assert!(!out.contains("K7MDENG"), "{out}");
        }
    }

    #[test]
    fn hyphenated_random_secrets_in_paths_and_bare_names_are_handled() {
        let leaked =
            redact_text("GET https://h.example.com/download/abcd1234-efgh5678-ijkl9012-mnop3456");
        assert!(!leaked.contains("abcd1234-efgh5678"), "{leaked}");
        let bare = "cat 0001-pr-governance-migration.md";
        assert_eq!(redact_text(bare), bare);
        let reset = "open /reset/4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c now";
        assert!(
            !redact_text(reset).contains("4f0c2a9b"),
            "{}",
            redact_text(reset)
        );
    }

    #[test]
    fn ipv6_authority_is_not_mistaken_for_userinfo() {
        let input = "curl http://[::1]:8080/x@y";
        assert_eq!(redact_text(input), input);
    }

    #[test]
    fn grouped_product_keys_are_redacted_but_timestamps_in_names_are_kept() {
        for key in [
            "AB12C-DE34F-GH56J-KL78M-NP90Q",
            "a1b2-c3d4-e5f6-g7h8-i9j0-k1l2",
        ] {
            let out = redact_text(&format!("license {key} ok"));
            assert!(!out.contains(key), "{out}");
        }
        let name = "./rollout-2026-10-15T12-00-00-550e8400-e29b-41d4-a716-446655440000.jsonl";
        assert_eq!(redact_text(name), name);
    }

    #[test]
    fn digit_prefixed_passwords_in_database_urls_are_redacted() {
        for url in [
            "postgres://user:123/ab@db.example.com/x",
            "redis://default:9?z#@cache.example.com:6379/0",
        ] {
            let out = redact_text(&format!("connect {url} ok"));
            assert!(!out.contains("123/ab") && !out.contains("9?z"), "{out}");
            assert!(out.contains(".example.com"), "{out}");
        }
        let plain = "curl https://example.com:8443/users/a@b";
        assert_eq!(redact_text(plain), plain);
    }

    #[test]
    fn credential_words_in_directory_names_do_not_redact_ordinary_paths() {
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        let path = format!(
            "ls /etc/auth/keys/pkg2/rollout-2026-10-15-12345678.conf and docs/keys/{sha}.patch"
        );
        let out = redact_text(&path);
        assert!(
            out.contains("/etc/auth/keys/pkg2/rollout-2026-10-15-12345678.conf"),
            "{out}"
        );
        // but an id directly after a credential-named component is treated as a secret
        assert!(!redact_text(&format!("open /reset/{sha}")).contains(&sha[..12]));
    }

    #[test]
    fn evidence_names_survive_credential_words_in_paths_and_versions() {
        for keep in [
            "docs/adr/0005-secret-handling.md",
            "crates/fornax-auth/tests/login_v2.rs",
            "1.2.3-rc.1+build.12345",
            "http://[::1]/x@y",
        ] {
            assert_eq!(redact_text(keep), keep, "{keep}");
        }
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        assert_eq!(
            redact_text(&format!("git reset {sha}")),
            format!("git reset {sha}")
        );
        let d = "a".repeat(32) + &"1b2c3d4e".repeat(4);
        assert_eq!(redact_text(&format!("sha256:{d}")), format!("sha256:{d}"));
        // flagged value still strict
        assert!(!redact_text(&format!("--token {sha}")).contains(&sha[..12]));
    }

    #[test]
    fn strong_credential_words_and_unlabelled_digests_stay_strict() {
        let sha = "4f0c2a9b7d1e3a5c6b8d0e2f4a6c8e0b1d3f5a7c";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert!(!redact_text(&format!("password {sha}")).contains(&sha[..12]));
        assert!(!redact_text(&format!("secret_id {uuid}")).contains(&uuid[..8]));
        let d = "a".repeat(32) + &"1b2c3d4e".repeat(4);
        assert!(!redact_text(&format!("value {d}")).contains(&d[..16]));
        assert_eq!(
            redact_text(&format!("img@sha256:{d}")),
            format!("img@sha256:{d}")
        );
        assert_eq!(redact_text(&format!("sha256-{d}")), format!("sha256-{d}"));
    }

    #[test]
    fn slashed_secrets_with_separators_and_dotted_names_are_redacted() {
        for input in [
            "db.password=ab1/Cd2_ef3-Gh4.ij5/KL6mn7OP8qr9",
            "api_key=ab1/Cd2-ef3_Gh4/ij5.KL6mn7OP8qr9st0",
            "token ab1/Cd2-ef3_Gh4/ij5.KL6mn7OP8qr9st0",
        ] {
            let out = redact_text(input);
            assert!(!out.contains("Gh4"), "{out}");
        }
    }

    #[test]
    fn base64_secret_after_credential_word_is_redacted_even_behind_slashes() {
        let v = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        for input in [
            format!("token //{v}"),
            format!("{{\"api_key\":\"//{v}\"}}"),
            format!("password=//{v}"),
        ] {
            let out = redact_text(&input);
            assert!(!out.contains("K7MDENG"), "{out}");
        }
    }

    #[test]
    fn spaced_assignments_and_later_json_keys_keep_credential_context() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        for input in [
            format!("token = {uuid}"),
            format!("token : {uuid}"),
            format!("api_key => {uuid}"),
            format!("password = \"{sha}\""),
            format!("api_key = \"{uuid}\""),
            format!("{{\"id\":1,\"access_token\":\"{sha}\"}}"),
            format!("{{\"id\":1,\"secret\":\"{uuid}\"}}"),
            format!("{{\"id\":1,\"x-api-key\":\"{uuid}\"}}"),
            format!("pat = {sha}"),
            format!("auth : {uuid}"),
            format!("key = \"{uuid}\""),
            format!("otp => {uuid}"),
        ] {
            let out = redact_text(&input);
            assert!(
                !out.contains(&sha[..16]) && !out.contains(&uuid[..13]),
                "{out}"
            );
        }
        // ids stay when no credential is named
        let keep = format!("{{\"id\":1,\"commit\":\"{sha}\",\"session\":\"{uuid}\"}}");
        assert_eq!(redact_text(&keep), keep);
        // a bare ambiguous word with no operator is not an assignment name
        for keep in [format!("git reset {sha}"), format!("cd auth {sha}")] {
            assert_eq!(redact_text(&keep), keep);
        }
    }
}
