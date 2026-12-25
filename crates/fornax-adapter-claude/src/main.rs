//! Claude Code hook adapter binary (FORNX-28). Invoked as a hook command;
//! reads the hook's stdin JSON, normalizes it via `fornax_adapter_claude::ClaudeAdapter`
//! (the `fornax_types::AgentAdapter` contract, FORNX-156), and forwards the
//! result to the daemon over the Unix Domain Socket. This binary is
//! transport plumbing only — no translation logic lives here (D5, ADR 0001).
//!
//! Wire into `~/.claude/settings.json` by running `fornax install claude-code`
//! (FORNX-15) — it idempotently adds the hook entries below without
//! touching any other hook or setting already in that file. Run
//! `fornax uninstall claude-code` to remove them again and return Claude Code
//! to a clean state. The `command` is the absolute path of this binary beside
//! the installed `fornax` when that path is shell-safe, otherwise the bare
//! name shown below (which then must be on Claude Code's `PATH`). The
//! resulting shape:
//! ```json
//! "PreToolUse":       [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }],
//! "PostToolUse":      [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }],
//! "PostToolUseFailure": [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }],
//! "Stop":             [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }],
//! "SessionStart":     [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }],
//! "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "fornax-hook-claude" }] }]
//! ```

use fornax_adapter_claude::ClaudeAdapter;
use fornax_types::{AgentAdapter, NormalizationOutcome};
use std::io::Read;

#[tokio::main]
async fn main() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() || input.trim().is_empty() {
        return; // No stdin payload — nothing to report, exit 0 quietly.
    }
    let raw: serde_json::Value = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(_) => return,
    };

    let mut adapter = ClaudeAdapter;
    let messages = match adapter.normalize("unknown", &raw) {
        NormalizationOutcome::Messages(msgs) => msgs,
        NormalizationOutcome::Ignored { reason: _ } => {
            return;
        }
        NormalizationOutcome::Unrecognized { discriminator } => {
            eprintln!(
                "fornax-hook-claude: unrecognized hook_event_name {discriminator:?}, skipping"
            );
            return;
        }
    };
    if messages.is_empty() {
        return;
    }

    // Best-effort: a daemon that isn't running must never block/fail the
    // agent's own turn. FORNX-509: a full listen backlog is retried for at most
    // 200 ms and the whole send is capped at 2 s; an event lost while the daemon
    // was running leaves a trace in `$FORNAX_HOME/ingest-drops.jsonl`
    // (`fornax doctor` reports it). See `fornax_types::ingest_client`.
    let lines: Vec<String> = messages
        .iter()
        .filter_map(|msg| serde_json::to_string(msg).ok())
        .collect();
    fornax_types::ingest_client::send_lines("fornax-hook-claude", &lines);
}
