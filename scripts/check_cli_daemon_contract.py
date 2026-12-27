"""FORNX-514 FX02-T03 (static, offline): the CLI's daemon calls agree with the daemon's route table.

For every `format!("{}/api/<path>?<params>")` call in crates/fornax-cli/src the check requires: the path is a route, the
HTTP method used by the client (`post_json` vs `fetch_json`) is the route's method, every query parameter the client sends
is a field of the handler's `Query<...>` struct, and every required field (no `#[serde(default)]`, not `Option`) is sent.
It reads source text only; it does not start a daemon, so it cannot prove the end-to-end behavior (that needs a real daemon).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROUTE = re.compile(r'\.route\(\s*"(?P<path>/[^"]+)"\s*,\s*(?P<method>get|post)\((?P<handler>\w+)\)')
HANDLER = re.compile(r"async fn (?P<name>\w+)\((?P<args>.*?)\)\s*->", re.S)
QUERY_ARG = re.compile(r"Query<(?P<struct>\w+)>")
CALL = re.compile(r'format!\(\s*"\{\}(?P<path>/api/[a-z/-]+)(?:\?(?P<query>[^"]*))?"')
PARAM = re.compile(r"(?:^|&)(\w+)=")


def daemon_routes(text: str) -> dict[str, tuple[str, str]]:
    return {m["path"]: (m["method"], m["handler"]) for m in ROUTE.finditer(text)}


def handler_structs(text: str) -> dict[str, str]:
    out = {}
    for m in HANDLER.finditer(text):
        q = QUERY_ARG.search(m["args"])
        if q:
            out[m["name"]] = q["struct"]
    return out


def struct_fields(text: str, name: str) -> dict[str, bool] | None:
    """{field: required}; None if the struct is not found. A field is optional with #[serde(default)] or Option<..>."""
    m = re.search(rf"struct {re.escape(name)}\s*\{{(?P<body>.*?)\n\}}", text, re.S)
    if not m:
        return None
    fields: dict[str, bool] = {}
    default = False
    for line in m["body"].splitlines():
        line = line.strip()
        if line.startswith("#[serde(") and "default" in line:
            default = True
        elif (f := re.match(r"(?:pub\s+)?(\w+)\s*:\s*([^,]+),", line)):
            fields[f[1]] = not (default or f[2].strip().startswith("Option<"))
            default = False
    return fields


def client_calls(text: str) -> list[dict]:
    calls = []
    for m in CALL.finditer(text):
        tail = text[m.end(): m.end() + 900]
        method = "post" if re.search(r"\bpost_json\(", tail.split("fetch_json(")[0]) else "get"
        params = PARAM.findall(m["query"] or "")
        # inline `{session}`-style placeholders carry the name before `=`, so PARAM already sees them.
        calls.append({"path": m["path"], "method": method, "params": params})
    return calls


def check(daemon_src: str, cli_src: str) -> list[str]:
    routes = daemon_routes(daemon_src)
    structs = handler_structs(daemon_src)
    problems = []
    for call in client_calls(cli_src):
        path = call["path"]
        if path not in routes:
            problems.append(f"{path}: client calls a path the daemon has no route for")
            continue
        method, handler = routes[path]
        if call["method"] != method:
            problems.append(f"{path}: client uses {call['method'].upper()} but the daemon route is {method.upper()}")
        struct = structs.get(handler)
        fields = struct_fields(daemon_src, struct) if struct else {}
        if fields is None:
            problems.append(f"{path}: handler {handler} query struct {struct} not found")
            continue
        for p in call["params"]:
            if p not in fields:
                problems.append(f"{path}: client sends '{p}' which {struct or handler} does not accept")
        for field, required in fields.items():
            if required and field not in call["params"]:
                problems.append(f"{path}: required field '{field}' of {struct} is not sent by the client")
    return problems


def uncovered_routes(daemon_src: str, cli_src: str) -> list[str]:
    called = {c["path"] for c in client_calls(cli_src)}
    return sorted(p for p in daemon_routes(daemon_src) if p.startswith("/api/") and p not in called)


def load(root: Path) -> tuple[str, str]:
    cli = "\n".join(p.read_text(encoding="utf-8") for p in sorted((root / "crates/fornax-cli/src").glob("*.rs")))
    return (root / "crates/fornax-daemon/src/main.rs").read_text(encoding="utf-8"), cli


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    daemon, cli = load(root)
    problems = check(daemon, cli)
    for p in problems:
        print(f"CONTRACT: {p}")
    print(f"check_cli_daemon_contract: {len(client_calls(cli))} client call(s), {len(daemon_routes(daemon))} route(s), "
          f"{len(problems)} problem(s); /api routes with no client call: {uncovered_routes(daemon, cli)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
