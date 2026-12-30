"""mcp-lock command line interface (free Lite edition)."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional

from .engine import (MCPLockError, __version__, build_lock, capture_config, diff_locks, exit_code_for, is_fleet,
                      load_json_file, probe_stdio, redact_argv, parse_command, scan_tools, verify_fleet, verify_lock,
                      write_json_file, SEVERITIES, worst_status, _finding, _summarize)

EXIT_ERROR = 3

UPGRADE = ("MCPLock Lite is free and MIT licensed. Team features (MCP server, CI checks, SARIF, "
           "GitHub Actions template, drift history, Obsidian incident notes): https://meitzcraft7.gumroad.com/l/mjtrsw")
PAID_COMMANDS = {
    "ci-check": "CI checks with PR comments and SARIF",
    "history": "drift history",
    "mcp": "the MCP server",
}


def _print_json(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _add_source(p: argparse.ArgumentParser, lock_required: bool = False) -> None:
    g = p.add_argument_group("capture source (choose one)")
    g.add_argument("--stdio", metavar="CMD", help="stdio MCP server command (requires --allow-exec)")
    g.add_argument("--snapshot", metavar="FILE", help="static tools snapshot JSON (offline, no execution)")
    g.add_argument("--config", metavar="FILE", help="multi-server mcpServers config JSON (Claude Desktop / Cursor shape)")
    p.add_argument("--allow-exec", action="store_true", help="permit launching stdio MCP server commands")
    p.add_argument("--timeout", type=float, default=15.0, help="probe timeout in seconds (default 15)")
    p.add_argument("--framing", choices=["auto", "newline", "content-length"], default="auto",
                   help="request framing sent to the server (responses are auto-detected)")
    p.add_argument("--cwd", help="working directory for --stdio")


def capture(a: argparse.Namespace) -> Any:
    chosen = [x for x in ("stdio", "snapshot", "config") if getattr(a, x, None)]
    if len(chosen) != 1:
        raise MCPLockError("choose exactly one capture source: --stdio, --snapshot or --config")
    if a.stdio:
        snap = probe_stdio(a.stdio, allow_exec=a.allow_exec, timeout=a.timeout, cwd=a.cwd, framing=a.framing)
        probe = snap.pop("_mcplock_probe", {})
        lock = build_lock(snap, source={"type": "stdio", "command": probe.get("command", redact_argv(parse_command(a.stdio)))})
        lock["_probe"] = probe
        return lock
    if a.snapshot:
        return build_lock(load_json_file(a.snapshot), source={"type": "snapshot", "path": a.snapshot})
    fleet, _ = capture_config(a.config, allow_exec=a.allow_exec, timeout=a.timeout, framing=a.framing)
    return fleet


def _strip_private(lock: Any) -> Any:
    if isinstance(lock, dict):
        lock = dict(lock)
        lock.pop("_probe", None)
    return lock


def _source_label(a: argparse.Namespace) -> Optional[str]:
    if getattr(a, "config", None):
        return "config:" + a.config
    if getattr(a, "stdio", None):
        return "stdio:" + a.stdio
    if getattr(a, "snapshot", None):
        return "snapshot:" + a.snapshot
    return None


def diff_fleet(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Semantic diff of two fleet snapshots (same logic as the paid edition's fleet diff)."""
    sa, sb = a.get("servers", {}), b.get("servers", {})
    servers: Dict[str, Any] = {}
    for n in sorted(set(sa) | set(sb)):
        if n not in sb:
            servers[n] = _summarize([_finding("BREAKING", "server_removed", "*", "server '%s' removed" % n)], {})
        elif n not in sa:
            servers[n] = _summarize([_finding("WARNING", "server_added", "*", "server '%s' added" % n)], {})
        else:
            servers[n] = diff_locks(sa[n], sb[n])
    return {"kind": "mcplock-fleet-result", "status": worst_status(s["status"] for s in servers.values()),
            "counts": {s: sum(r["counts"][s] for r in servers.values()) for s in SEVERITIES}, "servers": servers}


def compare(lock: Any, current: Any, verify: bool) -> Dict[str, Any]:
    if is_fleet(lock) or is_fleet(current):
        if not (is_fleet(lock) and is_fleet(current)):
            raise MCPLockError("cannot compare a fleet lockfile with a single-server capture (use the same --config)")
        if verify:
            return verify_fleet(lock, current.get("servers", {}))
        return diff_fleet(lock, current)
    return verify_lock(lock, current) if verify else diff_locks(lock, current)



def _strict(a: argparse.Namespace, result: Dict[str, Any]) -> Dict[str, Any]:
    if getattr(a, "strict", False):
        from .engine import apply_strict
        return apply_strict(result)
    return result



def _seal(lock):
    from . import engine as _eng
    return _eng.seal_lock(lock)


def _integrity(a, result, *labeled, current=None):
    from . import engine as _eng
    extra = []
    for label, obj in labeled:
        extra.extend(_eng.integrity_findings(obj, label))
    result = _eng.add_findings(result, extra)
    if getattr(a, "strict", False):
        result = _eng.apply_strict_integrity(result)
    if getattr(a, "explain", False):
        result = dict(result)
        b = labeled[0][1]
        c = current if current is not None else labeled[-1][1]
        result["explain"] = _eng.explain_changes(b, c)
    return result



def _approvals(a, result, new_obj):
    """--strict only: skip changes approved in the approvals file (exact new-definition hash)."""
    from . import engine as _eng
    path = getattr(a, "approvals", None)
    if not getattr(a, "strict", False):
        return result
    if path is None:
        path = _eng.APPROVALS_DEFAULT
        if not os.path.exists(path):
            return result
    elif not os.path.exists(path):
        raise MCPLockError("approvals file not found: %s" % path)
    entries, notes = _eng.load_approvals(path)
    try:
        hashes = _eng.definition_hashes(new_obj)
    except MCPLockError:
        hashes = {}
    return _eng.apply_approvals(result, entries, hashes, notes)


def cmd_approve(a):
    from . import engine as _eng
    src = load_json_file(a.snapshot)
    hashes = _eng.definition_hashes(src)
    key = "%s/%s" % (a.server, a.tool) if getattr(a, "server", None) else a.tool
    if key not in hashes:
        raise MCPLockError("tool %r not found in %s" % (key, a.snapshot))
    path = a.approvals or _eng.APPROVALS_DEFAULT
    doc = _eng.write_approval(path, a.tool, hashes[key], reason=a.reason, expires=a.expires,
                              allow_critical=a.allow_critical, server=getattr(a, "server", None))
    write_json_file(path, doc)
    print("approved %s (definition %s) -> %s" % (key, hashes[key][:12], path))
    return 0


def cmd_discover(a):
    from . import engine as _eng
    res = _eng.discover_configs(home=a.home, project=a.project)
    locked = []
    lock_failed = False
    if a.lock:
        if not a.allow_exec:
            raise MCPLockError("discover --lock launches the configured stdio servers; pass --allow-exec to permit that")
        out_dir = a.out_dir or "."
        os.makedirs(out_dir, exist_ok=True)
        for c in res["configs"]:
            if c["status"] not in ("ok",) or not c.get("servers"):
                continue
            try:
                fleet, _ = _eng.capture_config(c["path"], allow_exec=True, timeout=a.timeout)
            except MCPLockError as exc:
                locked.append({"client": c["client"], "scope": c["scope"], "path": c["path"], "error": str(exc)})
                lock_failed = True
                continue
            fleet = _seal(fleet)
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", "%s-%s" % (c["client"], c["scope"]))
            dest = os.path.join(out_dir, "mcp-lock.%s.json" % safe)
            write_json_file(dest, fleet)
            locked.append({"client": c["client"], "scope": c["scope"], "path": c["path"], "lock": dest,
                           "servers": sorted(fleet.get("servers", {}))})
        res["locked"] = locked
    if a.json:
        _print_json(res)
    else:
        for c in res["configs"]:
            if c["status"] == "missing":
                continue
            line = "%s (%s): %s [%s]" % (c["client"], c["scope"], c["path"], c["status"])
            if c.get("problem"):
                line += " " + c["problem"]
            print(line)
            for s in c.get("servers", []):
                detail = s.get("command") or s.get("url") or s.get("snapshot") or ""
                if isinstance(detail, list):
                    detail = " ".join(detail)
                extra = "".join(" %s=%s" % (k, json.dumps(s[k], sort_keys=True)) for k in ("env", "headers") if k in s)
                print("    %s  %s  %s%s" % (s["name"], s["transport"], detail, extra))
        print("Found %d config file(s), %d server(s), %d malformed" % (res["configs_found"], res["servers_found"], res["problems"]))
        for l in locked:
            if "error" in l:
                print("  could not lock %s (%s): %s" % (l["client"], l["scope"], l["error"]))
            else:
                print("  locked %s (%s) -> %s" % (l["client"], l["scope"], l["lock"]))
    return 3 if lock_failed else 0

def _mdsafe(text):
    """Make explain output safe for both a terminal and Markdown (tables, HTML, links)."""
    s = str(text)
    for ch in ("\\", "`", "*", "_", "|", "<", ">", "[", "]", "#"):
        s = s.replace(ch, "\\" + ch)
    return s.replace("\r", " ").replace("\n", " ")


def _print_explain(result):
    from . import engine as _eng
    items = result.get("explain") or []
    if not items:
        return
    print("Explanation of description changes (%d):" % len(items))
    for it in items:
        cats = ", ".join(it["guard_categories"]) if it["guard_categories"] else "none (plain change)"
        srv = ("[%s] " % it["server"]) if it.get("server") else ""
        print("  %s%s %s: %s" % (srv, _mdsafe(_eng.visible(str(it["tool"]))), _mdsafe(_eng.visible(str(it["location"]))), _mdsafe(_eng.visible(it["word_diff"]))))
        print("      guard pattern matched: %s" % _eng.visible(cats))


def print_result(result: Dict[str, Any]) -> None:
    from .engine import flatten_changes, visible
    print("MCPLock status: %s  (CRITICAL %d, BREAKING %d, WARNING %d, INFO %d)" % (
        result["status"], result["counts"]["CRITICAL"], result["counts"]["BREAKING"],
        result["counts"]["WARNING"], result["counts"]["INFO"]))
    for c in flatten_changes(result):
        prefix = ("[%s] " % c["server"]) if c.get("server") else ""
        print("  [%-8s] %s%-24s %s" % (c["severity"], visible(prefix), visible(str(c["tool"])), visible(c["message"])))


def cmd_lock(a: argparse.Namespace) -> int:
    lock = capture(a)
    probe = lock.get("_probe") if isinstance(lock, dict) else None
    lock = _strip_private(lock)
    lock = _seal(lock)
    write_json_file(a.output, lock)
    if a.json:
        _print_json(lock)
    elif is_fleet(lock):
        print("Locked %d server(s) -> %s (fleet_sha256 %s)" % (len(lock["servers"]), a.output, lock["fleet_sha256"][:12]))
        for n, l in sorted(lock["servers"].items()):
            print("  %-24s %2d tools  %s" % (n, l["tool_count"], l["server_sha256"][:12]))
    else:
        print("Locked %d tool(s) -> %s (server_sha256 %s)" % (lock["tool_count"], a.output, lock["server_sha256"][:12]))
        if probe:
            print("  probe: %d page(s), response framing %s, stdout noise lines %d, %.3fs, process group cleaned: %s" % (
                probe["pages"], probe["response_framing"], probe["stdout_noise_lines"], probe["elapsed_s"],
                probe["process_group_cleaned"]))
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    lock = load_json_file(a.lock)
    current = capture(a)
    current = _strip_private(current)
    result = compare(lock, current, verify=True)
    result = _strict(a, result)
    result = _integrity(a, result, ("lockfile", lock), current=current)
    result = _approvals(a, result, current)
    if a.json:
        _print_json(result)
    else:
        print_result(result)
        if getattr(a, "explain", False):
            _print_explain(result)
    return exit_code_for(result["status"], a.fail_on_warning)


def cmd_diff(a: argparse.Namespace) -> int:
    before = load_json_file(a.before)
    after = load_json_file(a.after)
    result = compare(before, after, verify=False)
    result = _strict(a, result)
    result = _integrity(a, result, ("before", before), ("after", after))
    result = _approvals(a, result, after)
    if a.json:
        _print_json(result)
    else:
        print_result(result)
        if getattr(a, "explain", False):
            _print_explain(result)
    return exit_code_for(result["status"], a.fail_on_warning)


def cmd_scan(a: argparse.Namespace) -> int:
    target = a.target
    if target:
        data = load_json_file(target)
    else:
        data = _strip_private(capture(a))
    result = scan_tools(data)
    if a.json:
        _print_json(result)
    else:
        from .engine import visible
        print("Scanned %d tool(s): %d finding(s)" % (result["tool_count"], result["finding_count"]))
        for f in result["findings"]:
            print("  [%-8s] %s %s%s @ %s: %s" % (f["severity"], f["rule_id"], ("[%s] " % f["server"]) if f.get("server") else "",
                                                 visible(str(f["tool"])), visible(str(f["location"])), visible(f["message"])))
    sev = worst_status(f["severity"] for f in result["findings"])
    return exit_code_for(sev, a.fail_on_warning)


def cmd_demo(a: argparse.Namespace) -> int:
    from .demo import run_demo
    s = run_demo(out_dir=a.out_dir, quiet=a.json)
    if a.json:
        _print_json(s)
    return 0 if s["all_caught"] and s["status"] == "CRITICAL" else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mcp-lock", description="Local-first MCP contract lockfile, drift diff, and poisoning guard.")
    ap.add_argument("--version", action="version", version="mcp-lock " + __version__ + " (lite)")
    ap.epilog = UPGRADE
    sub = ap.add_subparsers(dest="command")

    p = sub.add_parser("lock", help="capture a server (or fleet) and write mcp-lock.json")
    _add_source(p)
    p.add_argument("-o", "--output", default="mcp-lock.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_lock)

    p = sub.add_parser("verify", help="verify current server/snapshot/fleet against a lockfile")
    _add_source(p)
    p.add_argument("--lock", default="mcp-lock.json")
    p.add_argument("--fail-on-warning", action="store_true")
    p.add_argument("--approvals", metavar="FILE",
                   help="approvals file (default .mcplock-approvals.json if present); with --strict, approved changes are skipped")
    p.add_argument("--strict", action="store_true",
                   help="also fail (exit 1) on an added tool or a description change")
    p.add_argument("--explain", action="store_true",
                   help="show a word-level diff of each changed description and the guard pattern that matched")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("diff", help="semantic diff of two snapshots/lockfiles")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--fail-on-warning", action="store_true")
    p.add_argument("--approvals", metavar="FILE",
                   help="approvals file (default .mcplock-approvals.json if present); with --strict, approved changes are skipped")
    p.add_argument("--strict", action="store_true",
                   help="also fail (exit 1) on an added tool or a description change")
    p.add_argument("--explain", action="store_true",
                   help="show a word-level diff of each changed description and the guard pattern that matched")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("scan", help="scan a snapshot/lockfile (or live source) for tool poisoning")
    p.add_argument("target", nargs="?")
    _add_source(p)
    p.add_argument("--fail-on-warning", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)


    p = sub.add_parser("approve", help="record an approved change (tool + hash of its new definition) in the approvals file")
    p.add_argument("--tool", required=True)
    p.add_argument("--snapshot", required=True, help="snapshot or lockfile holding the approved new definition")
    p.add_argument("--server", help="fleet server name")
    p.add_argument("--reason")
    p.add_argument("--expires", help="YYYY-MM-DD (UTC) or ISO 8601 time")
    p.add_argument("--allow-critical", action="store_true", help="also approve critical findings such as hidden instructions")
    p.add_argument("--approvals", metavar="FILE", help="default .mcplock-approvals.json")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("discover", help="read-only: find MCP client configs (Claude Desktop, Cursor, VS Code, Windsurf) and list their servers")
    p.add_argument("--home", help="home directory to search (default: HOME)")
    p.add_argument("--project", help="project directory for .cursor/mcp.json and .vscode/mcp.json (default: current directory)")
    p.add_argument("--lock", action="store_true", help="also capture and lock the discovered servers (requires --allow-exec)")
    p.add_argument("--allow-exec", action="store_true")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--out-dir", help="directory for lockfiles written by --lock (default: current directory)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("demo", help="run the built-in lock/mutate/verify demo")
    p.add_argument("--out-dir", help="keep demo report outputs in this directory")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_demo)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] in PAID_COMMANDS:
        sys.stderr.write("'%s' (%s) is part of the paid MCPLock edition: https://meitzcraft7.gumroad.com/l/mjtrsw\n"
                         % (args_list[0], PAID_COMMANDS[args_list[0]]))
        return EXIT_ERROR
    ap = build_parser()
    a = ap.parse_args(args_list)
    if not getattr(a, "command", None):
        ap.print_help()
        return EXIT_ERROR
    try:
        return int(a.func(a))
    except MCPLockError as exc:
        sys.stderr.write("mcp-lock: error: %s\n" % exc)
        return EXIT_ERROR
    except OSError as exc:
        sys.stderr.write("mcp-lock: error: %s\n" % exc)
        return EXIT_ERROR
    except RecursionError:
        sys.stderr.write("mcp-lock: error: input is nested too deeply to process\n")
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
